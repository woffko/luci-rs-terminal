//! Opt-in stock LuCI / standalone fallback transport (disabled by default).
//!
//! Security invariants when enabled (`standalone.enabled = true`):
//! 1. **Zero plaintext HTTP on TCP:** TCP listeners require TLS (`rustls`),
//!    eliminating mixed-content failures and credential sniffing.
//! 2. **Reverse-proxy Unix socket option:** Supports HTTP/WS over a Unix domain
//!    socket behind `nginx`/`caddy` HTTPS (zero TCP ports on `luci-rs-termd`).
//! 3. **Direct OpenWrt `rpcd`/`ubus` authentication + ACL groups:** Evaluates
//!    `luci-rs-terminal-{diag,root,vm}` ACLs directly via `ubus`, enforces
//!    mandatory `Host` & `Origin` validation (anti-CSWSH), CSRF protection,
//!    per-IP rate limiting, `HttpOnly; Secure; SameSite=Strict` cookies, and
//!    fresh step-up password verification for `root` and `vm`.

use crate::audit::AuditLogger;
use crate::backend::{BackendLaunchRequest, BackendRegistry};
use crate::config::DaemonConfig;
use crate::session::{
    end_process, new_terminal_id, run_session_loop, FrameSink, FrameSource, SessionManager,
    SessionParams,
};
use crate::unix_server::{bind_unix_socket, unix_now_secs};
use crate::DaemonError;
use axum::body::Body;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message as WsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use termd_proto::frame::{ControlMessage, Frame, ResizePayload};
use termd_proto::profile::Profile;
use termd_proto::ticket::{sign_ticket, TicketKey, TicketPayload, TicketVerifier, TICKET_VERSION};
use termd_proto::{ProtoError, MAX_FRAME_BYTES};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{watch, Semaphore};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{info, warn};

const SESSION_COOKIE_NAME: &str = "luci_rs_term_sid";
const CSRF_HEADER_NAME: &str = "x-luci-rs-csrf";
const WS_TICKET_TTL_SECS: u64 = 30;
const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STANDALONE_SESSIONS: usize = 64;
/// Connections of one listener that have not become a WebSocket.
pub const MAX_HTTP_CONNECTIONS: usize = 64;
/// Time for the TLS handshake, and for the header of each request.
const HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Pause after a failed `accept`, for instance without free file descriptors.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(50);
const RATE_LIMIT_MAX_ATTEMPTS: usize = 8;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

/// Result of authenticating a standalone operator against `rpcd`/`ubus`.
#[derive(Debug, Clone)]
pub struct StandaloneAuthResult {
    pub username: String,
    pub allowed_profiles: Vec<Profile>,
}

/// Pluggable authenticator for stock LuCI / standalone mode.
pub trait StandaloneAuthenticator: Send + Sync + fmt::Debug {
    fn login<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<StandaloneAuthResult, String>> + Send + 'a>>;

    fn verify_password<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;
}

/// Authenticates operators against OpenWrt `rpcd` via `/bin/ubus` (no shell).
#[derive(Debug, Clone)]
pub struct OpenWrtUbusAuthenticator {
    pub ubus_bin: PathBuf,
}

impl OpenWrtUbusAuthenticator {
    async fn ubus_login(&self, username: &str, password: &str) -> Result<String, String> {
        let payload = json!({
            "username": username,
            "password": password,
            "timeout": 60,
        })
        .to_string();

        let out = Command::new(&self.ubus_bin)
            .args(["call", "session", "login", &payload])
            .output()
            .await
            .map_err(|e| format!("ubus login spawn failed: {e}"))?;

        if !out.status.success() {
            return Err("invalid credentials".into());
        }
        let parsed: Value =
            serde_json::from_slice(&out.stdout).map_err(|e| format!("invalid ubus JSON: {e}"))?;
        parsed
            .get("ubus_rpc_session")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| "missing ubus_rpc_session".into())
    }

    async fn ubus_check_acl(&self, ubus_session: &str, acl_group: &str) -> bool {
        let payload = json!({
            "ubus_rpc_session": ubus_session,
            "scope": "access-group",
            "object": acl_group,
            "function": "read",
        })
        .to_string();

        let Ok(out) = Command::new(&self.ubus_bin)
            .args(["call", "session", "access", &payload])
            .output()
            .await
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        serde_json::from_slice::<Value>(&out.stdout)
            .ok()
            .and_then(|v| v.get("access").and_then(Value::as_bool))
            .unwrap_or(false)
    }

    async fn ubus_destroy(&self, ubus_session: &str) {
        let payload = json!({ "ubus_rpc_session": ubus_session }).to_string();
        let _ = Command::new(&self.ubus_bin)
            .args(["call", "session", "destroy", &payload])
            .output()
            .await;
    }
}

impl StandaloneAuthenticator for OpenWrtUbusAuthenticator {
    fn login<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<StandaloneAuthResult, String>> + Send + 'a>> {
        Box::pin(async move {
            let sid = self.ubus_login(username, password).await?;
            let mut allowed = Vec::new();
            for profile in [Profile::Diagnostics, Profile::Root, Profile::Vm] {
                if self.ubus_check_acl(&sid, profile.acl_group()).await {
                    allowed.push(profile);
                }
            }
            self.ubus_destroy(&sid).await;
            if allowed.is_empty() {
                return Err("user holds no luci-rs-terminal ACL groups".into());
            }
            Ok(StandaloneAuthResult {
                username: username.to_owned(),
                allowed_profiles: allowed,
            })
        })
    }

    fn verify_password<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            match self.ubus_login(username, password).await {
                Ok(sid) => {
                    self.ubus_destroy(&sid).await;
                    Ok(true)
                }
                Err(_) => Ok(false),
            }
        })
    }
}

#[derive(Debug, Clone)]
struct StandaloneSession {
    session_id: String,
    username: String,
    csrf: String,
    allowed_profiles: Vec<Profile>,
    step_up_at: Option<Instant>,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct RateLimiter {
    attempts: HashMap<IpAddr, VecDeque<Instant>>,
}

impl RateLimiter {
    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let cutoff = now.checked_sub(RATE_LIMIT_WINDOW).unwrap_or(now);
        let q = self.attempts.entry(ip).or_default();
        while q.front().is_some_and(|t| *t < cutoff) {
            q.pop_front();
        }
        if q.len() >= RATE_LIMIT_MAX_ATTEMPTS {
            return false;
        }
        q.push_back(now);
        if self.attempts.len() > 1024 {
            self.attempts.retain(|_, v| !v.is_empty());
        }
        true
    }
}

/// Shared state for standalone / stock LuCI fallback routes.
#[derive(Debug)]
pub struct StandaloneState {
    pub config: Arc<DaemonConfig>,
    pub auth: Arc<dyn StandaloneAuthenticator>,
    pub ticket_key: TicketKey,
    pub verifier: Arc<Mutex<TicketVerifier>>,
    pub backends: Arc<BackendRegistry>,
    pub sessions: SessionManager,
    pub audit: AuditLogger,
    http_sessions: Mutex<HashMap<String, StandaloneSession>>,
    rate_limiter: Mutex<RateLimiter>,
}

impl StandaloneState {
    #[must_use]
    pub fn new(
        config: Arc<DaemonConfig>,
        auth: Arc<dyn StandaloneAuthenticator>,
        ticket_key: TicketKey,
        verifier: Arc<Mutex<TicketVerifier>>,
        backends: Arc<BackendRegistry>,
        sessions: SessionManager,
        audit: AuditLogger,
    ) -> Self {
        Self {
            config,
            auth,
            ticket_key,
            verifier,
            backends,
            sessions,
            audit,
            http_sessions: Mutex::new(HashMap::new()),
            rate_limiter: Mutex::new(RateLimiter::default()),
        }
    }
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
struct StepUpRequest {
    password: String,
}

#[derive(Debug, Deserialize)]
struct WsTicketRequest {
    profile: Profile,
}

#[derive(Debug, Serialize)]
struct LoginResponse {
    ok: bool,
    csrf: String,
    username: String,
    allowed_profiles: Vec<Profile>,
}

const STRICT_UI_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'";

/// Builds the hardened Axum router for standalone / stock LuCI fallback.
pub fn build_standalone_router(state: Arc<StandaloneState>) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/api/standalone/login", post(api_login))
        .route("/api/standalone/step-up", post(api_step_up))
        .route("/api/standalone/ws-ticket", post(api_ws_ticket))
        .route("/api/standalone/logout", post(api_logout))
        .route("/ws/terminal", get(ws_terminal_handler))
        .route("/{*asset}", get(serve_static_asset))
        .with_state(state)
}

async fn serve_index(State(state): State<Arc<StandaloneState>>, headers: HeaderMap) -> Response {
    serve_asset_inner(&state, &headers, "index.html")
}

async fn serve_static_asset(
    State(state): State<Arc<StandaloneState>>,
    headers: HeaderMap,
    AxumPath(asset): AxumPath<String>,
) -> Response {
    serve_asset_inner(&state, &headers, &asset)
}

fn serve_asset_inner(state: &StandaloneState, headers: &HeaderMap, rel: &str) -> Response {
    if !validate_host_and_origin(headers, &state.config.standalone.allowed_hosts, false) {
        return json_error(StatusCode::FORBIDDEN, "host rejected");
    }

    // Strict allowlist of frontend asset paths (no directory traversal or arbitrary reads).
    let (clean_rel, content_type) = match rel {
        "" | "index.html" => ("index.html", "text/html; charset=utf-8"),
        "terminal.css" => ("terminal.css", "text/css; charset=utf-8"),
        "terminal.js" => ("terminal.js", "application/javascript; charset=utf-8"),
        "vendor/xterm.js" => ("vendor/xterm.js", "application/javascript; charset=utf-8"),
        "vendor/xterm.css" => ("vendor/xterm.css", "text/css; charset=utf-8"),
        "vendor/xterm-addon-fit.js" => (
            "vendor/xterm-addon-fit.js",
            "application/javascript; charset=utf-8",
        ),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };

    let Ok(real_root) = std::fs::canonicalize(&state.config.standalone.static_dir) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let candidate = real_root.join(clean_rel);
    let Ok(real_file) = std::fs::canonicalize(&candidate) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !real_file.starts_with(&real_root) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(bytes) = std::fs::read(&real_file) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let mut resp = (StatusCode::OK, bytes).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STRICT_UI_CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn api_login(
    State(state): State<Arc<StandaloneState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> Response {
    if !validate_host_and_origin(&headers, &state.config.standalone.allowed_hosts, false) {
        return json_error(StatusCode::FORBIDDEN, "host or origin rejected");
    }

    let allowed = {
        let mut rl = state
            .rate_limiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rl.allow(peer.ip(), Instant::now())
    };
    if !allowed {
        state
            .audit
            .log_auth_denied("standalone", "login rate limit exceeded");
        return json_error(StatusCode::TOO_MANY_REQUESTS, "too many login attempts");
    }

    if body.username.is_empty() || body.username.len() > 64 || body.password.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "invalid credentials format");
    }

    let auth_res = match state.auth.login(&body.username, &body.password).await {
        Ok(res) => res,
        Err(reason) => {
            state.audit.log_auth_denied("standalone", &reason);
            return json_error(StatusCode::UNAUTHORIZED, "authentication failed");
        }
    };

    let (Ok(cookie_val), Ok(csrf), Ok(session_id)) = (
        random_hex(32),
        random_hex(24),
        random_hex(12).map(|h| format!("st-{h}")),
    ) else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "entropy unavailable");
    };

    let ttl = Duration::from_secs(state.config.standalone.cookie_ttl_secs);
    let sess = StandaloneSession {
        session_id,
        username: auth_res.username.clone(),
        csrf: csrf.clone(),
        allowed_profiles: auth_res.allowed_profiles.clone(),
        step_up_at: None,
        expires_at: Instant::now() + ttl,
    };

    {
        let mut store = state
            .http_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        store.retain(|_, s| s.expires_at > now);
        if store.len() >= MAX_STANDALONE_SESSIONS {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many standalone sessions",
            );
        }
        store.insert(cookie_val.clone(), sess);
    }

    let cookie_hdr =
        format!("{SESSION_COOKIE_NAME}={cookie_val}; HttpOnly; Secure; SameSite=Strict; Path=/");
    let mut resp = (
        StatusCode::OK,
        Json(LoginResponse {
            ok: true,
            csrf,
            username: auth_res.username,
            allowed_profiles: auth_res.allowed_profiles,
        }),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie_hdr) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn api_step_up(
    State(state): State<Arc<StandaloneState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<StepUpRequest>,
) -> Response {
    if !validate_host_and_origin(&headers, &state.config.standalone.allowed_hosts, true) {
        return json_error(StatusCode::FORBIDDEN, "cross-origin request blocked");
    }

    let allowed = {
        let mut rl = state
            .rate_limiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rl.allow(peer.ip(), Instant::now())
    };
    if !allowed {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "too many step-up attempts");
    }

    let Some((cookie, sess)) = authenticate_cookie_and_csrf(&state, &headers) else {
        return json_error(StatusCode::UNAUTHORIZED, "valid session and CSRF required");
    };

    match state
        .auth
        .verify_password(&sess.username, &body.password)
        .await
    {
        Ok(true) => {
            let mut store = state
                .http_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = store.get_mut(&cookie) {
                entry.step_up_at = Some(Instant::now());
            }
            (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
        }
        _ => {
            state
                .audit
                .log_auth_denied("standalone", "step-up password rejected");
            json_error(StatusCode::UNAUTHORIZED, "step-up authentication failed")
        }
    }
}

async fn api_ws_ticket(
    State(state): State<Arc<StandaloneState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<WsTicketRequest>,
) -> Response {
    if !validate_host_and_origin(&headers, &state.config.standalone.allowed_hosts, true) {
        return json_error(StatusCode::FORBIDDEN, "cross-origin request blocked");
    }

    let Some((_cookie, sess)) = authenticate_cookie_and_csrf(&state, &headers) else {
        return json_error(StatusCode::UNAUTHORIZED, "valid session and CSRF required");
    };

    if !sess.allowed_profiles.contains(&body.profile) {
        return json_error(StatusCode::FORBIDDEN, "profile not authorized by ACL");
    }
    if !state.config.is_profile_enabled(body.profile) {
        return json_error(
            StatusCode::FORBIDDEN,
            "profile disabled in local daemon configuration",
        );
    }

    let step_up_window = Duration::from_secs(state.config.standalone.step_up_window_secs);
    let step_up_fresh = sess
        .step_up_at
        .is_some_and(|t| t.elapsed() <= step_up_window);
    if body.profile.requires_step_up() && !step_up_fresh {
        return (
            StatusCode::PRECONDITION_REQUIRED,
            Json(json!({
                "ok": false,
                "step_up_required": true,
                "error": "fresh step-up password verification required"
            })),
        )
            .into_response();
    }

    let Ok(jti) = random_hex(16) else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "entropy unavailable");
    };
    let now = unix_now_secs();
    let payload = TicketPayload {
        v: TICKET_VERSION,
        jti,
        plugin_id: state.config.plugin_id.clone(),
        session_id: sess.session_id,
        username: sess.username,
        client_ip: peer.ip().to_string(),
        allowed_profiles: sess.allowed_profiles,
        requested_profile: body.profile,
        step_up: step_up_fresh,
        iat: now,
        exp: now + WS_TICKET_TTL_SECS,
    };

    match sign_ticket(&state.ticket_key, &payload) {
        Ok(ticket) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "ticket": ticket })),
        )
            .into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    }
}

async fn api_logout(State(state): State<Arc<StandaloneState>>, headers: HeaderMap) -> Response {
    if !validate_host_and_origin(&headers, &state.config.standalone.allowed_hosts, true) {
        return json_error(StatusCode::FORBIDDEN, "cross-origin request blocked");
    }

    if let Some((cookie, sess)) = authenticate_cookie_and_csrf(&state, &headers) {
        {
            let mut store = state
                .http_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store.remove(&cookie);
        }
        let killed = state.sessions.revoke_webui_session(&sess.session_id);
        state.audit.log_revocation(&sess.session_id, killed);
    }

    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Ok(val) = HeaderValue::from_str(&format!(
        "{SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
    )) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn ws_terminal_handler(
    State(state): State<Arc<StandaloneState>>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    // Mandatory Origin check blocks Cross-Site WebSocket Hijacking (CSWSH)
    // before inspecting WebSocket upgrade headers.
    if !validate_host_and_origin(&headers, &state.config.standalone.allowed_hosts, true) {
        return json_error(StatusCode::FORBIDDEN, "cross-origin WebSocket rejected");
    }

    let Some(sess) = authenticate_cookie_only(&state, &headers) else {
        return json_error(StatusCode::UNAUTHORIZED, "authentication required");
    };

    let ws = match ws {
        Ok(upgrade) => upgrade,
        Err(rejection) => return rejection.into_response(),
    };

    let expected_session_id = sess.session_id;
    let st = Arc::clone(&state);
    ws.max_message_size(MAX_FRAME_BYTES + 1)
        .on_upgrade(move |socket| async move {
            handle_standalone_ws(socket, st, expected_session_id).await;
        })
}

struct WsSource(SplitStream<WebSocket>);
struct WsSink(SplitSink<WebSocket, WsMsg>);

impl FrameSource for WsSource {
    fn read_frame<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Frame>, ProtoError>> + Send + 'a>> {
        Box::pin(async move {
            loop {
                match self.0.next().await {
                    Some(Ok(WsMsg::Binary(bytes))) => return Frame::decode(&bytes).map(Some),
                    Some(Ok(WsMsg::Ping(_) | WsMsg::Pong(_))) => {}
                    Some(Ok(WsMsg::Close(_))) | None => return Ok(None),
                    Some(Ok(WsMsg::Text(_))) => return Err(ProtoError::InvalidTicketFormat),
                    Some(Err(err)) => {
                        return Err(ProtoError::Io(std::io::Error::other(err.to_string())));
                    }
                }
            }
        })
    }
}

impl FrameSink for WsSink {
    fn write_frame<'a>(
        &'a mut self,
        frame: &'a Frame,
    ) -> Pin<Box<dyn Future<Output = Result<(), ProtoError>> + Send + 'a>> {
        Box::pin(async move {
            let encoded = frame.encode()?;
            self.0
                .send(WsMsg::Binary(encoded.into()))
                .await
                .map_err(|e| ProtoError::Io(std::io::Error::other(e.to_string())))
        })
    }
}

async fn handle_standalone_ws(
    socket: WebSocket,
    state: Arc<StandaloneState>,
    expected_session_id: String,
) {
    let (sink, stream) = socket.split();
    let mut source = WsSource(stream);
    let mut transport = WsSink(sink);

    let initial = match tokio::time::timeout(WS_HANDSHAKE_TIMEOUT, source.read_frame()).await {
        Ok(Ok(Some(Frame::Control(ControlMessage::OpenSession { ticket, cols, rows })))) => {
            (ticket, cols, rows)
        }
        _ => {
            let _ = transport
                .write_frame(&Frame::Control(ControlMessage::Error {
                    code: "invalid_handshake".into(),
                    message: "expected Control::OpenSession as first WebSocket frame".into(),
                }))
                .await;
            return;
        }
    };

    let (ticket, cols, rows) = initial;
    let verified = {
        let mut verifier = state
            .verifier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        verifier.verify_and_consume(&ticket, unix_now_secs())
    };
    let payload = match verified {
        Ok(p) if p.session_id == expected_session_id => p,
        Ok(_) => {
            let _ = transport
                .write_frame(&Frame::Control(ControlMessage::Error {
                    code: "session_mismatch".into(),
                    message: "ticket does not match authenticated cookie session".into(),
                }))
                .await;
            return;
        }
        Err(err) => {
            let _ = transport
                .write_frame(&Frame::Control(ControlMessage::Error {
                    code: "unauthorized".into(),
                    message: err.to_string(),
                }))
                .await;
            return;
        }
    };

    let profile = payload.requested_profile;
    if !state.config.is_profile_enabled(profile) {
        let _ = transport
            .write_frame(&Frame::Control(ControlMessage::Error {
                code: "profile_disabled".into(),
                message: format!("profile '{profile}' is disabled"),
            }))
            .await;
        return;
    }

    let Ok(terminal_id) = new_terminal_id() else {
        return;
    };

    let (slot_guard, cancel_rx) = match state.sessions.admit(
        terminal_id.clone(),
        payload.session_id.clone(),
        payload.username.clone(),
    ) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = transport
                .write_frame(&Frame::Control(ControlMessage::Error {
                    code: err.code().into(),
                    message: err.to_string(),
                }))
                .await;
            return;
        }
    };

    let dims = ResizePayload::clamped(cols.unwrap_or(80), rows.unwrap_or(24));
    let launch_req = BackendLaunchRequest {
        terminal_id: terminal_id.clone(),
        username: payload.username.clone(),
        profile,
        dims,
    };

    let backend = match state.backends.launch(&launch_req).await {
        Ok(b) => b,
        Err(err) => {
            let _ = transport
                .write_frame(&Frame::Control(ControlMessage::Error {
                    code: "backend_start_failed".into(),
                    message: err.to_string(),
                }))
                .await;
            return;
        }
    };

    let idle_timeout_secs = state.config.idle_timeout_secs(profile);
    let max_lifetime_secs = state.config.max_lifetime_secs(profile);
    let opened = Frame::Control(ControlMessage::SessionOpened {
        terminal_id: terminal_id.clone(),
        profile,
        idle_timeout_secs,
        max_lifetime_secs,
    });
    if transport.write_frame(&opened).await.is_err() {
        let _ = end_process(backend.control).await;
        return;
    }

    let params = SessionParams {
        terminal_id,
        session_id: payload.session_id,
        username: payload.username,
        client_ip: payload.client_ip,
        profile,
        transport_name: "standalone-wss",
        idle_timeout: Duration::from_secs(idle_timeout_secs),
        max_lifetime: Duration::from_secs(max_lifetime_secs),
    };

    let _ = run_session_loop(
        Box::new(source),
        Box::new(transport),
        backend,
        params,
        cancel_rx,
        &state.audit,
        slot_guard,
    )
    .await;
}

/// Loads a `rustls::ServerConfig` from a certificate and a private key, each PEM
/// or DER. uhttpd on OpenWrt makes its own pair as DER.
pub fn load_tls_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<rustls::ServerConfig>, DaemonError> {
    // The first byte of a DER certificate or key: an ASN.1 sequence.
    const DER_SEQUENCE: u8 = 0x30;
    let raw_cert = std::fs::read(cert_path)
        .map_err(|e| DaemonError::Tls(format!("open cert {}: {e}", cert_path.display())))?;
    let certs: Vec<CertificateDer<'static>> = if raw_cert.first() == Some(&DER_SEQUENCE) {
        vec![CertificateDer::from(raw_cert)]
    } else {
        rustls_pemfile::certs(&mut raw_cert.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DaemonError::Tls(format!("parse cert {}: {e}", cert_path.display())))?
    };
    if certs.is_empty() {
        return Err(DaemonError::Tls(format!(
            "no certificates found in {}",
            cert_path.display()
        )));
    }

    let raw_key = std::fs::read(key_path)
        .map_err(|e| DaemonError::Tls(format!("open key {}: {e}", key_path.display())))?;
    let key = if raw_key.first() == Some(&DER_SEQUENCE) {
        PrivateKeyDer::try_from(raw_key)
            .map_err(|e| DaemonError::Tls(format!("parse key {}: {e}", key_path.display())))?
    } else {
        rustls_pemfile::private_key(&mut raw_key.as_slice())
            .map_err(|e| DaemonError::Tls(format!("parse key {}: {e}", key_path.display())))?
            .ok_or_else(|| {
                DaemonError::Tls(format!("no private key found in {}", key_path.display()))
            })?
    };

    let provider = select_tls_crypto_provider()?;
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| DaemonError::Tls(format!("TLS protocol versions error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| DaemonError::Tls(format!("TLS config error: {e}")))?;
    Ok(Arc::new(config))
}

#[cfg(feature = "tls-ring")]
fn select_tls_crypto_provider() -> Result<Arc<rustls::crypto::CryptoProvider>, DaemonError> {
    // `ring` is used on x86_64/aarch64/arm/riscv64 to avoid CMake/NASM build
    // dependencies across OpenWrt cross-compile toolchains.
    #[allow(deprecated)]
    Ok(Arc::new(rustls::crypto::ring::default_provider()))
}

#[cfg(all(not(feature = "tls-ring"), feature = "tls-rustcrypto"))]
fn select_tls_crypto_provider() -> Result<Arc<rustls::crypto::CryptoProvider>, DaemonError> {
    Ok(Arc::new(rustls_rustcrypto::provider()))
}

#[cfg(all(not(feature = "tls-ring"), not(feature = "tls-rustcrypto")))]
fn select_tls_crypto_provider() -> Result<Arc<rustls::crypto::CryptoProvider>, DaemonError> {
    Err(DaemonError::Tls(
        "no TLS crypto provider compiled (enable `tls-ring` or `tls-rustcrypto`)".into(),
    ))
}

/// Serves the standalone HTTPS/WSS router over a mandatory-TLS TCP listener.
pub async fn serve_standalone_tls(
    addr: SocketAddr,
    tls_config: Arc<rustls::ServerConfig>,
    router: Router,
    shutdown: watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    let listener = TcpListener::bind(addr).await?;
    serve_standalone_tls_with_limits(
        listener,
        tls_config,
        router,
        shutdown,
        MAX_HTTP_CONNECTIONS,
        HTTP_HEADER_TIMEOUT,
    )
    .await
}

/// Like [`serve_standalone_tls`], with caller-supplied listener and limits for tests.
pub async fn serve_standalone_tls_with_limits(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    router: Router,
    mut shutdown: watch::Receiver<bool>,
    max_connections: usize,
    header_timeout: Duration,
) -> Result<(), DaemonError> {
    let acceptor = TlsAcceptor::from(tls_config);
    let slots = Arc::new(Semaphore::new(max_connections));
    if let Ok(addr) = listener.local_addr() {
        info!(%addr, "standalone HTTPS/WSS fallback listener active (TLS mandatory)");
    }

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "TLS accept error");
                        tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let app = router.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let handshake = acceptor.accept(tcp);
                    let Ok(Ok(tls_stream)) =
                        tokio::time::timeout(header_timeout, handshake).await
                    else {
                        return;
                    };
                    serve_http_stream(tls_stream, peer, app, header_timeout).await;
                });
            }
        }
    }
    Ok(())
}

/// Serves the standalone HTTP/WS router over a Unix socket (behind `nginx`/`caddy` HTTPS).
pub async fn serve_standalone_unix(
    socket_path: &Path,
    mode: u32,
    router: Router,
    shutdown: watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    serve_standalone_unix_with_limits(
        socket_path,
        mode,
        router,
        shutdown,
        MAX_HTTP_CONNECTIONS,
        HTTP_HEADER_TIMEOUT,
    )
    .await
}

/// Like [`serve_standalone_unix`], with caller-supplied limits for tests.
pub async fn serve_standalone_unix_with_limits(
    socket_path: &Path,
    mode: u32,
    router: Router,
    mut shutdown: watch::Receiver<bool>,
    max_connections: usize,
    header_timeout: Duration,
) -> Result<(), DaemonError> {
    let listener = bind_unix_socket(socket_path, mode)?;
    info!(
        socket = %socket_path.display(),
        "standalone reverse-proxy Unix socket listener active (zero TCP ports)"
    );

    let local_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let slots = Arc::new(Semaphore::new(max_connections));
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "standalone Unix accept error");
                        tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    continue;
                };
                let app = router.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    serve_http_stream(stream, local_peer, app, header_timeout).await;
                });
            }
        }
    }
    Ok(())
}

async fn serve_http_stream<S>(stream: S, peer: SocketAddr, router: Router, header_timeout: Duration)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
        let mut req = req.map(Body::new);
        req.extensions_mut().insert(ConnectInfo(peer));
        let app = router.clone();
        async move { app.oneshot(req).await }
    });
    let mut builder = AutoConnBuilder::new(TokioExecutor::new()).http1_only();
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout);
    let _ = builder.serve_connection_with_upgrades(io, svc).await;
}

fn authenticate_cookie_only(
    state: &StandaloneState,
    headers: &HeaderMap,
) -> Option<StandaloneSession> {
    let cookie = extract_session_cookie(headers)?;
    let mut store = state
        .http_sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    store.retain(|_, s| s.expires_at > now);
    store.get(&cookie).cloned()
}

fn authenticate_cookie_and_csrf(
    state: &StandaloneState,
    headers: &HeaderMap,
) -> Option<(String, StandaloneSession)> {
    let cookie = extract_session_cookie(headers)?;
    let provided_csrf = headers.get(CSRF_HEADER_NAME)?.to_str().ok()?;
    let sess = authenticate_cookie_only(state, headers)?;
    if sess.csrf.len() != provided_csrf.len() {
        return None;
    }
    if !bool::from(sess.csrf.as_bytes().ct_eq(provided_csrf.as_bytes())) {
        return None;
    }
    Some((cookie, sess))
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
            if !val.is_empty() && val.len() <= 128 {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// Validates `Host` against `allowed_hosts` (if non-empty) and verifies `Origin`
/// matches `https://<host>` when present (or mandatory if `require_origin`).
pub fn validate_host_and_origin(
    headers: &HeaderMap,
    allowed_hosts: &[String],
    require_origin: bool,
) -> bool {
    let Some(host_raw) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some((host_only, host_port)) = parse_host_header(host_raw) else {
        return false;
    };
    if !allowed_hosts.is_empty()
        && !allowed_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host_only))
    {
        return false;
    }

    let Some(origin_raw) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return !require_origin;
    };

    // Require HTTPS origin in standalone/TLS mode.
    let Some(origin_authority) = origin_raw.strip_prefix("https://") else {
        return false;
    };
    if origin_authority.contains('/')
        || origin_authority.contains('@')
        || origin_authority.contains('?')
    {
        return false;
    }
    let Some((origin_host, origin_port)) = parse_host_header(origin_authority) else {
        return false;
    };

    let effective_host_port = host_port.unwrap_or(443);
    let effective_origin_port = origin_port.unwrap_or(443);
    host_only.eq_ignore_ascii_case(origin_host) && effective_host_port == effective_origin_port
}

fn parse_host_header(raw: &str) -> Option<(&str, Option<u16>)> {
    if raw.is_empty()
        || raw.len() > 255
        || raw
            .bytes()
            .any(|b| b <= 0x20 || matches!(b, b'/' | b'\\' | b'@'))
    {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']')?;
        if addr.is_empty() {
            return None;
        }
        let port = if tail.is_empty() {
            None
        } else {
            let p: u16 = tail.strip_prefix(':')?.parse().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        };
        return Some((&raw[..addr.len() + 2], port));
    }

    if let Some((h, p_str)) = raw.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return None;
        }
        let p: u16 = p_str.parse().ok()?;
        if p == 0 {
            return None;
        }
        Some((h, Some(p)))
    } else {
        Some((raw, None))
    }
}

fn json_error(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "ok": false, "error": msg }))).into_response()
}

fn random_hex(num_bytes: usize) -> Result<String, std::io::Error> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::getrandom(&mut buf).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(hex::encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_same_origin_https_and_rejects_cswsh() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("router.lan:8443"));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://router.lan:8443"),
        );
        assert!(validate_host_and_origin(&h, &["router.lan".into()], true));

        // Plaintext HTTP origin rejected
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://router.lan:8443"),
        );
        assert!(!validate_host_and_origin(&h, &["router.lan".into()], true));

        // Cross-site origin rejected
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(!validate_host_and_origin(&h, &["router.lan".into()], true));

        // Missing Origin rejected when required (WebSocket / POST)
        h.remove(header::ORIGIN);
        assert!(!validate_host_and_origin(&h, &["router.lan".into()], true));

        // Disallowed Host rejected (DNS rebinding)
        h.insert(header::HOST, HeaderValue::from_static("rebind.evil:8443"));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://rebind.evil:8443"),
        );
        assert!(!validate_host_and_origin(&h, &["router.lan".into()], true));
    }
}
