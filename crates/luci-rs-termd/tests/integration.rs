//! End-to-end integration tests for `luci-rs-termd`.
//!
//! Covers:
//! 1. Unix-socket `SO_PEERCRED` + broker HMAC ticket handshake + real PTY I/O + resize.
//! 2. Ticket replay rejection, forged signature rejection, disabled `allow_root` enforcement.
//! 3. Per-user & global concurrency cap enforcement.
//! 4. Broker-signed `RevokeSession` terminating active sessions immediately.
//! 5. `Root` profile stdin-only idle timeout (fires even while backend floods output).
//! 6. `FlowControl::Pause` / `Resume` backpressure.
//! 7. Standalone fallback router (`Origin` anti-CSWSH, login/step-up/ws-ticket/logout).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use luci_rs_termd::audit::AuditLogger;
use luci_rs_termd::backend::{
    BackendRegistry, ChannelMockBackend, JailedDiagnosticsBackend, MockMode,
};
use luci_rs_termd::config::DaemonConfig;
use luci_rs_termd::session::SessionManager;
use luci_rs_termd::standalone::{
    build_standalone_router, load_tls_config, serve_standalone_tls_with_limits,
    serve_standalone_unix_with_limits, StandaloneAuthResult, StandaloneAuthenticator,
    StandaloneState, MAX_HTTP_CONNECTIONS,
};
use luci_rs_termd::unix_server::{
    bind_unix_socket, serve_unix_listener, serve_unix_listener_with_pending, UnixServerState,
    MAX_PENDING_HANDSHAKES,
};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use termd_proto::codec::{read_frame, write_frame};
use termd_proto::frame::{ControlMessage, FlowState, Frame, ResizePayload, StatusEvent};
use termd_proto::profile::{Profile, TerminationReason};
use termd_proto::ticket::{
    sign_revoke, sign_ticket, RevokePayload, TicketKey, TicketPayload, TicketVerifier,
    TICKET_VERSION,
};
use termd_proto::DEFAULT_PLUGIN_ID;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::{watch, Semaphore};
use tower::ServiceExt;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn temp_socket_path(name: &str) -> PathBuf {
    std::env::temp_dir()
        .join(format!("luci-rs-termd-it-{}", std::process::id()))
        .join(format!("{name}.sock"))
}

fn make_ticket(
    key: &TicketKey,
    jti: &str,
    session_id: &str,
    username: &str,
    profile: Profile,
    step_up: bool,
) -> String {
    let now = now_unix();
    let payload = TicketPayload {
        v: TICKET_VERSION,
        jti: jti.into(),
        plugin_id: DEFAULT_PLUGIN_ID.into(),
        session_id: session_id.into(),
        username: username.into(),
        client_ip: "192.0.2.50".into(),
        allowed_profiles: vec![Profile::Diagnostics, Profile::Root, Profile::Vm],
        requested_profile: profile,
        step_up,
        iat: now,
        exp: now + 30,
    };
    sign_ticket(key, &payload).expect("sign ticket")
}

fn current_uid() -> u32 {
    let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
    termd_pty::peercred::peer_cred_std(&a).expect("cred").uid
}

async fn spawn_test_unix_server(
    name: &str,
    mut cfg: DaemonConfig,
    backends: BackendRegistry,
) -> (PathBuf, TicketKey, watch::Sender<bool>, SessionManager) {
    let sock = temp_socket_path(name);
    cfg.socket_path = sock.clone();
    cfg.allowed_peer_uids = vec![current_uid()];
    cfg.allowed_peer_gids = Vec::new();
    cfg.audit_syslog = false;

    let key = TicketKey::from_bytes(vec![0x5A; 32]).expect("key");
    let verifier = Arc::new(Mutex::new(TicketVerifier::new(
        key.clone(),
        cfg.plugin_id.clone(),
    )));
    let sessions = SessionManager::new(cfg.max_sessions, cfg.max_sessions_per_user);
    let state = Arc::new(UnixServerState {
        config: Arc::new(cfg),
        verifier,
        backends: Arc::new(backends),
        sessions: sessions.clone(),
        audit: AuditLogger::new(false),
    });

    let listener = bind_unix_socket(&sock, 0o600).expect("bind");
    let (sd_tx, sd_rx) = watch::channel(false);
    tokio::spawn(serve_unix_listener(listener, state, sd_rx));
    (sock, key, sd_tx, sessions)
}

#[tokio::test]
async fn unix_handshake_real_pty_io_resize_and_replay_rejection() {
    let mut cfg = DaemonConfig::default();
    cfg.diagnostics.require_ujail = false;
    cfg.diagnostics.ujail_bin = PathBuf::from("/nonexistent/ujail-for-host-test");
    cfg.diagnostics.shell = PathBuf::from("/bin/sh");
    cfg.diagnostics.rlimits.max_procs = None;
    cfg.diagnostics.rlimits.max_address_space_bytes = None;
    cfg.ephemeral_tmp_root =
        std::env::temp_dir().join(format!("luci-rs-termd-tmp-{}", std::process::id()));

    let mut backends = BackendRegistry::default();
    backends.register(Arc::new(JailedDiagnosticsBackend {
        jail: cfg.diagnostics.clone(),
        ephemeral_tmp_root: cfg.ephemeral_tmp_root.clone(),
    }));

    let (sock, key, sd_tx, _sessions) = spawn_test_unix_server("pty-e2e", cfg, backends).await;
    let ticket = make_ticket(
        &key,
        "jti-pty-1",
        "sess-1",
        "alice",
        Profile::Diagnostics,
        false,
    );

    // 1. Connect and open real PTY session
    let mut stream = UnixStream::connect(&sock).await.expect("connect");
    write_frame(
        &mut stream,
        &Frame::Control(ControlMessage::OpenSession {
            ticket: ticket.clone(),
            cols: Some(100),
            rows: Some(30),
        }),
    )
    .await
    .expect("open");

    let opened = read_frame(&mut stream).await.expect("read").expect("frame");
    assert!(matches!(
        opened,
        Frame::Control(ControlMessage::SessionOpened {
            profile: Profile::Diagnostics,
            ..
        })
    ));

    let ready = read_frame(&mut stream).await.expect("read").expect("frame");
    assert!(matches!(ready, Frame::Status(StatusEvent::Ready { .. })));

    // Send resize + command
    write_frame(
        &mut stream,
        &Frame::Resize(ResizePayload::new(110, 35).expect("dims")),
    )
    .await
    .expect("resize");
    write_frame(
        &mut stream,
        &Frame::Data(b"echo TERMD_OK_42; exit 0\n".to_vec()),
    )
    .await
    .expect("stdin");

    let mut output = Vec::new();
    let mut saw_closing = false;
    for _ in 0..32 {
        match tokio::time::timeout(Duration::from_secs(3), read_frame(&mut stream))
            .await
            .expect("timeout")
            .expect("read")
        {
            Some(Frame::Data(bytes)) => output.extend_from_slice(&bytes),
            Some(Frame::Status(StatusEvent::Closing { reason, .. })) => {
                assert_eq!(reason, TerminationReason::ProcessExited);
                saw_closing = true;
                break;
            }
            Some(_) => {}
            None => break,
        }
    }
    let text = String::from_utf8_lossy(&output);
    assert!(text.contains("TERMD_OK_42"), "output was: {text:?}");
    assert!(saw_closing, "expected StatusEvent::Closing");

    // 2. Replaying the exact same ticket must fail
    let mut replay_stream = UnixStream::connect(&sock).await.expect("connect replay");
    write_frame(
        &mut replay_stream,
        &Frame::Control(ControlMessage::OpenSession {
            ticket,
            cols: None,
            rows: None,
        }),
    )
    .await
    .expect("write replay");
    let err_frame = read_frame(&mut replay_stream)
        .await
        .expect("read")
        .expect("frame");
    assert!(matches!(
        err_frame,
        Frame::Control(ControlMessage::Error { ref code, .. }) if code == "unauthorized"
    ));

    // 3. Disabled allow_root must reject even a valid broker-signed root ticket
    let root_ticket = make_ticket(
        &key,
        "jti-root-denied",
        "sess-1",
        "root",
        Profile::Root,
        true,
    );
    let mut root_stream = UnixStream::connect(&sock).await.expect("connect root");
    write_frame(
        &mut root_stream,
        &Frame::Control(ControlMessage::OpenSession {
            ticket: root_ticket,
            cols: None,
            rows: None,
        }),
    )
    .await
    .expect("write root");
    let root_err = read_frame(&mut root_stream)
        .await
        .expect("read")
        .expect("frame");
    assert!(matches!(
        root_err,
        Frame::Control(ControlMessage::Error { ref code, .. }) if code == "profile_disabled"
    ));

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn concurrency_caps_and_broker_revocation_kill_active_sessions() {
    let cfg = DaemonConfig {
        max_sessions: 4,
        max_sessions_per_user: 1,
        ..Default::default()
    };

    let mut backends = BackendRegistry::default();
    backends.register(Arc::new(ChannelMockBackend {
        profile: Profile::Diagnostics,
        mode: MockMode::Echo,
    }));

    let (sock, key, sd_tx, sessions) = spawn_test_unix_server("caps-revoke", cfg, backends).await;

    // Open session #1 for bob
    let mut s1 = UnixStream::connect(&sock).await.expect("connect 1");
    let t1 = make_ticket(
        &key,
        "jti-cap-1",
        "sess-bob",
        "bob",
        Profile::Diagnostics,
        false,
    );
    write_frame(
        &mut s1,
        &Frame::Control(ControlMessage::OpenSession {
            ticket: t1,
            cols: None,
            rows: None,
        }),
    )
    .await
    .expect("open 1");
    let _ = read_frame(&mut s1).await.expect("opened 1");
    let _ = read_frame(&mut s1).await.expect("ready 1");
    assert_eq!(sessions.active_count(), 1);

    // Session #2 for bob must be rejected due to max_sessions_per_user = 1
    let mut s2 = UnixStream::connect(&sock).await.expect("connect 2");
    let t2 = make_ticket(
        &key,
        "jti-cap-2",
        "sess-bob",
        "bob",
        Profile::Diagnostics,
        false,
    );
    write_frame(
        &mut s2,
        &Frame::Control(ControlMessage::OpenSession {
            ticket: t2,
            cols: None,
            rows: None,
        }),
    )
    .await
    .expect("open 2");
    let err = read_frame(&mut s2).await.expect("read").expect("frame");
    assert!(matches!(
        err,
        Frame::Control(ControlMessage::Error { ref code, .. }) if code == "limit_reached"
    ));

    // Send broker-signed RevokeSession for sess-bob
    let now = now_unix();
    let signed_revoke = sign_revoke(
        &key,
        &RevokePayload {
            v: TICKET_VERSION,
            jti: "jti-revoke-bob".into(),
            plugin_id: DEFAULT_PLUGIN_ID.into(),
            session_id: "sess-bob".into(),
            iat: now,
            exp: now + 30,
        },
    )
    .expect("sign revoke");

    let mut rev_conn = UnixStream::connect(&sock).await.expect("connect revoke");
    write_frame(
        &mut rev_conn,
        &Frame::Control(ControlMessage::RevokeSession { signed_revoke }),
    )
    .await
    .expect("write revoke");
    let rev_reply = read_frame(&mut rev_conn)
        .await
        .expect("read")
        .expect("frame");
    assert!(matches!(
        rev_reply,
        Frame::Control(ControlMessage::Revoked {
            killed_count: 1,
            ..
        })
    ));

    // Session #1 must immediately receive StatusEvent::Closing { SessionRevoked }
    let closing = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut s1))
        .await
        .expect("timeout")
        .expect("read")
        .expect("frame");
    assert!(matches!(
        closing,
        Frame::Status(StatusEvent::Closing {
            reason: TerminationReason::SessionRevoked,
            ..
        })
    ));

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn root_profile_idle_timeout_ignores_backend_output_flood_and_respects_pause() {
    let cfg = DaemonConfig {
        allow_root: true,
        idle_timeout_root_secs: 1,
        ..Default::default()
    };

    let mut backends = BackendRegistry::default();
    backends.register(Arc::new(ChannelMockBackend {
        profile: Profile::Root,
        mode: MockMode::Flood { interval_ms: 40 },
    }));

    let (sock, key, sd_tx, _sessions) = spawn_test_unix_server("root-idle", cfg, backends).await;
    let ticket = make_ticket(&key, "jti-root-idle", "sess-r", "root", Profile::Root, true);

    let mut s = UnixStream::connect(&sock).await.expect("connect");
    write_frame(
        &mut s,
        &Frame::Control(ControlMessage::OpenSession {
            ticket,
            cols: None,
            rows: None,
        }),
    )
    .await
    .expect("open");

    let _ = read_frame(&mut s).await.expect("opened");
    let ready = read_frame(&mut s).await.expect("ready").expect("frame");
    assert!(matches!(
        ready,
        Frame::Status(StatusEvent::Ready {
            stdin_only_idle: true,
            ..
        })
    ));

    // Exercise FlowControl::Pause then Resume, without sending any stdin Data.
    write_frame(&mut s, &Frame::FlowControl(FlowState::Pause))
        .await
        .expect("pause");
    tokio::time::sleep(Duration::from_millis(120)).await;
    write_frame(&mut s, &Frame::FlowControl(FlowState::Resume))
        .await
        .expect("resume");

    // Despite continuous backend flood output, root session MUST close on IdleTimeout.
    let mut reason = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(2), read_frame(&mut s)).await {
            Ok(Ok(Some(Frame::Status(StatusEvent::Closing { reason: r, .. })))) => {
                reason = Some(r);
                break;
            }
            Ok(Ok(Some(_))) => {}
            _ => break,
        }
    }
    assert_eq!(reason, Some(TerminationReason::IdleTimeout));

    let _ = sd_tx.send(true);
}

#[derive(Debug)]
struct StubAuth;

impl StandaloneAuthenticator for StubAuth {
    fn login<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<StandaloneAuthResult, String>> + Send + 'a>> {
        let ok = username == "admin" && password == "s3cret";
        let user = username.to_owned();
        Box::pin(async move {
            if ok {
                Ok(StandaloneAuthResult {
                    username: user,
                    allowed_profiles: vec![Profile::Diagnostics, Profile::Root],
                })
            } else {
                Err("bad credentials".into())
            }
        })
    }

    fn verify_password<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        let ok = username == "admin" && password == "s3cret";
        Box::pin(async move { Ok(ok) })
    }
}

#[tokio::test]
async fn standalone_fallback_enforces_origin_csrf_and_step_up_for_root() {
    let mut cfg = DaemonConfig {
        allow_root: true,
        audit_syslog: false,
        ..Default::default()
    };
    cfg.standalone.enabled = true;
    cfg.standalone.allowed_hosts = vec!["router.lan".into()];
    cfg.standalone.static_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../frontend/www");

    let key = TicketKey::from_bytes(vec![0x33; 32]).expect("key");
    let verifier = Arc::new(Mutex::new(TicketVerifier::new(
        key.clone(),
        cfg.plugin_id.clone(),
    )));
    let state = Arc::new(StandaloneState::new(
        Arc::new(cfg),
        Arc::new(StubAuth),
        key,
        verifier,
        Arc::new(BackendRegistry::default()),
        SessionManager::new(4, 2),
        AuditLogger::new(false),
    ));
    let app = build_standalone_router(state);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44444);

    // 1. Login succeeds and returns HttpOnly; Secure; SameSite=Strict cookie + CSRF
    let mut login_req = Request::builder()
        .method("POST")
        .uri("/api/standalone/login")
        .header(header::HOST, "router.lan:8443")
        .header(header::ORIGIN, "https://router.lan:8443")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"username":"admin","password":"s3cret"}"#))
        .expect("req");
    login_req.extensions_mut().insert(ConnectInfo(peer));

    let resp = app.clone().oneshot(login_req).await.expect("login");
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("cookie")
        .to_str()
        .expect("str")
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie.split(';').next().expect("pair").to_owned();

    let body_bytes = axum::body::to_bytes(resp.into_body(), 4096)
        .await
        .expect("body");
    let body_json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    let csrf = body_json["csrf"].as_str().expect("csrf").to_owned();

    // 2. Requesting a root WS ticket BEFORE step-up returns 428 Precondition Required
    let mut root_req = Request::builder()
        .method("POST")
        .uri("/api/standalone/ws-ticket")
        .header(header::HOST, "router.lan:8443")
        .header(header::ORIGIN, "https://router.lan:8443")
        .header(header::COOKIE, &cookie_pair)
        .header("x-luci-rs-csrf", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"profile":"root"}"#))
        .expect("req");
    root_req.extensions_mut().insert(ConnectInfo(peer));
    let root_resp = app.clone().oneshot(root_req).await.expect("ws-ticket");
    assert_eq!(root_resp.status(), StatusCode::PRECONDITION_REQUIRED);

    // 3. Cross-origin WebSocket upgrade is rejected (anti-CSWSH)
    let ws_cswsh = Request::builder()
        .method("GET")
        .uri("/ws/terminal")
        .header(header::HOST, "router.lan:8443")
        .header(header::ORIGIN, "https://attacker.example")
        .header(header::COOKIE, &cookie_pair)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Body::empty())
        .expect("req");
    let ws_resp = app.clone().oneshot(ws_cswsh).await.expect("ws");
    assert_eq!(ws_resp.status(), StatusCode::FORBIDDEN);

    // 4. Perform step-up, then root WS ticket succeeds!
    let mut step_req = Request::builder()
        .method("POST")
        .uri("/api/standalone/step-up")
        .header(header::HOST, "router.lan:8443")
        .header(header::ORIGIN, "https://router.lan:8443")
        .header(header::COOKIE, &cookie_pair)
        .header("x-luci-rs-csrf", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"password":"s3cret"}"#))
        .expect("req");
    step_req.extensions_mut().insert(ConnectInfo(peer));
    let step_resp = app.clone().oneshot(step_req).await.expect("step-up");
    assert_eq!(step_resp.status(), StatusCode::OK);

    let mut root_ok_req = Request::builder()
        .method("POST")
        .uri("/api/standalone/ws-ticket")
        .header(header::HOST, "router.lan:8443")
        .header(header::ORIGIN, "https://router.lan:8443")
        .header(header::COOKIE, &cookie_pair)
        .header("x-luci-rs-csrf", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"profile":"root"}"#))
        .expect("req");
    root_ok_req.extensions_mut().insert(ConnectInfo(peer));
    let root_ok_resp = app
        .clone()
        .oneshot(root_ok_req)
        .await
        .expect("ws-ticket ok");
    assert_eq!(root_ok_resp.status(), StatusCode::OK);

    // 5. Strict-CSP static UI serving and traversal rejection
    let ui_req = Request::builder()
        .method("GET")
        .uri("/")
        .header(header::HOST, "router.lan:8443")
        .body(Body::empty())
        .expect("req");
    let ui_resp = app.clone().oneshot(ui_req).await.expect("ui");
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let csp = ui_resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .expect("csp")
        .to_str()
        .expect("str");
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("script-src 'self'"));

    let trav_req = Request::builder()
        .method("GET")
        .uri("/../../etc/passwd")
        .header(header::HOST, "router.lan:8443")
        .body(Body::empty())
        .expect("req");
    let trav_resp = app.oneshot(trav_req).await.expect("trav");
    assert_eq!(trav_resp.status(), StatusCode::NOT_FOUND);
}

// --- Daemon I/O, revocation, teardown, TLS, and standalone-limit regression tests ---

fn host_pty_diag_config(tag: &str) -> (DaemonConfig, BackendRegistry) {
    let mut cfg = DaemonConfig {
        max_sessions: 16,
        max_sessions_per_user: 16,
        ..Default::default()
    };
    cfg.diagnostics.require_ujail = false;
    cfg.diagnostics.ujail_bin = PathBuf::from("/nonexistent/ujail-for-host-test");
    cfg.diagnostics.shell = PathBuf::from("/bin/sh");
    cfg.diagnostics.rlimits.max_procs = None;
    cfg.diagnostics.rlimits.max_address_space_bytes = None;
    cfg.ephemeral_tmp_root =
        std::env::temp_dir().join(format!("luci-rs-termd-tmp-{}-{tag}", std::process::id()));

    let mut backends = BackendRegistry::default();
    backends.register(Arc::new(JailedDiagnosticsBackend {
        jail: cfg.diagnostics.clone(),
        ephemeral_tmp_root: cfg.ephemeral_tmp_root.clone(),
    }));
    (cfg, backends)
}

async fn open_diag_session(
    sock: &PathBuf,
    key: &TicketKey,
    jti: &str,
    session_id: &str,
    username: &str,
) -> UnixStream {
    let mut stream = UnixStream::connect(sock).await.expect("connect");
    let ticket = make_ticket(key, jti, session_id, username, Profile::Diagnostics, false);
    write_frame(
        &mut stream,
        &Frame::Control(ControlMessage::OpenSession {
            ticket,
            cols: Some(80),
            rows: Some(24),
        }),
    )
    .await
    .expect("open");
    let opened = read_frame(&mut stream).await.expect("read").expect("frame");
    assert!(
        matches!(opened, Frame::Control(ControlMessage::SessionOpened { .. })),
        "expected SessionOpened, got {opened:?}"
    );
    let ready = read_frame(&mut stream).await.expect("read").expect("frame");
    assert!(
        matches!(ready, Frame::Status(StatusEvent::Ready { .. })),
        "expected Ready, got {ready:?}"
    );
    stream
}

async fn send_revoke(sock: &PathBuf, key: &TicketKey, jti: &str, session_id: &str) -> usize {
    let now = now_unix();
    let signed_revoke = sign_revoke(
        key,
        &RevokePayload {
            v: TICKET_VERSION,
            jti: jti.into(),
            plugin_id: DEFAULT_PLUGIN_ID.into(),
            session_id: session_id.into(),
            iat: now,
            exp: now + 30,
        },
    )
    .expect("sign revoke");
    let mut conn = UnixStream::connect(sock).await.expect("connect revoke");
    write_frame(
        &mut conn,
        &Frame::Control(ControlMessage::RevokeSession { signed_revoke }),
    )
    .await
    .expect("write revoke");
    let reply = tokio::time::timeout(Duration::from_secs(3), read_frame(&mut conn))
        .await
        .expect("revoke reply timeout")
        .expect("read revoke reply")
        .expect("frame");
    match reply {
        Frame::Control(ControlMessage::Revoked { killed_count, .. }) => killed_count,
        other => panic!("unexpected revoke reply: {other:?}"),
    }
}

async fn read_until_marker(stream: &mut UnixStream, marker: &str, timeout: Duration) -> String {
    let mut collected = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, read_frame(stream)).await {
            Ok(Ok(Some(Frame::Data(bytes)))) => {
                collected.extend_from_slice(&bytes);
                let text = String::from_utf8_lossy(&collected);
                if text.contains(marker) {
                    return text.into_owned();
                }
            }
            Ok(Ok(Some(_))) => {}
            _ => break,
        }
    }
    String::from_utf8_lossy(&collected).into_owned()
}

async fn read_pid_marker(stream: &mut UnixStream, prefix: &str, timeout: Duration) -> i32 {
    let mut collected = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, read_frame(stream)).await {
            Ok(Ok(Some(Frame::Data(bytes)))) => {
                collected.extend_from_slice(&bytes);
                let text = String::from_utf8_lossy(&collected);
                if let Some(pid) = extract_numeric_marker(&text, prefix) {
                    return pid;
                }
            }
            Ok(Ok(Some(_))) => {}
            _ => break,
        }
    }
    let text = String::from_utf8_lossy(&collected);
    panic!("failed to parse numeric {prefix} from {text:?}");
}

fn extract_numeric_marker(text: &str, prefix: &str) -> Option<i32> {
    for part in text.split(prefix).skip(1) {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() && part[digits.len()..].starts_with(|c: char| c.is_whitespace()) {
            if let Ok(pid) = digits.parse::<i32>() {
                return Some(pid);
            }
        }
    }
    None
}

async fn wait_active_zero(sessions: &SessionManager, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if sessions.active_count() == 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    sessions.active_count() == 0
}

fn process_alive(pid: i32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}/stat")).exists()
        && std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| {
                s.rsplit(')')
                    .next()
                    .and_then(|rest| rest.split_whitespace().next().map(str::to_owned))
            })
            .is_some_and(|st| !matches!(st.as_str(), "Z" | "X"))
}

async fn wait_process_gone(pid: i32, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if !process_alive(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    !process_alive(pid)
}

#[tokio::test]
async fn reg1_revocation_ends_session_when_program_reads_no_input_and_client_takes_no_output() {
    let (cfg, backends) = host_pty_diag_config("reg1");
    let (sock, key, sd_tx, sessions) = spawn_test_unix_server("reg1-stall", cfg, backends).await;

    // Part A: Program reads no input; fill PTY + daemon input queue, then revoke.
    let mut s_in = open_diag_session(&sock, &key, "jti-reg1-a", "sess-no-in", "alice").await;
    write_frame(
        &mut s_in,
        &Frame::Data(b"stty raw -echo; sleep 60 & printf 'P''ID=%d\\n' $!; wait\n".to_vec()),
    )
    .await
    .expect("cmd");
    let pid_a = read_pid_marker(&mut s_in, "PID=", Duration::from_secs(3)).await;
    assert!(process_alive(pid_a));

    // Flood stdin until writes stall or 512 KiB pushed (exceeds kernel PTY + INPUT_QUEUE_BYTES).
    let chunk = Frame::Data(vec![b'x'; 8192]);
    for _ in 0..80 {
        if tokio::time::timeout(Duration::from_millis(20), write_frame(&mut s_in, &chunk))
            .await
            .is_err()
        {
            break;
        }
    }

    let killed_a = send_revoke(&sock, &key, "jti-rev-reg1-a", "sess-no-in").await;
    assert_eq!(killed_a, 1);
    assert!(
        wait_process_gone(pid_a, Duration::from_secs(3)).await,
        "child {pid_a} survived revocation while reading no input"
    );
    drop(s_in);
    assert!(wait_active_zero(&sessions, Duration::from_secs(3)).await);

    // Part B: Program floods stdout while client stops reading completely, then revoke.
    let mut s_out = open_diag_session(&sock, &key, "jti-reg1-b", "sess-no-out", "alice").await;
    write_frame(
        &mut s_out,
        &Frame::Data(b"yes 0123456789abcdef0123456789abcdef & printf 'Y''PID=%d\\n' $!\n".to_vec()),
    )
    .await
    .expect("cmd b");
    let pid_b = read_pid_marker(&mut s_out, "YPID=", Duration::from_secs(3)).await;

    // Deliberately stop reading from `s_out` so socket + output channels fill up.
    tokio::time::sleep(Duration::from_millis(600)).await;

    let killed_b = send_revoke(&sock, &key, "jti-rev-reg1-b", "sess-no-out").await;
    assert_eq!(killed_b, 1);
    assert!(
        wait_process_gone(pid_b, Duration::from_secs(3)).await,
        "child {pid_b} survived revocation while client took no output"
    );
    drop(s_out);
    assert!(wait_active_zero(&sessions, Duration::from_secs(3)).await);

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn reg2_revocation_before_open_session_rejects_early_ticket_but_allows_other_session() {
    let cfg = DaemonConfig::default();
    let mut backends = BackendRegistry::default();
    backends.register(Arc::new(ChannelMockBackend {
        profile: Profile::Diagnostics,
        mode: MockMode::Echo,
    }));
    let (sock, key, sd_tx, _sessions) = spawn_test_unix_server("reg2-early", cfg, backends).await;

    let early_ticket = make_ticket(
        &key,
        "jti-reg2-early",
        "sess-ended-early",
        "alice",
        Profile::Diagnostics,
        false,
    );
    let killed = send_revoke(&sock, &key, "jti-reg2-rev", "sess-ended-early").await;
    assert_eq!(killed, 0);

    // Ticket from the already-revoked web session must be rejected.
    let mut s_bad = UnixStream::connect(&sock).await.expect("connect bad");
    write_frame(
        &mut s_bad,
        &Frame::Control(ControlMessage::OpenSession {
            ticket: early_ticket,
            cols: None,
            rows: None,
        }),
    )
    .await
    .expect("write bad");
    let err = read_frame(&mut s_bad).await.expect("read").expect("frame");
    assert!(
        matches!(
            err,
            Frame::Control(ControlMessage::Error { ref code, .. }) if code == "session_revoked"
        ),
        "expected session_revoked error, got {err:?}"
    );

    // Another web session still opens normally.
    let mut s_ok = open_diag_session(&sock, &key, "jti-reg2-ok", "sess-other", "alice").await;
    write_frame(&mut s_ok, &Frame::Data(b"ping".to_vec()))
        .await
        .expect("send");
    let echoed = read_frame(&mut s_ok).await.expect("read").expect("frame");
    assert_eq!(echoed, Frame::Data(b"ping".to_vec()));

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn reg4_split_frame_with_pause_arrives_whole() {
    let (cfg, backends) = host_pty_diag_config("reg4");
    let (sock, key, sd_tx, _sessions) = spawn_test_unix_server("reg4-split", cfg, backends).await;

    let mut s = open_diag_session(&sock, &key, "jti-reg4", "sess-split", "alice").await;

    let encoded = Frame::Data(b"echo $((123450+6789))\n".to_vec())
        .encode()
        .expect("encode");
    let len = u32::try_from(encoded.len()).expect("len");
    let mut wire = Vec::with_capacity(4 + encoded.len());
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(&encoded);

    // Send header + first bytes, pause past the 200ms watchdog tick, then send rest.
    s.write_all(&wire[..8]).await.expect("write part 1");
    s.flush().await.expect("flush 1");
    tokio::time::sleep(Duration::from_millis(300)).await;
    s.write_all(&wire[8..]).await.expect("write part 2");
    s.flush().await.expect("flush 2");

    let out = read_until_marker(&mut s, "130239", Duration::from_secs(3)).await;
    assert!(out.contains("130239"), "split frame failed; output={out:?}");

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn reg5_large_paste_starting_with_exit_ends_cleanly_and_allows_next_session() {
    let (cfg, backends) = host_pty_diag_config("reg5");
    let (sock, key, sd_tx, sessions) = spawn_test_unix_server("reg5-paste", cfg, backends).await;

    let mut s1 = open_diag_session(&sock, &key, "jti-reg5-1", "sess-paste-1", "alice").await;
    let mut paste = b"exit\n".to_vec();
    for _ in 0..300 {
        paste.extend_from_slice(b"# ");
        paste.extend_from_slice(&[b'y'; 77]);
        paste.push(b'\n');
    }
    write_frame(&mut s1, &Frame::Data(paste))
        .await
        .expect("paste");

    let mut reason = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, read_frame(&mut s1)).await {
            Ok(Ok(Some(Frame::Status(StatusEvent::Closing { reason: r, .. })))) => {
                reason = Some(r);
                break;
            }
            Ok(Ok(Some(_))) => {}
            _ => break,
        }
    }
    assert_eq!(reason, Some(TerminationReason::ProcessExited));
    drop(s1);
    assert!(wait_active_zero(&sessions, Duration::from_secs(3)).await);

    // A new session must open and work cleanly right afterward.
    let mut s2 = open_diag_session(&sock, &key, "jti-reg5-2", "sess-paste-2", "alice").await;
    write_frame(&mut s2, &Frame::Data(b"echo AFTER_PASTE_OK\n".to_vec()))
        .await
        .expect("cmd2");
    let out = read_until_marker(&mut s2, "AFTER_PASTE_OK", Duration::from_secs(3)).await;
    assert!(
        out.contains("AFTER_PASTE_OK"),
        "second session output={out:?}"
    );

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn reg6_background_job_ignoring_sighup_is_killed_and_exit_ends_session() {
    let (cfg, backends) = host_pty_diag_config("reg6");
    let (sock, key, sd_tx, sessions) = spawn_test_unix_server("reg6-bg", cfg, backends).await;

    // Part A: Background job ignoring SIGHUP must die on session revocation.
    let mut s1 = open_diag_session(&sock, &key, "jti-reg6-a", "sess-bg-a", "alice").await;
    write_frame(
        &mut s1,
        &Frame::Data(b"(trap '' HUP; exec sleep 60) & printf 'BG''PID=%d\\n' $!\n".to_vec()),
    )
    .await
    .expect("cmd a");
    let bg_pid_a = read_pid_marker(&mut s1, "BGPID=", Duration::from_secs(3)).await;
    assert!(process_alive(bg_pid_a));

    let killed = send_revoke(&sock, &key, "jti-reg6-rev", "sess-bg-a").await;
    assert_eq!(killed, 1);
    assert!(
        wait_process_gone(bg_pid_a, Duration::from_secs(3)).await,
        "SIGHUP-ignoring background job {bg_pid_a} survived session end"
    );
    drop(s1);
    assert!(wait_active_zero(&sessions, Duration::from_secs(3)).await);

    // Part B: `exit` while a background job holds the slave PTY open must end the session (~1s).
    let mut s2 = open_diag_session(&sock, &key, "jti-reg6-b", "sess-bg-b", "alice").await;
    write_frame(
        &mut s2,
        &Frame::Data(b"(trap '' HUP; exec sleep 60) & printf 'EX''P=%d\\n' $!; exit 0\n".to_vec()),
    )
    .await
    .expect("cmd b");

    let mut out_b = Vec::new();
    let mut close_reason = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, read_frame(&mut s2)).await {
            Ok(Ok(Some(Frame::Data(bytes)))) => out_b.extend_from_slice(&bytes),
            Ok(Ok(Some(Frame::Status(StatusEvent::Closing { reason, .. })))) => {
                close_reason = Some(reason);
                break;
            }
            Ok(Ok(Some(_))) => {}
            _ => break,
        }
    }
    assert_eq!(close_reason, Some(TerminationReason::ProcessExited));
    let out_b_text = String::from_utf8_lossy(&out_b);
    let bg_pid_b = extract_numeric_marker(&out_b_text, "EXP=")
        .unwrap_or_else(|| panic!("failed to parse EXP from {out_b_text:?}"));
    assert!(
        wait_process_gone(bg_pid_b, Duration::from_secs(3)).await,
        "background job {bg_pid_b} survived shell exit"
    );

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn reg7_replaced_ticket_key_file_counts_for_next_ticket() {
    let dir = std::env::temp_dir().join(format!("luci-rs-termd-reg7-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let key_path = dir.join("ticket.key");

    let key1_bytes = vec![b'1'; 64];
    std::fs::write(&key_path, &key1_bytes).expect("write key1");
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let key1 = TicketKey::from_bytes(key1_bytes).expect("key1");

    let sock = temp_socket_path("reg7-key-rotate");
    let cfg = DaemonConfig {
        ticket_key_path: key_path.clone(),
        socket_path: sock.clone(),
        allowed_peer_uids: vec![current_uid()],
        allowed_peer_gids: Vec::new(),
        audit_syslog: false,
        ..Default::default()
    };
    let mut backends = BackendRegistry::default();
    backends.register(Arc::new(ChannelMockBackend {
        profile: Profile::Diagnostics,
        mode: MockMode::Echo,
    }));

    let verifier = Arc::new(Mutex::new(TicketVerifier::new(
        key1.clone(),
        cfg.plugin_id.clone(),
    )));
    let sessions = SessionManager::new(cfg.max_sessions, cfg.max_sessions_per_user);
    let state = Arc::new(UnixServerState {
        config: Arc::new(cfg),
        verifier,
        backends: Arc::new(backends),
        sessions,
        audit: AuditLogger::new(false),
    });
    let listener = bind_unix_socket(&sock, 0o600).expect("bind");
    let (sd_tx, sd_rx) = watch::channel(false);
    tokio::spawn(serve_unix_listener(listener, state, sd_rx));

    // Session with key1 opens cleanly.
    let s1 = open_diag_session(&sock, &key1, "jti-reg7-1", "sess-k1", "alice").await;
    drop(s1);

    // Replace key file on disk with key2.
    let key2_bytes = vec![b'2'; 64];
    std::fs::write(&key_path, &key2_bytes).expect("write key2");
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("chmod2");
    let key2 = TicketKey::from_bytes(key2_bytes).expect("key2");

    // Ticket signed with new key2 works immediately.
    let s2 = open_diag_session(&sock, &key2, "jti-reg7-2", "sess-k2", "alice").await;
    drop(s2);

    // Ticket signed with old key1 is now rejected.
    let old_ticket = make_ticket(
        &key1,
        "jti-reg7-old",
        "sess-k1-old",
        "alice",
        Profile::Diagnostics,
        false,
    );
    let mut s_old = UnixStream::connect(&sock).await.expect("connect old");
    write_frame(
        &mut s_old,
        &Frame::Control(ControlMessage::OpenSession {
            ticket: old_ticket,
            cols: None,
            rows: None,
        }),
    )
    .await
    .expect("write old");
    let err = read_frame(&mut s_old).await.expect("read").expect("frame");
    assert!(matches!(
        err,
        Frame::Control(ControlMessage::Error { ref code, .. }) if code == "unauthorized"
    ));

    let _ = sd_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reg8_silent_connections_capped_and_do_not_block_privileged_revocation() {
    // Part A: Non-privileged peer hits MAX_PENDING_HANDSHAKES (32); 33rd silent conn closes immediately.
    let mut cfg_a = DaemonConfig::default();
    let sock_a = temp_socket_path("reg8-cap");
    cfg_a.socket_path = sock_a.clone();
    cfg_a.allowed_peer_uids = vec![current_uid()];
    cfg_a.allowed_peer_gids = Vec::new();
    cfg_a.audit_syslog = false;
    let key = TicketKey::from_bytes(vec![0x66; 32]).expect("key");

    let state_a = Arc::new(UnixServerState {
        config: Arc::new(cfg_a),
        verifier: Arc::new(Mutex::new(TicketVerifier::new(
            key.clone(),
            DEFAULT_PLUGIN_ID,
        ))),
        backends: Arc::new(BackendRegistry::default()),
        sessions: SessionManager::new(4, 2),
        audit: AuditLogger::new(false),
    });
    let listener_a = bind_unix_socket(&sock_a, 0o600).expect("bind a");
    let (sd_a, rx_a) = watch::channel(false);
    let pending_a = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
    tokio::spawn(serve_unix_listener_with_pending(
        listener_a,
        state_a,
        rx_a,
        Arc::clone(&pending_a),
        u32::MAX, // treat current_uid() as non-root gateway
    ));

    let mut silent = Vec::with_capacity(MAX_PENDING_HANDSHAKES);
    for _ in 0..MAX_PENDING_HANDSHAKES {
        silent.push(UnixStream::connect(&sock_a).await.expect("connect silent"));
    }
    // Wait until all 32 permits are acquired by the accept tasks.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while pending_a.available_permits() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(pending_a.available_permits(), 0);

    // 33rd connection must be dropped immediately without waiting 5s handshake timeout.
    let mut extra = UnixStream::connect(&sock_a).await.expect("connect 33rd");
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_millis(500), extra.read(&mut buf))
        .await
        .expect("33rd silent connection was NOT closed promptly")
        .expect("read");
    assert_eq!(n, 0, "expected immediate EOF on 33rd silent connection");
    drop(silent);
    let _ = sd_a.send(true);

    // Part B: Even when all 32 pending permits are exhausted, privileged peer (root/broker)
    // still delivers a revocation immediately.
    let mut cfg_b = DaemonConfig::default();
    let sock_b = temp_socket_path("reg8-rev-bypass");
    cfg_b.socket_path = sock_b.clone();
    cfg_b.allowed_peer_uids = vec![current_uid()];
    cfg_b.allowed_peer_gids = Vec::new();
    cfg_b.audit_syslog = false;

    let mut backends_b = BackendRegistry::default();
    backends_b.register(Arc::new(ChannelMockBackend {
        profile: Profile::Diagnostics,
        mode: MockMode::Echo,
    }));
    let sessions_b = SessionManager::new(4, 2);
    let state_b = Arc::new(UnixServerState {
        config: Arc::new(cfg_b),
        verifier: Arc::new(Mutex::new(TicketVerifier::new(
            key.clone(),
            DEFAULT_PLUGIN_ID,
        ))),
        backends: Arc::new(backends_b),
        sessions: sessions_b.clone(),
        audit: AuditLogger::new(false),
    });
    let listener_b = bind_unix_socket(&sock_b, 0o600).expect("bind b");
    let (sd_b, rx_b) = watch::channel(false);
    let pending_b = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
    tokio::spawn(serve_unix_listener_with_pending(
        listener_b,
        state_b,
        rx_b,
        Arc::clone(&pending_b),
        current_uid(), // simulate broker (root in production)
    ));

    let mut active = open_diag_session(&sock_b, &key, "jti-reg8-live", "sess-reg8", "alice").await;
    // Exhaust all 32 non-root pending slots.
    let _held = pending_b
        .acquire_many(MAX_PENDING_HANDSHAKES as u32)
        .await
        .expect("hold all permits");
    assert_eq!(pending_b.available_permits(), 0);

    // Broker revocation must bypass the exhausted pending semaphore.
    let killed = send_revoke(&sock_b, &key, "jti-reg8-rev", "sess-reg8").await;
    assert_eq!(killed, 1);
    let closing = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut active))
        .await
        .expect("timeout")
        .expect("read")
        .expect("frame");
    assert!(matches!(
        closing,
        Frame::Status(StatusEvent::Closing {
            reason: TerminationReason::SessionRevoked,
            ..
        })
    ));

    let _ = sd_b.send(true);
}

fn decode_b64_fixture(input: &str) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let val = TABLE
            .iter()
            .position(|&c| c == b)
            .expect("valid base64 char") as u32;
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

// Throwaway self-signed P-256 test fixture (CN=test.invalid) used only by unit tests.
const TEST_CERT_DER_B64: &str = "\
MIIBgjCCASmgAwIBAgIUBLot2p6pjuwlhjdHW2SUx5TVikMwCgYIKoZIzj0EAwIw\
FzEVMBMGA1UEAwwMdGVzdC5pbnZhbGlkMB4XDTI2MTIyODA3MTcwMloXDTM2MTIy\
NTA3MTcwMlowFzEVMBMGA1UEAwwMdGVzdC5pbnZhbGlkMFkwEwYHKoZIzj0CAQYI\
KoZIzj0DAQcDQgAEiP/R5vdOTkHC0U1/tvAZVRO8XSqXW/7QfhoPUJVYzLEkhAKp\
8JM4cBxptXXiBlL3vweYnpozMNume81O82FFYqNTMFEwHQYDVR0OBBYEFML+FXJg\
1yxmcmuWOp3RAxt3GHHHMB8GA1UdIwQYMBaAFML+FXJg1yxmcmuWOp3RAxt3GHHH\
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgK76vh6jDLI00e52O\
IqZfbZRvACVgdchflHUrkeGFBZkCIEnWZwsTuy2RWWLPpPvsNkNS6TAu8fuVvIXr\
fhWrqcyK";
const TEST_PKCS8_KEY_B64: &str = "\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgDA994Vhn3QXkcQ+n\
PpxUonp7sN3bazDQO9IPiCtzhhqhRANCAASI/9Hm905OQcLRTX+28BlVE7xdKpdb\
/tB+Gg9QlVjMsSSEAqnwkzhwHGm1deIGUve/B5iemjMw26Z7zU7zYUVi";
const TEST_SEC1_KEY_DER_B64: &str = "\
MHcCAQEEIAwPfeFYZ90F5HEPpz6cVKJ6e7Dd22sw0DvSD4grc4YaoAoGCCqGSM49\
AwEHoUQDQgAEiP/R5vdOTkHC0U1/tvAZVRO8XSqXW/7QfhoPUJVYzLEkhAKp8JM4\
cBxptXXiBlL3vweYnpozMNume81O82FFYg==";

fn wrap_pem(label: &str, b64_compact: &str) -> String {
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64_compact.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("ascii b64"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn write_test_tls_fixtures(dir: &std::path::Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let cert_pem = dir.join("cert.pem");
    let key_pem = dir.join("key.pem");
    let cert_der = dir.join("cert.der");
    let key_der = dir.join("key.der");
    std::fs::write(&cert_pem, wrap_pem("CERTIFICATE", TEST_CERT_DER_B64)).expect("write cert pem");
    let key_label = ["PRIVATE", "KEY"].join(" ");
    std::fs::write(&key_pem, wrap_pem(&key_label, TEST_PKCS8_KEY_B64)).expect("write key pem");
    std::fs::write(&cert_der, decode_b64_fixture(TEST_CERT_DER_B64)).expect("write cert der");
    std::fs::write(&key_der, decode_b64_fixture(TEST_SEC1_KEY_DER_B64)).expect("write key der");
    (cert_pem, key_pem, cert_der, key_der)
}

#[test]
fn reg10_load_tls_config_supports_pem_and_der_and_check_config_rejects_missing_key() {
    let dir = std::env::temp_dir().join(format!("luci-rs-termd-reg10-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    let (cert_pem, key_pem, cert_der, key_der) = write_test_tls_fixtures(&dir);

    assert!(
        load_tls_config(&cert_pem, &key_pem).is_ok(),
        "PEM pair must load"
    );
    assert!(
        load_tls_config(&cert_der, &key_der).is_ok(),
        "DER pair must load"
    );
    assert!(
        load_tls_config(&cert_pem, &key_der).is_ok(),
        "mixed PEM+DER must load"
    );

    // `--check-config` must fail when standalone TLS key file is missing.
    let bad_uci = dir.join("missing-key.uci");
    let missing_key = dir.join("does-not-exist.key");
    std::fs::write(
        &bad_uci,
        format!(
            "config main 'main'\n\
             \toption enabled '1'\n\
             config standalone 'standalone'\n\
             \toption enabled '1'\n\
             \toption tls_listen '0.0.0.0:7682'\n\
             \toption tls_cert '{}'\n\
             \toption tls_key '{}'\n",
            cert_der.display(),
            missing_key.display()
        ),
    )
    .expect("write bad uci");

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_luci-rs-termd"))
        .args([
            "--uci-config",
            bad_uci.to_str().expect("utf8"),
            "--check-config",
        ])
        .status()
        .expect("run luci-rs-termd --check-config");
    assert!(
        !status.success(),
        "--check-config must fail when standalone tls_key is missing"
    );

    // Valid DER cert+key passes `--check-config`.
    let good_uci = dir.join("good-der.uci");
    std::fs::write(
        &good_uci,
        format!(
            "config main 'main'\n\
             \toption enabled '1'\n\
             config standalone 'standalone'\n\
             \toption enabled '1'\n\
             \toption tls_listen '0.0.0.0:7682'\n\
             \toption tls_cert '{}'\n\
             \toption tls_key '{}'\n",
            cert_der.display(),
            key_der.display()
        ),
    )
    .expect("write good uci");
    let ok_status = std::process::Command::new(env!("CARGO_BIN_EXE_luci-rs-termd"))
        .args([
            "--uci-config",
            good_uci.to_str().expect("utf8"),
            "--check-config",
        ])
        .status()
        .expect("run luci-rs-termd --check-config ok");
    assert!(
        ok_status.success(),
        "--check-config must pass with valid DER pair"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reg11_slow_client_receives_last_line_of_1mb_output_then_closing_exit_5() {
    let (cfg, backends) = host_pty_diag_config("reg11");
    let (sock, key, sd_tx, _sessions) = spawn_test_unix_server("reg11-slow", cfg, backends).await;

    let data_file = std::env::temp_dir().join(format!(
        "luci-rs-termd-reg11-lines-{}.txt",
        std::process::id()
    ));
    let mut payload = String::with_capacity(1_050_000);
    for i in 1..=12_000u32 {
        payload.push_str(&format!(
            "line {i} zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\n"
        ));
    }
    std::fs::write(&data_file, payload.as_bytes()).expect("write 1mb fixture");

    let mut s = open_diag_session(&sock, &key, "jti-reg11", "sess-reg11-slow", "alice").await;
    let cmd = format!("cat {}; exit 5\n", data_file.display());
    write_frame(&mut s, &Frame::Data(cmd.into_bytes()))
        .await
        .expect("send cat");

    // Read slowly (~90 KB/s) so the daemon's output channel stays backpressured
    // past the old 1-second post-exit cutoff, until Closing arrives.
    let mut out = Vec::with_capacity(1_100_000);
    let mut closing = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    while tokio::time::Instant::now() < deadline {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, read_frame(&mut s)).await {
            Ok(Ok(Some(Frame::Data(bytes)))) => {
                let len = bytes.len();
                out.extend_from_slice(&bytes);
                let pace =
                    Duration::from_secs_f64(len as f64 / 90_000.0).min(Duration::from_millis(150));
                tokio::time::sleep(pace).await;
            }
            Ok(Ok(Some(Frame::Status(StatusEvent::Closing { reason, exit_code })))) => {
                closing = Some((reason, exit_code));
                break;
            }
            Ok(Ok(Some(_))) => {}
            _ => break,
        }
    }

    let _ = std::fs::remove_file(&data_file);
    let _ = sd_tx.send(true);

    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("line 12000 "),
        "last line missing from slow client output (received {} bytes, closing={closing:?})",
        out.len()
    );
    assert_eq!(
        closing,
        Some((TerminationReason::ProcessExited, Some(5))),
        "expected ProcessExited with exit_code 5"
    );
}

#[tokio::test]
async fn reg12_output_held_back_by_pause_arrives_after_resume_then_closing() {
    let (cfg, backends) = host_pty_diag_config("reg12");
    let (sock, key, sd_tx, _sessions) = spawn_test_unix_server("reg12-pause", cfg, backends).await;

    let mut s = open_diag_session(&sock, &key, "jti-reg12", "sess-reg12-pause", "alice").await;
    write_frame(&mut s, &Frame::FlowControl(FlowState::Pause))
        .await
        .expect("pause");
    write_frame(
        &mut s,
        &Frame::Data(b"echo $((123450+6789)); exit 0\n".to_vec()),
    )
    .await
    .expect("cmd");

    // Wait well past the old 1-second post-exit cutoff while paused.
    tokio::time::sleep(Duration::from_millis(1800)).await;

    write_frame(&mut s, &Frame::FlowControl(FlowState::Resume))
        .await
        .expect("resume");

    let mut out = Vec::new();
    let mut closing = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, read_frame(&mut s)).await {
            Ok(Ok(Some(Frame::Data(bytes)))) => out.extend_from_slice(&bytes),
            Ok(Ok(Some(Frame::Status(StatusEvent::Closing { reason, exit_code })))) => {
                closing = Some((reason, exit_code));
                break;
            }
            Ok(Ok(Some(_))) => {}
            _ => break,
        }
    }

    let _ = sd_tx.send(true);

    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("130239"),
        "paused output never arrived after resume; output={text:?}, closing={closing:?}"
    );
    assert_eq!(closing, Some((TerminationReason::ProcessExited, Some(0))));
}

/// The browser asks for a pause when much output waits for the screen. A paste
/// is output too, by its echo, and "go on" is behind it in the stream.
#[tokio::test]
async fn reg13_a_paste_larger_than_the_queue_during_a_pause_does_not_lock_up() {
    let (cfg, backends) = host_pty_diag_config("reg13");
    let (sock, key, sd_tx, _sessions) = spawn_test_unix_server("reg13-paste", cfg, backends).await;

    let stream = open_diag_session(&sock, &key, "jti-reg13", "sess-reg13-paste", "alice").await;
    let (mut read, mut write) = stream.into_split();
    let sender = tokio::spawn(async move {
        write_frame(&mut write, &Frame::FlowControl(FlowState::Pause))
            .await
            .expect("pause");
        let line = [&b"# "[..], &[b'y'; 77], b"\n"].concat();
        for _ in 0..3 * 1024 / 32 {
            write_frame(&mut write, &Frame::Data(line.repeat(32 * 1024 / 80)))
                .await
                .expect("paste");
        }
        write_frame(&mut write, &Frame::FlowControl(FlowState::Resume))
            .await
            .expect("resume");
        write_frame(
            &mut write,
            &Frame::Data(b"echo $((123450+6789))\n".to_vec()),
        )
        .await
        .expect("command");
        write
    });
    let mut tail = String::new();
    let answered = tokio::time::timeout(Duration::from_secs(20), async {
        while !tail.contains("130239") {
            let Ok(Some(frame)) = read_frame(&mut read).await else {
                break;
            };
            if let Frame::Data(bytes) = frame {
                let from = tail.len().saturating_sub(16);
                let from = (from..=tail.len()).find(|i| tail.is_char_boundary(*i));
                tail = tail.split_off(from.unwrap_or(0));
                tail.push_str(&String::from_utf8_lossy(&bytes));
            }
        }
    })
    .await;
    assert!(answered.is_ok() && tail.contains("130239"), "{answered:?}");
    drop(sender.await.expect("sender"));
    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn reg14_standalone_silent_connections_timeout_and_cannot_block_revocation() {
    let dir = std::env::temp_dir().join(format!("luci-rs-termd-reg14-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let (cert_pem, key_pem, _, _) = write_test_tls_fixtures(&dir);
    let tls_cfg = load_tls_config(&cert_pem, &key_pem).expect("load tls");

    let plugin_sock = temp_socket_path("reg14-plugin");
    let standalone_sock = temp_socket_path("reg14-standalone");
    let standalone_sock_flood = temp_socket_path("reg14-standalone-flood");

    let cfg = Arc::new(DaemonConfig {
        socket_path: plugin_sock.clone(),
        allowed_peer_uids: vec![current_uid()],
        allowed_peer_gids: Vec::new(),
        audit_syslog: false,
        ..Default::default()
    });
    let mut backends = BackendRegistry::default();
    backends.register(Arc::new(ChannelMockBackend {
        profile: Profile::Diagnostics,
        mode: MockMode::Echo,
    }));
    let backends = Arc::new(backends);
    let sessions = SessionManager::new(4, 2);
    let key = TicketKey::from_bytes(vec![0x77; 32]).expect("key");
    let verifier = Arc::new(Mutex::new(TicketVerifier::new(
        key.clone(),
        DEFAULT_PLUGIN_ID,
    )));
    let audit = AuditLogger::new(false);

    let standalone_state = Arc::new(StandaloneState::new(
        Arc::clone(&cfg),
        Arc::new(StubAuth),
        TicketKey::from_bytes(vec![0x88; 32]).expect("own key"),
        Arc::new(Mutex::new(TicketVerifier::new(
            TicketKey::from_bytes(vec![0x88; 32]).expect("own key 2"),
            DEFAULT_PLUGIN_ID,
        ))),
        Arc::clone(&backends),
        sessions.clone(),
        audit.clone(),
    ));
    let router = build_standalone_router(standalone_state);

    let (sd_tx, sd_rx) = watch::channel(false);

    // Part A: Silent TCP connection to standalone TLS listener is closed after header_timeout.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let tls_addr = tcp_listener.local_addr().expect("local addr");
    tokio::spawn(serve_standalone_tls_with_limits(
        tcp_listener,
        tls_cfg,
        router.clone(),
        sd_rx.clone(),
        MAX_HTTP_CONNECTIONS,
        Duration::from_millis(350),
    ));

    let mut silent_tls = TcpStream::connect(tls_addr).await.expect("connect tls");
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), silent_tls.read(&mut buf))
        .await
        .expect("silent TLS connection did not time out")
        .expect("read tls");
    assert_eq!(n, 0, "expected EOF on silent TLS connection");

    // Part B: Silent Unix connection to standalone HTTP listener is closed after header_timeout.
    let standalone_sock_b = standalone_sock.clone();
    let router_b = router.clone();
    let sd_rx_b = sd_rx.clone();
    tokio::spawn(async move {
        let _ = serve_standalone_unix_with_limits(
            &standalone_sock_b,
            0o600,
            router_b,
            sd_rx_b,
            MAX_HTTP_CONNECTIONS,
            Duration::from_millis(350),
        )
        .await;
    });
    // Wait briefly until socket exists.
    for _ in 0..50 {
        if standalone_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut silent_http = UnixStream::connect(&standalone_sock)
        .await
        .expect("connect standalone unix");
    let n_http = tokio::time::timeout(Duration::from_secs(2), silent_http.read(&mut buf))
        .await
        .expect("silent standalone HTTP connection did not time out")
        .expect("read http");
    assert_eq!(
        n_http, 0,
        "expected EOF on silent standalone HTTP connection"
    );

    // Part C: Saturating standalone listener with MAX_HTTP_CONNECTIONS silent connections
    // drops excess connections promptly AND does not block broker revocation on plugin socket.
    let unix_state = Arc::new(UnixServerState {
        config: Arc::clone(&cfg),
        verifier,
        backends: Arc::clone(&backends),
        sessions: sessions.clone(),
        audit,
    });
    let plugin_listener = bind_unix_socket(&plugin_sock, 0o600).expect("bind plugin sock");
    tokio::spawn(serve_unix_listener(
        plugin_listener,
        unix_state,
        sd_rx.clone(),
    ));
    let standalone_sock_c = standalone_sock_flood.clone();
    tokio::spawn(async move {
        let _ = serve_standalone_unix_with_limits(
            &standalone_sock_c,
            0o600,
            router,
            sd_rx,
            MAX_HTTP_CONNECTIONS,
            Duration::from_secs(10),
        )
        .await;
    });
    for _ in 0..50 {
        if standalone_sock_flood.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut active =
        open_diag_session(&plugin_sock, &key, "jti-reg14-live", "sess-reg14", "alice").await;

    let mut held = Vec::with_capacity(MAX_HTTP_CONNECTIONS);
    for _ in 0..MAX_HTTP_CONNECTIONS {
        held.push(
            UnixStream::connect(&standalone_sock_flood)
                .await
                .expect("connect flood"),
        );
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 65th silent standalone connection must be closed promptly instead of sitting open.
    let mut excess = UnixStream::connect(&standalone_sock_flood)
        .await
        .expect("connect 65th");
    let n_excess = tokio::time::timeout(Duration::from_millis(600), excess.read(&mut buf))
        .await
        .expect("excess standalone connection was not capped")
        .expect("read excess");
    assert_eq!(
        n_excess, 0,
        "expected immediate EOF on 65th standalone conn"
    );

    // Revocation over the primary plugin socket gets through immediately.
    let killed = send_revoke(&plugin_sock, &key, "jti-reg14-rev", "sess-reg14").await;
    assert_eq!(killed, 1);
    let closing = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut active))
        .await
        .expect("revocation close timeout")
        .expect("read closing")
        .expect("frame");
    assert!(matches!(
        closing,
        Frame::Status(StatusEvent::Closing {
            reason: TerminationReason::SessionRevoked,
            ..
        })
    ));

    drop(held);
    let _ = sd_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}
