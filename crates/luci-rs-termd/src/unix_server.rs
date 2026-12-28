//! Primary `luci-rs` Unix domain socket transport (zero TCP ports).
//!
//! Enforces:
//! 1. Socket permissions (`0660`) and safe stale-socket cleanup (refuses to
//!    unlink non-sockets or symlinks).
//! 2. Kernel-verified `SO_PEERCRED` against configured `PeerPolicy`.
//! 3. Broker-signed single-use HMAC-SHA256 tickets (`TicketVerifier`) so a
//!    compromised `luci-rs` gateway cannot forge profiles or escalate to root.

use crate::audit::AuditLogger;
use crate::backend::{BackendLaunchRequest, BackendRegistry};
use crate::config::DaemonConfig;
use crate::session::{
    end_process, new_terminal_id, run_session_loop, FrameSink, FrameSource, SessionManager,
    SessionParams,
};
use crate::DaemonError;
use futures_util::FutureExt;
use std::fs;
use std::future::Future;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use termd_proto::codec::{read_frame, write_frame};
use termd_proto::frame::{ControlMessage, Frame, ResizePayload};
use termd_proto::ticket::{TicketKey, TicketVerifier};
use termd_proto::ProtoError;
use termd_pty::peercred::peer_cred_tokio;
use tokio::io::Interest;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};
use tracing::{debug, info, warn};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Connections of peers other than root that have not opened a session yet.
pub const MAX_PENDING_HANDSHAKES: usize = 32;

/// Shared state for the primary Unix-socket terminal server.
#[derive(Debug)]
pub struct UnixServerState {
    pub config: Arc<DaemonConfig>,
    pub verifier: Arc<Mutex<TicketVerifier>>,
    pub backends: Arc<BackendRegistry>,
    pub sessions: SessionManager,
    pub audit: AuditLogger,
}

/// Length-prefixed frames over a Unix stream.
#[derive(Debug)]
pub struct UnixSource(OwnedReadHalf);
#[derive(Debug)]
pub struct UnixSink(OwnedWriteHalf);

impl FrameSource for UnixSource {
    fn read_frame<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Frame>, ProtoError>> + Send + 'a>> {
        Box::pin(read_frame(&mut self.0))
    }
}

impl FrameSink for UnixSink {
    fn write_frame<'a>(
        &'a mut self,
        frame: &'a Frame,
    ) -> Pin<Box<dyn Future<Output = Result<(), ProtoError>> + Send + 'a>> {
        Box::pin(write_frame(&mut self.0, frame))
    }

    fn peer_closed(&self) -> bool {
        self.0
            .ready(Interest::WRITABLE)
            .now_or_never()
            .is_some_and(|r| r.map_or(true, |ready| ready.is_write_closed()))
    }
}

/// Safely creates parent directories, removes a stale socket (refusing to
/// unlink regular files or symlinks), binds the Unix socket, and applies `mode`.
pub fn bind_unix_socket(path: &Path, mode: u32) -> Result<UnixListener, DaemonError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(DaemonError::Config(format!(
                    "refusing to unlink non-socket path {}",
                    path.display()
                )));
            }
            fs::remove_file(path)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(DaemonError::Io(err)),
    }

    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

/// Runs the accept loop for the primary Unix socket until `shutdown` triggers.
pub async fn serve_unix_listener(
    listener: UnixListener,
    state: Arc<UnixServerState>,
    shutdown: watch::Receiver<bool>,
) {
    serve_unix_listener_with_pending(
        listener,
        state,
        shutdown,
        Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
        0,
    )
    .await;
}

/// Runs the accept loop with an explicit pending-handshake semaphore and
/// privileged UID (always `0` in production; overridable in tests so non-root
/// test runs can verify both the non-root cap and root revocation bypass).
pub async fn serve_unix_listener_with_pending(
    listener: UnixListener,
    state: Arc<UnixServerState>,
    mut shutdown: watch::Receiver<bool>,
    pending: Arc<Semaphore>,
    privileged_uid: u32,
) {
    info!(
        socket = %state.config.socket_path.display(),
        "luci-rs-termd Unix socket listener active (zero TCP ports)"
    );

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        let st = Arc::clone(&state);
                        let pending = Arc::clone(&pending);
                        tokio::spawn(async move {
                            handle_unix_connection(stream, st, &pending, privileged_uid).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "Unix listener accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

async fn handle_unix_connection(
    stream: UnixStream,
    state: Arc<UnixServerState>,
    pending: &Semaphore,
    privileged_uid: u32,
) {
    let cred = match peer_cred_tokio(&stream) {
        Ok(c) => c,
        Err(err) => {
            state
                .audit
                .log_auth_denied("unix", &format!("SO_PEERCRED error: {err}"));
            return;
        }
    };

    if let Err(err) = state.config.peer_policy().check(cred) {
        state.audit.log_auth_denied("unix", &err.to_string());
        return;
    }

    debug!(
        uid = cred.uid,
        gid = cred.gid,
        pid = cred.pid,
        "accepted authorized Unix peer"
    );

    // The broker (root) must always get through with a revocation.
    let permit = if cred.uid == privileged_uid {
        None
    } else {
        match pending.try_acquire() {
            Ok(permit) => Some(permit),
            Err(_) => return,
        }
    };

    let (read_half, write_half) = stream.into_split();
    let mut source = UnixSource(read_half);
    let mut transport = UnixSink(write_half);
    let initial = match tokio::time::timeout(HANDSHAKE_TIMEOUT, source.read_frame()).await {
        Ok(Ok(Some(frame))) => frame,
        Ok(Ok(None)) => return,
        Ok(Err(err)) => {
            let _ = send_control_error(&mut transport, "protocol_error", &err.to_string()).await;
            return;
        }
        Err(_) => {
            let _ = send_control_error(&mut transport, "handshake_timeout", "handshake timed out")
                .await;
            return;
        }
    };

    drop(permit);

    match initial {
        Frame::Control(ControlMessage::OpenSession { ticket, cols, rows }) => {
            handle_open_session(source, transport, state, &ticket, cols, rows).await;
        }
        Frame::Control(ControlMessage::RevokeSession { signed_revoke }) => {
            handle_revoke_session(&mut transport, &state, &signed_revoke).await;
        }
        _ => {
            let _ = send_control_error(
                &mut transport,
                "invalid_handshake",
                "first frame must be Control::OpenSession or Control::RevokeSession",
            )
            .await;
        }
    }
}

async fn handle_open_session(
    source: UnixSource,
    mut transport: UnixSink,
    state: Arc<UnixServerState>,
    ticket: &str,
    cols: Option<u16>,
    rows: Option<u16>,
) {
    let now = unix_now_secs();
    let payload = {
        let mut verifier = state
            .verifier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The broker reads the key again for every signature.
        match TicketKey::from_file(&state.config.ticket_key_path) {
            Ok(key) => verifier.set_key(key),
            Err(err) => warn!("ticket key not read, the last one stays in use: {err}"),
        }
        verifier.verify_and_consume(ticket, now)
    };

    let ticket_data = match payload {
        Ok(p) => p,
        Err(err) => {
            state.audit.log_auth_denied("unix", &err.to_string());
            let _ = send_control_error(&mut transport, "unauthorized", &err.to_string()).await;
            return;
        }
    };

    let profile = ticket_data.requested_profile;
    if !state.config.is_profile_enabled(profile) {
        let msg = format!("profile '{profile}' is disabled in local daemon configuration");
        state.audit.log_auth_denied("unix", &msg);
        let _ = send_control_error(&mut transport, "profile_disabled", &msg).await;
        return;
    }

    let terminal_id = match new_terminal_id() {
        Ok(id) => id,
        Err(err) => {
            let _ = send_control_error(&mut transport, "internal_error", &err.to_string()).await;
            return;
        }
    };

    let (slot_guard, cancel_rx) = match state.sessions.admit(
        terminal_id.clone(),
        ticket_data.session_id.clone(),
        ticket_data.username.clone(),
    ) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = send_control_error(&mut transport, err.code(), &err.to_string()).await;
            return;
        }
    };

    let dims = ResizePayload::clamped(cols.unwrap_or(80), rows.unwrap_or(24));
    let launch_req = BackendLaunchRequest {
        terminal_id: terminal_id.clone(),
        username: ticket_data.username.clone(),
        profile,
        dims,
    };

    let backend = match state.backends.launch(&launch_req).await {
        Ok(b) => b,
        Err(err) => {
            let _ =
                send_control_error(&mut transport, "backend_start_failed", &err.to_string()).await;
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
        session_id: ticket_data.session_id,
        username: ticket_data.username,
        client_ip: ticket_data.client_ip,
        profile,
        transport_name: "luci-rs-unix",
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

async fn handle_revoke_session(
    transport: &mut UnixSink,
    state: &UnixServerState,
    signed_revoke: &str,
) {
    let now = unix_now_secs();
    let verified = {
        let mut verifier = state
            .verifier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The broker reads the key again for every signature.
        match TicketKey::from_file(&state.config.ticket_key_path) {
            Ok(key) => verifier.set_key(key),
            Err(err) => warn!("ticket key not read, the last one stays in use: {err}"),
        }
        verifier.verify_revoke(signed_revoke, now)
    };

    let revoke = match verified {
        Ok(r) => r,
        Err(err) => {
            state.audit.log_auth_denied("unix-revoke", &err.to_string());
            let _ = send_control_error(transport, "unauthorized", &err.to_string()).await;
            return;
        }
    };

    let killed_count = state.sessions.revoke_webui_session(&revoke.session_id);
    state.audit.log_revocation(&revoke.session_id, killed_count);

    let reply = Frame::Control(ControlMessage::Revoked {
        session_id: revoke.session_id,
        killed_count,
    });
    let _ = transport.write_frame(&reply).await;
}

async fn send_control_error(
    transport: &mut UnixSink,
    code: &str,
    message: &str,
) -> Result<(), ProtoError> {
    let err = Frame::Control(ControlMessage::Error {
        code: code.to_owned(),
        message: message.to_owned(),
    });
    transport.write_frame(&err).await
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
