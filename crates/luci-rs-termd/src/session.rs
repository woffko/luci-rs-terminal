//! Terminal session registry, concurrency caps, bounded backpressure,
//! flow-control pause/resume, idle/lifetime watchdogs, and revocation.

use crate::audit::AuditLogger;
use crate::backend::{ActiveBackend, BackendControl};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use termd_proto::frame::{ControlMessage, FlowState, Frame, ResizePayload, StatusEvent};
use termd_proto::profile::{Profile, TerminationReason};
use termd_proto::ProtoError;
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// Size of each backend read chunk (16 KiB <= 64 KiB max frame size).
const READ_CHUNK_BYTES: usize = 16 * 1024;
/// Bounded output queue depth between backend reader and client writer.
const OUTPUT_CHANNEL_CAPACITY: usize = 32;
/// Longer than any ticket can live (maximum TTL plus twice the clock skew).
const REVOKED_MEMORY: Duration = Duration::from_secs(120);
/// Input that waits for the terminal before the client is no longer read.
const INPUT_QUEUE_BYTES: usize = 1024 * 1024;
/// The same as a number of frames, which may be as small as one byte.
const INPUT_QUEUE_FRAMES: usize = 1024;
/// Time for the last frames when a session ends.
const CLOSE_GRACE: Duration = Duration::from_secs(2);

enum PtyInput {
    Data(Vec<u8>),
    Resize(ResizePayload),
}

/// Errors raised while admitting a new terminal session.
#[derive(Debug, Error)]
pub enum SessionAdmitError {
    #[error("global terminal session limit reached ({max})")]
    GlobalLimitReached { max: usize },
    #[error("per-user terminal session limit reached ({max})")]
    UserLimitReached { max: usize },
    #[error("the web session of this ticket has ended")]
    WebSessionEnded,
}

impl SessionAdmitError {
    /// The code of the error message for the client.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::WebSessionEnded => "session_revoked",
            Self::GlobalLimitReached { .. } | Self::UserLimitReached { .. } => "limit_reached",
        }
    }
}

#[derive(Debug)]
struct ActiveEntry {
    session_id: String,
    username: String,
    cancel_tx: watch::Sender<Option<TerminationReason>>,
}

#[derive(Debug, Default)]
struct RegistryState {
    entries: HashMap<String, ActiveEntry>,
    revoked: HashMap<String, Instant>,
}

/// Manages active terminal sessions, global/per-user caps, and instant revocation.
#[derive(Debug, Clone)]
pub struct SessionManager {
    max_sessions: usize,
    max_sessions_per_user: usize,
    state: Arc<Mutex<RegistryState>>,
}

impl SessionManager {
    #[must_use]
    pub fn new(max_sessions: usize, max_sessions_per_user: usize) -> Self {
        Self {
            max_sessions,
            max_sessions_per_user,
            state: Arc::new(Mutex::new(RegistryState::default())),
        }
    }

    /// Atomically reserves a session slot, returning an RAII guard that frees
    /// the slot on drop plus a cancellation receiver for revocation/shutdown.
    pub fn admit(
        &self,
        terminal_id: String,
        session_id: String,
        username: String,
    ) -> Result<(SessionGuard, watch::Receiver<Option<TerminationReason>>), SessionAdmitError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        guard
            .revoked
            .retain(|_, at| now.duration_since(*at) < REVOKED_MEMORY);
        if guard.revoked.contains_key(&session_id) {
            return Err(SessionAdmitError::WebSessionEnded);
        }
        if guard.entries.len() >= self.max_sessions {
            return Err(SessionAdmitError::GlobalLimitReached {
                max: self.max_sessions,
            });
        }
        let user_count = guard
            .entries
            .values()
            .filter(|e| e.username == username)
            .count();
        if user_count >= self.max_sessions_per_user {
            return Err(SessionAdmitError::UserLimitReached {
                max: self.max_sessions_per_user,
            });
        }

        let (cancel_tx, cancel_rx) = watch::channel(None);
        guard.entries.insert(
            terminal_id.clone(),
            ActiveEntry {
                session_id,
                username,
                cancel_tx,
            },
        );
        let slot = SessionGuard {
            terminal_id,
            state: Arc::clone(&self.state),
        };
        Ok((slot, cancel_rx))
    }

    /// Terminates every active terminal session tied to `session_id`.
    #[must_use]
    pub fn revoke_webui_session(&self, session_id: &str) -> usize {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        guard
            .revoked
            .retain(|_, at| now.duration_since(*at) < REVOKED_MEMORY);
        guard.revoked.insert(session_id.to_owned(), now);
        let mut killed = 0;
        for entry in guard.entries.values() {
            if entry.session_id == session_id {
                let _ = entry
                    .cancel_tx
                    .send(Some(TerminationReason::SessionRevoked));
                killed += 1;
            }
        }
        killed
    }

    /// Signals all active terminal sessions to close cleanly for daemon shutdown.
    pub fn shutdown_all(&self) {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in guard.entries.values() {
            let _ = entry
                .cancel_tx
                .send(Some(TerminationReason::DaemonShutdown));
        }
    }

    /// Returns the number of currently active terminal sessions.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }
}

/// RAII handle that releases a session slot when dropped.
#[derive(Debug)]
pub struct SessionGuard {
    terminal_id: String,
    state: Arc<Mutex<RegistryState>>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.remove(&self.terminal_id);
    }
}

/// Generates a random opaque terminal session identifier (`term-<16 hex>`).
pub fn new_terminal_id() -> Result<String, std::io::Error> {
    let mut raw = [0u8; 8];
    getrandom::getrandom(&mut raw).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(format!("term-{}", hex::encode(raw)))
}

/// Receiving half of a client connection.
pub trait FrameSource: Send {
    fn read_frame<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Frame>, ProtoError>> + Send + 'a>>;
}

/// Sending half of a client connection.
pub trait FrameSink: Send {
    fn write_frame<'a>(
        &'a mut self,
        frame: &'a Frame,
    ) -> Pin<Box<dyn Future<Output = Result<(), ProtoError>> + Send + 'a>>;

    /// Whether the client has closed the connection, without waiting.
    fn peer_closed(&self) -> bool {
        false
    }
}

/// Parameters governing an active terminal session loop.
#[derive(Debug, Clone)]
pub struct SessionParams {
    pub terminal_id: String,
    pub session_id: String,
    pub username: String,
    pub client_ip: String,
    pub profile: Profile,
    pub transport_name: &'static str,
    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
}

/// Ends the process of a session with everything it has started and returns its
/// exit code. This waits with blocking calls: not on a worker of the runtime.
pub(crate) fn end_process(mut control: Box<dyn BackendControl>) -> JoinHandle<Option<i32>> {
    tokio::task::spawn_blocking(move || {
        control.terminate();
        control.try_wait().ok().flatten()
    })
}

/// Runs one terminal session until it ends.
///
/// Reading from the client, writing to the client and writing to the terminal
/// each have a task of their own, so none of them can keep this loop from
/// seeing a revocation, a time limit or a closed connection, and a frame that
/// arrives in parts is never dropped half read.
pub async fn run_session_loop(
    mut source: Box<dyn FrameSource>,
    mut sink: Box<dyn FrameSink>,
    backend: ActiveBackend,
    params: SessionParams,
    mut cancel_rx: watch::Receiver<Option<TerminationReason>>,
    audit: &AuditLogger,
    _slot_guard: SessionGuard,
) -> TerminationReason {
    let started = Instant::now();
    let stdin_only_idle = params.profile.stdin_only_idle_reset();

    audit.log_session_start(
        &params.terminal_id,
        &params.session_id,
        &params.username,
        &params.client_ip,
        params.profile,
        params.transport_name,
    );

    let ActiveBackend {
        mut reader,
        mut writer,
        control,
    } = backend;
    let mut control = Some(control);
    let mut ending = None;

    let (in_tx, mut in_rx) = mpsc::channel::<Result<Option<Frame>, ProtoError>>(1);
    let source_task = tokio::spawn(async move {
        loop {
            let item = source.read_frame().await;
            let last = !matches!(item, Ok(Some(_)));
            if in_tx.send(item).await.is_err() || last {
                break;
            }
        }
    });

    let (sock_tx, mut sock_rx) = mpsc::channel::<Frame>(4);
    let mut sink_task = tokio::spawn(async move {
        let mut probe = tokio::time::interval(Duration::from_millis(500));
        loop {
            tokio::select! {
                frame = sock_rx.recv() => {
                    let Some(frame) = frame else { break };
                    if sink.write_frame(&frame).await.is_err() {
                        break;
                    }
                }
                _ = probe.tick() => if sink.peer_closed() { break },
            }
        }
    });

    let (pty_tx, mut pty_rx) = mpsc::channel::<PtyInput>(1);
    let writer_task = tokio::spawn(async move {
        while let Some(input) = pty_rx.recv().await {
            match input {
                PtyInput::Data(bytes) => {
                    if writer.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                PtyInput::Resize(dims) => {
                    let _ = writer.resize(dims);
                }
            }
        }
    });

    let (pause_tx, mut pause_rx) = watch::channel(false);
    let (out_tx, mut out_rx) = mpsc::channel::<Result<Vec<u8>, ()>>(OUTPUT_CHANNEL_CAPACITY);
    let reader_task = tokio::spawn(async move {
        let mut buf = vec![0u8; READ_CHUNK_BYTES];
        loop {
            while *pause_rx.borrow_and_update() {
                if pause_rx.changed().await.is_err() {
                    return;
                }
            }
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if out_tx.send(Ok(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = out_tx.send(Err(())).await;
                    break;
                }
            }
        }
    });

    // Frames for the client that wait for room in `sock_tx`.
    let mut outgoing: VecDeque<Frame> = VecDeque::new();
    outgoing.push_back(Frame::Status(StatusEvent::Ready {
        terminal_id: params.terminal_id.clone(),
        profile: params.profile,
        idle_timeout_secs: params.idle_timeout.as_secs(),
        max_lifetime_secs: params.max_lifetime.as_secs(),
        stdin_only_idle,
    }));
    // Input that waits for the terminal.
    let mut input: VecDeque<PtyInput> = VecDeque::new();
    let mut input_bytes = 0usize;
    let mut pty_open = true;

    let mut last_activity = Instant::now();
    let warning_threshold = Duration::from_secs(60).min(params.idle_timeout / 4);
    let mut warning_sent = false;
    let tick_step = Duration::from_millis(200)
        .min(params.idle_timeout / 4)
        .max(Duration::from_millis(20));
    let mut watchdog = tokio::time::interval(tick_step);
    watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    watchdog.tick().await;

    let mut paused = false;
    let mut last_output = Instant::now();

    let reason = loop {
        let input_full = input_bytes >= INPUT_QUEUE_BYTES || input.len() >= INPUT_QUEUE_FRAMES;
        // The program may take no input because nobody takes its output, and the
        // frame that lifts the pause is behind the input that waits.
        if paused && input_full {
            paused = false;
            last_output = Instant::now();
            let _ = pause_tx.send(false);
        }
        tokio::select! {
            biased;

            changed = cancel_rx.changed() => {
                if changed.is_ok() {
                    if let Some(reason) = *cancel_rx.borrow() {
                        break reason;
                    }
                }
            }

            () = sock_tx.closed() => break TerminationReason::ClientClosed,

            _ = watchdog.tick() => {
                let now = Instant::now();
                if now.duration_since(started) >= params.max_lifetime {
                    break TerminationReason::MaxLifetimeReached;
                }
                // The shell has ended, but its jobs hold the terminal open: end
                // them. What they and the shell have written is still read, and
                // the end of the terminal then ends the session.
                if control.as_ref().is_some_and(|c| c.has_exited()) {
                    ending = control.take().map(end_process);
                    last_output = now;
                }
                // Only a process that has left the session of the shell can
                // still hold the terminal now. Nobody waits for it.
                if ending.is_some()
                    && !paused
                    && outgoing.is_empty()
                    && now.duration_since(last_output) >= Duration::from_secs(1)
                {
                    break TerminationReason::ProcessExited;
                }
                let idle = now.duration_since(last_activity);
                if idle >= params.idle_timeout {
                    break TerminationReason::IdleTimeout;
                }
                let remaining = params.idle_timeout.saturating_sub(idle);
                if !warning_sent && !warning_threshold.is_zero() && remaining <= warning_threshold {
                    warning_sent = true;
                    outgoing.push_back(Frame::Status(StatusEvent::IdleWarning {
                        remaining_secs: remaining.as_secs(),
                    }));
                }
            }

            incoming = in_rx.recv(), if !input_full => {
                match incoming {
                    Some(Ok(Some(Frame::Data(bytes)))) => {
                        if !bytes.is_empty() {
                            last_activity = Instant::now();
                            warning_sent = false;
                            if pty_open {
                                input_bytes += bytes.len();
                                input.push_back(PtyInput::Data(bytes));
                            }
                        }
                    }
                    Some(Ok(Some(Frame::Resize(dims)))) => {
                        if pty_open {
                            if matches!(input.back(), Some(PtyInput::Resize(_))) {
                                input.pop_back();
                            }
                            input.push_back(PtyInput::Resize(dims));
                        }
                    }
                    Some(Ok(Some(Frame::FlowControl(flow)))) => {
                        paused = flow == FlowState::Pause;
                        last_output = Instant::now();
                        let _ = pause_tx.send(paused);
                    }
                    Some(Ok(Some(Frame::Control(ControlMessage::KillSession)))) => {
                        break TerminationReason::OperatorKilled;
                    }
                    Some(Ok(Some(Frame::Control(_) | Frame::Status(_)))) => {
                        break TerminationReason::ProtocolError;
                    }
                    Some(Ok(None)) | None => break TerminationReason::ClientClosed,
                    // The connection broke, which is no fault of the client.
                    Some(Err(ProtoError::Io(_) | ProtoError::UnexpectedEof)) => {
                        break TerminationReason::ClientClosed;
                    }
                    Some(Err(_)) => break TerminationReason::ProtocolError,
                }
            }

            permit = pty_tx.reserve(), if pty_open && !input.is_empty() => {
                match permit {
                    Ok(permit) => if let Some(next) = input.pop_front() {
                        if let PtyInput::Data(ref bytes) = next {
                            input_bytes -= bytes.len();
                        }
                        permit.send(next);
                    },
                    // The terminal is gone; its reader reports how it ended.
                    Err(_) => {
                        pty_open = false;
                        input.clear();
                        input_bytes = 0;
                    }
                }
            }

            permit = sock_tx.reserve(), if !outgoing.is_empty() => {
                if let (Ok(permit), Some(frame)) = (permit, outgoing.pop_front()) {
                    permit.send(frame);
                }
            }

            out = out_rx.recv(), if outgoing.is_empty() => {
                match out {
                    Some(Ok(bytes)) => {
                        last_output = Instant::now();
                        if !stdin_only_idle && !bytes.is_empty() {
                            last_activity = Instant::now();
                            warning_sent = false;
                        }
                        outgoing.push_back(Frame::Data(bytes));
                    }
                    Some(Err(())) => break TerminationReason::BackendError,
                    None => break TerminationReason::ProcessExited,
                }
            }
        }
    };

    reader_task.abort();
    writer_task.abort();
    source_task.abort();
    let exit_code = match ending.or_else(|| control.take().map(end_process)) {
        Some(task) => task.await.ok().flatten(),
        None => None,
    };

    let _ = tokio::time::timeout(CLOSE_GRACE, async {
        for frame in outgoing {
            let _ = sock_tx.send(frame).await;
        }
        let _ = sock_tx
            .send(Frame::Status(StatusEvent::Closing { reason, exit_code }))
            .await;
        drop(sock_tx);
        let _ = (&mut sink_task).await;
    })
    .await;
    sink_task.abort();

    audit.log_session_end(
        &params.terminal_id,
        &params.session_id,
        &params.username,
        &params.client_ip,
        params.profile,
        started.elapsed().as_secs(),
        reason,
        exit_code,
    );

    reason
}
