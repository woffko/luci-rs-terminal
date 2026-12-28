//! Pluggable terminal isolation backends (`diagnostics`, `root`, `vm`).

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use termd_proto::frame::ResizePayload;
use termd_proto::profile::Profile;
use termd_pty::jail::DiagnosticsJailConfig;
use termd_pty::pty::{spawn_pty, PtySession, SpawnSpec};
use termd_pty::ResourceLimits;
use termd_vm::config::CloudHypervisorConfig;
use termd_vm::instance::{RuntimeDirGuard, VmInstance};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc, Mutex};

/// Errors produced by terminal backends during startup or I/O.
#[derive(Debug, Error)]
pub enum BackendError {
    #[error("profile '{0}' is not registered")]
    UnsupportedProfile(Profile),
    #[error("PTY backend error: {0}")]
    Pty(#[from] termd_pty::PtyError),
    #[error("MicroVM backend error: {0}")]
    Vm(#[from] termd_vm::VmError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Request metadata passed to a [`TerminalBackend`] when launching a session.
#[derive(Debug, Clone)]
pub struct BackendLaunchRequest {
    pub terminal_id: String,
    pub username: String,
    pub profile: Profile,
    pub dims: ResizePayload,
}

/// Boxed future type used by [`TerminalBackend`].
pub type BackendFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ActiveBackend, BackendError>> + Send + 'a>>;

/// Pluggable isolation backend interface for `luci-rs-termd`.
pub trait TerminalBackend: Send + Sync + fmt::Debug {
    fn profile(&self) -> Profile;
    fn launch<'a>(&'a self, req: &'a BackendLaunchRequest) -> BackendFuture<'a>;
}

/// Removes a private per-session ephemeral directory on drop.
#[derive(Debug)]
struct EphemeralDirGuard {
    dir: PathBuf,
}

impl EphemeralDirGuard {
    fn create(root: &Path, session_tag: &str) -> Result<Self, BackendError> {
        let dir = root.join(session_tag);
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir })
    }
}

impl Drop for EphemeralDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Live split handles returned by any [`TerminalBackend`].
///
/// Reader and writer halves are independent so PTY/VM reads and writes never
/// deadlock each other under backpressure.
pub struct ActiveBackend {
    pub reader: Box<dyn BackendReader>,
    pub writer: Box<dyn BackendWriter>,
    pub control: Box<dyn BackendControl>,
}

impl fmt::Debug for ActiveBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveBackend").finish_non_exhaustive()
    }
}

/// Async reader half of a live terminal session.
pub trait BackendReader: Send {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, BackendError>> + Send + 'a>>;
}

/// Async writer + resize half of a live terminal session.
pub trait BackendWriter: Send {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), BackendError>> + Send + 'a>>;

    fn resize(&self, dims: ResizePayload) -> Result<(), BackendError>;
}

/// Lifecycle control half holding `KillGroupOnDrop` / ephemeral resources.
pub trait BackendControl: Send {
    fn try_wait(&mut self) -> Result<Option<i32>, BackendError>;
    /// Whether the process has ended, without reaping it.
    fn has_exited(&self) -> bool;
    fn terminate(&mut self);
}

// --- PTY adapter ---

struct PtyReader {
    master: termd_pty::pty::PtyMaster,
}

impl BackendReader for PtyReader {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, BackendError>> + Send + 'a>> {
        Box::pin(async move { Ok(self.master.read(buf).await?) })
    }
}

struct PtyWriter {
    master: termd_pty::pty::PtyMaster,
}

impl BackendWriter for PtyWriter {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), BackendError>> + Send + 'a>> {
        Box::pin(async move { Ok(self.master.write_all(data).await?) })
    }

    fn resize(&self, dims: ResizePayload) -> Result<(), BackendError> {
        Ok(self.master.resize(dims.cols, dims.rows)?)
    }
}

struct PtyControl {
    guard: termd_pty::process_group::KillGroupOnDrop,
    _ephemeral_dir: Option<EphemeralDirGuard>,
}

impl BackendControl for PtyControl {
    fn try_wait(&mut self) -> Result<Option<i32>, BackendError> {
        Ok(self.guard.try_wait()?)
    }

    fn has_exited(&self) -> bool {
        self.guard.has_exited()
    }

    fn terminate(&mut self) {
        self.guard.terminate();
    }
}

fn wrap_pty(session: PtySession, ephemeral_dir: Option<EphemeralDirGuard>) -> ActiveBackend {
    let reader = PtyReader {
        master: session.master.clone(),
    };
    let writer = PtyWriter {
        master: session.master,
    };
    let control = PtyControl {
        guard: session.guard,
        _ephemeral_dir: ephemeral_dir,
    };
    ActiveBackend {
        reader: Box::new(reader),
        writer: Box::new(writer),
        control: Box::new(control),
    }
}

// --- MicroVM adapter ---

struct VmReader {
    read_half: OwnedReadHalf,
}

impl BackendReader for VmReader {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, BackendError>> + Send + 'a>> {
        Box::pin(async move { Ok(self.read_half.read(buf).await?) })
    }
}

struct VmWriter {
    write_half: OwnedWriteHalf,
}

impl BackendWriter for VmWriter {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), BackendError>> + Send + 'a>> {
        Box::pin(async move { Ok(self.write_half.write_all(data).await?) })
    }

    fn resize(&self, _dims: ResizePayload) -> Result<(), BackendError> {
        // virtio-console resize is handled in-band or ignored safely.
        Ok(())
    }
}

struct VmControl {
    // Drop order matters: terminate the VMM process group BEFORE deleting the
    // ephemeral runtime directory holding its API/console/vsock sockets.
    guard: termd_pty::process_group::KillGroupOnDrop,
    _runtime_dir: RuntimeDirGuard,
}

impl BackendControl for VmControl {
    fn try_wait(&mut self) -> Result<Option<i32>, BackendError> {
        Ok(self.guard.try_wait()?)
    }

    fn has_exited(&self) -> bool {
        self.guard.has_exited()
    }

    fn terminate(&mut self) {
        self.guard.terminate();
    }
}

// --- Production Backend Implementations ---

/// Allowlist-jailed diagnostics shell backend (`ujail` + seccomp + rlimits).
#[derive(Debug, Clone)]
pub struct JailedDiagnosticsBackend {
    pub jail: DiagnosticsJailConfig,
    pub ephemeral_tmp_root: PathBuf,
}

impl TerminalBackend for JailedDiagnosticsBackend {
    fn profile(&self) -> Profile {
        Profile::Diagnostics
    }

    fn launch<'a>(&'a self, req: &'a BackendLaunchRequest) -> BackendFuture<'a> {
        Box::pin(async move {
            let tmp_guard = EphemeralDirGuard::create(&self.ephemeral_tmp_root, &req.terminal_id)?;
            let tmp_str = tmp_guard.dir.display().to_string();
            let mut env = SpawnSpec::default_env(&tmp_str, &req.username);
            env.push(("TMPDIR".into(), tmp_str));
            env.push(("LUCI_RS_TERMINAL_PROFILE".into(), "diagnostics".into()));

            let (program, args) =
                self.jail
                    .build_ujail_command(&req.terminal_id, &tmp_guard.dir, &env)?;
            if program == self.jail.ujail_bin {
                self.jail.give_to_jail_user(&tmp_guard.dir)?;
            }

            let spec = SpawnSpec {
                program,
                args,
                env,
                working_dir: tmp_guard.dir.clone(),
                cols: req.dims.cols,
                rows: req.dims.rows,
                rlimits: self.jail.rlimits,
                no_new_privs: true,
                uid: None,
                gid: None,
            };
            let pty = spawn_pty(&spec)?;
            Ok(wrap_pty(pty, Some(tmp_guard)))
        })
    }
}

/// Root maintenance shell backend (gated on CLI/UCI `allow_root`, ACL, and step-up).
#[derive(Debug, Clone)]
pub struct RootMaintenanceBackend {
    pub shell: PathBuf,
    pub args: Vec<String>,
}

impl TerminalBackend for RootMaintenanceBackend {
    fn profile(&self) -> Profile {
        Profile::Root
    }

    fn launch<'a>(&'a self, req: &'a BackendLaunchRequest) -> BackendFuture<'a> {
        Box::pin(async move {
            let home = if PathBuf::from("/root").exists() {
                "/root"
            } else {
                "/tmp"
            };
            let mut env = SpawnSpec::default_env(home, &req.username);
            env.push(("LUCI_RS_TERMINAL_PROFILE".into(), "root".into()));

            let spec = SpawnSpec {
                program: self.shell.clone(),
                args: self.args.clone(),
                env,
                working_dir: PathBuf::from(home),
                cols: req.dims.cols,
                rows: req.dims.rows,
                rlimits: ResourceLimits::root_default(),
                // Root maintenance sessions may invoke setuid tools (e.g. login/su)
                // when configured, so no_new_privs stays false here.
                no_new_privs: false,
                uid: None,
                gid: None,
            };
            let pty = spawn_pty(&spec)?;
            Ok(wrap_pty(pty, None))
        })
    }
}

/// Ephemeral `cloud-hypervisor` KVM MicroVM backend (`x86_64`).
#[derive(Debug, Clone)]
pub struct CloudHypervisorVmBackend {
    pub config: CloudHypervisorConfig,
}

impl TerminalBackend for CloudHypervisorVmBackend {
    fn profile(&self) -> Profile {
        Profile::Vm
    }

    fn launch<'a>(&'a self, req: &'a BackendLaunchRequest) -> BackendFuture<'a> {
        Box::pin(async move {
            let instance = VmInstance::launch(&self.config, &req.terminal_id).await?;
            let (console, guard, runtime_dir) = instance.into_parts();
            let (read_half, write_half) = console.into_split();
            Ok(ActiveBackend {
                reader: Box::new(VmReader { read_half }),
                writer: Box::new(VmWriter { write_half }),
                control: Box::new(VmControl {
                    guard,
                    _runtime_dir: runtime_dir,
                }),
            })
        })
    }
}

/// Registry mapping [`Profile`] -> [`TerminalBackend`].
#[derive(Debug, Default, Clone)]
pub struct BackendRegistry {
    backends: HashMap<Profile, Arc<dyn TerminalBackend>>,
}

impl BackendRegistry {
    pub fn register(&mut self, backend: Arc<dyn TerminalBackend>) {
        self.backends.insert(backend.profile(), backend);
    }

    pub async fn launch(&self, req: &BackendLaunchRequest) -> Result<ActiveBackend, BackendError> {
        let Some(backend) = self.backends.get(&req.profile) else {
            return Err(BackendError::UnsupportedProfile(req.profile));
        };
        backend.launch(req).await
    }
}

/// Helper channel-backed mock backend for deterministic integration tests.
#[derive(Debug)]
pub struct ChannelMockBackend {
    pub profile: Profile,
    pub mode: MockMode,
}

#[derive(Debug, Clone, Copy)]
pub enum MockMode {
    /// Echoes every byte written back to the reader.
    Echo,
    /// Continuously emits chunks every `interval_ms` (tests stdin-only idle timeout & flow control).
    Flood { interval_ms: u64 },
}

struct ChannelReader {
    rx: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
}

impl BackendReader for ChannelReader {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = Result<usize, BackendError>> + Send + 'a>> {
        Box::pin(async move {
            if self.pending.is_empty() {
                match self.rx.recv().await {
                    Some(chunk) => self.pending = chunk,
                    None => return Ok(0),
                }
            }
            let n = buf.len().min(self.pending.len());
            buf[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            Ok(n)
        })
    }
}

struct ChannelWriter {
    tx: mpsc::Sender<Vec<u8>>,
    last_resize: Arc<Mutex<ResizePayload>>,
}

impl BackendWriter for ChannelWriter {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), BackendError>> + Send + 'a>> {
        let payload = data.to_vec();
        Box::pin(async move {
            let _ = self.tx.send(payload).await;
            Ok(())
        })
    }

    fn resize(&self, dims: ResizePayload) -> Result<(), BackendError> {
        if let Ok(mut guard) = self.last_resize.try_lock() {
            *guard = dims;
        }
        Ok(())
    }
}

struct ChannelControl {
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    exited: bool,
}

impl BackendControl for ChannelControl {
    fn try_wait(&mut self) -> Result<Option<i32>, BackendError> {
        Ok(self.exited.then_some(0))
    }

    fn has_exited(&self) -> bool {
        self.exited
    }

    fn terminate(&mut self) {
        self.exited = true;
        if let Some(tx) = self.cancel.take() {
            let _ = tx.send(());
        }
    }
}

impl TerminalBackend for ChannelMockBackend {
    fn profile(&self) -> Profile {
        self.profile
    }

    fn launch<'a>(&'a self, req: &'a BackendLaunchRequest) -> BackendFuture<'a> {
        let mode = self.mode;
        let initial_dims = req.dims;
        Box::pin(async move {
            let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(16);
            let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(16);
            let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();

            tokio::spawn(async move {
                match mode {
                    MockMode::Echo => loop {
                        tokio::select! {
                            _ = &mut cancel_rx => break,
                            msg = in_rx.recv() => match msg {
                                Some(data) => {
                                    if out_tx.send(data).await.is_err() {
                                        break;
                                    }
                                }
                                None => break,
                            }
                        }
                    },
                    MockMode::Flood { interval_ms } => {
                        let mut tick =
                            tokio::time::interval(std::time::Duration::from_millis(interval_ms));
                        loop {
                            tokio::select! {
                                _ = &mut cancel_rx => break,
                                _ = tick.tick() => {
                                    if out_tx.send(b"flood-line\n".to_vec()).await.is_err() {
                                        break;
                                    }
                                }
                                _ = in_rx.recv() => {}
                            }
                        }
                    }
                }
            });

            Ok(ActiveBackend {
                reader: Box::new(ChannelReader {
                    rx: out_rx,
                    pending: Vec::new(),
                }),
                writer: Box::new(ChannelWriter {
                    tx: in_tx,
                    last_resize: Arc::new(Mutex::new(initial_dims)),
                }),
                control: Box::new(ChannelControl {
                    cancel: Some(cancel_tx),
                    exited: false,
                }),
            })
        })
    }
}
