//! Async POSIX PTY allocation, resizing, and safe process-group spawning.

use crate::process_group::KillGroupOnDrop;
use crate::{PtyError, ResourceLimits};
use nix::fcntl::{fcntl, FcntlArg, FdFlag, OFlag};
use nix::pty::{openpty, Winsize};
use nix::sys::resource::{setrlimit as nix_setrlimit, Resource};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use termd_proto::frame::ResizePayload;
use tokio::io::unix::AsyncFd;

/// Held while a terminal is made and while a process is started. `openpty`
/// cannot set `FD_CLOEXEC` by itself: a shell that another thread starts in
/// between would inherit the terminal of somebody else.
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

/// Parameters for spawning a PTY-backed process.
#[derive(Debug, Clone)]
pub struct SpawnSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub working_dir: PathBuf,
    pub cols: u16,
    pub rows: u16,
    pub rlimits: ResourceLimits,
    pub no_new_privs: bool,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl SpawnSpec {
    /// Builds a clean baseline environment for interactive terminals.
    #[must_use]
    pub fn default_env(home: &str, user: &str) -> Vec<(String, String)> {
        vec![
            ("TERM".into(), "xterm-256color".into()),
            ("HOME".into(), home.into()),
            ("USER".into(), user.into()),
            ("LOGNAME".into(), user.into()),
            ("PATH".into(), "/usr/sbin:/usr/bin:/sbin:/bin".into()),
            ("LANG".into(), "C.UTF-8".into()),
        ]
    }
}

/// Async handle to the master side of a PTY pair.
///
/// Cloning shares the same underlying `Arc<AsyncFd<File>>` so reader, writer,
/// and resize operations run concurrently without mutex contention.
#[derive(Debug, Clone)]
pub struct PtyMaster {
    fd: Arc<AsyncFd<File>>,
}

impl PtyMaster {
    fn from_owned_fd(fd: OwnedFd) -> Result<Self, PtyError> {
        set_cloexec(&fd)?;
        set_nonblocking(&fd)?;
        let file = File::from(fd);
        // SAFETY: `file` exclusively owns the valid, non-blocking PTY master fd
        // returned by `openpty` and its ownership moves directly into `AsyncFd`
        // so the fd cannot be closed externally while registered with epoll.
        #[allow(unsafe_code)]
        let async_fd = unsafe { AsyncFd::register(file) }.map_err(|e| PtyError::Io(e.into()))?;
        Ok(Self {
            fd: Arc::new(async_fd),
        })
    }

    /// Reads bytes from the PTY master. Returns `Ok(0)` when the slave side
    /// closes (including Linux `EIO` on last slave close).
    pub async fn read(&self, buf: &mut [u8]) -> Result<usize, PtyError> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| {
                let mut f = inner.get_ref();
                match f.read(buf) {
                    Ok(n) => Ok(n),
                    // Linux returns EIO on PTY master read once all slave fds close.
                    Err(err) if err.raw_os_error() == Some(libc::EIO) => Ok(0),
                    Err(err) => Err(err),
                }
            }) {
                Ok(result) => return result.map_err(PtyError::Io),
                Err(_would_block) => continue,
            }
        }
    }

    /// Writes all bytes to the PTY master without busy-looping.
    pub async fn write_all(&self, mut data: &[u8]) -> Result<(), PtyError> {
        while !data.is_empty() {
            let mut guard = self.fd.writable().await?;
            let hung_up = guard.ready().is_write_closed();
            match guard.try_io(|inner| {
                let mut f = inner.get_ref();
                f.write(data)
            }) {
                Ok(Ok(0)) => {
                    return Err(PtyError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "PTY master closed during write",
                    )));
                }
                Ok(Ok(n)) => data = &data[n..],
                Ok(Err(err)) => return Err(PtyError::Io(err)),
                Err(_would_block) if hung_up => {
                    return Err(PtyError::Io(std::io::ErrorKind::BrokenPipe.into()));
                }
                Err(_would_block) => continue,
            }
        }
        Ok(())
    }

    /// Applies a validated `TIOCSWINSZ` resize to the PTY.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError> {
        let valid = ResizePayload::new(cols, rows)?;
        let ws = Winsize {
            ws_row: valid.rows,
            ws_col: valid.cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let raw_fd = self.fd.as_raw_fd();
        // SAFETY: `raw_fd` is an open PTY master fd owned by `self.fd` for the
        // duration of the call, and `&ws` is a valid initialized `Winsize`.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::ioctl(raw_fd, libc::TIOCSWINSZ as _, &ws) };
        if rc == -1 {
            return Err(PtyError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }
}

/// Running PTY session combining async master I/O and `KillGroupOnDrop`.
#[derive(Debug)]
pub struct PtySession {
    pub master: PtyMaster,
    pub guard: KillGroupOnDrop,
}

/// Spawns a child process attached to a newly allocated PTY in its own session
/// and process group (`setsid` + `TIOCSCTTY`).
pub fn spawn_pty(spec: &SpawnSpec) -> Result<PtySession, PtyError> {
    let valid_dims = ResizePayload::new(spec.cols, spec.rows)?;
    let ws = Winsize {
        ws_row: valid_dims.rows,
        ws_col: valid_dims.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };

    let _lock = SPAWN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let pty = openpty(Some(&ws), None)?;
    set_cloexec(&pty.master)?;
    set_cloexec(&pty.slave)?;

    let slave_file = File::from(pty.slave);
    let stdin_file = slave_file.try_clone()?;
    let stdout_file = slave_file.try_clone()?;
    let stderr_file = slave_file;

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .env_clear()
        .envs(spec.env.iter().map(|(k, v)| (k, v)))
        .current_dir(&spec.working_dir)
        .stdin(Stdio::from(stdin_file))
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    let rlimits = spec.rlimits;
    let no_new_privs = spec.no_new_privs;
    let uid = spec.uid;
    let gid = spec.gid;

    // SAFETY: The closure executes strictly async-signal-safe POSIX syscalls
    // after `fork()` and before `execve()`, with no heap allocations or locks.
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            apply_child_hardening(rlimits, uid, gid, no_new_privs)
        });
    }

    let child = cmd.spawn()?;
    let guard = KillGroupOnDrop::new(child.id())?;
    let master = PtyMaster::from_owned_fd(pty.master)?;
    Ok(PtySession { master, guard })
}

/// Spawns a non-PTY child process (such as `cloud-hypervisor`) in its own
/// process group (`setpgid(0, 0)`) with clean env, resource limits, and
/// `KillGroupOnDrop`.
pub fn spawn_process_group(
    program: &Path,
    args: &[String],
    env: &[(String, String)],
    working_dir: &Path,
    rlimits: ResourceLimits,
    no_new_privs: bool,
) -> Result<KillGroupOnDrop, PtyError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .current_dir(working_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // SAFETY: Executes only async-signal-safe syscalls between `fork` and `exec`.
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            apply_child_hardening(rlimits, None, None, no_new_privs)
        });
    }

    let _lock = SPAWN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let child = cmd.spawn()?;
    KillGroupOnDrop::new(child.id())
}

fn set_cloexec(fd: &OwnedFd) -> Result<(), PtyError> {
    fcntl(fd.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    Ok(())
}

fn set_nonblocking(fd: &OwnedFd) -> Result<(), PtyError> {
    let raw = fcntl(fd.as_raw_fd(), FcntlArg::F_GETFL)?;
    let flags = OFlag::from_bits_truncate(raw) | OFlag::O_NONBLOCK;
    fcntl(fd.as_raw_fd(), FcntlArg::F_SETFL(flags))?;
    Ok(())
}

#[allow(unsafe_code)]
fn apply_child_hardening(
    rlimits: ResourceLimits,
    uid: Option<u32>,
    gid: Option<u32>,
    no_new_privs: bool,
) -> Result<(), std::io::Error> {
    if rlimits.disable_core_dumps {
        set_rlimit(Resource::RLIMIT_CORE, 0)?;
    }
    if let Some(v) = rlimits.max_procs {
        set_rlimit(Resource::RLIMIT_NPROC, v)?;
    }
    if let Some(v) = rlimits.max_open_files {
        set_rlimit(Resource::RLIMIT_NOFILE, v)?;
    }
    if let Some(v) = rlimits.max_address_space_bytes {
        set_rlimit(Resource::RLIMIT_AS, v)?;
    }
    if let Some(v) = rlimits.max_file_size_bytes {
        set_rlimit(Resource::RLIMIT_FSIZE, v)?;
    }

    if let Some(target_gid) = gid {
        // SAFETY: Drop supplementary groups before changing GID/UID.
        unsafe {
            if libc::setgroups(0, std::ptr::null()) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setgid(target_gid) == -1 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    if let Some(target_uid) = uid {
        // SAFETY: Async-signal-safe UID drop before exec.
        unsafe {
            if libc::setuid(target_uid) == -1 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    if no_new_privs {
        // SAFETY: `PR_SET_NO_NEW_PRIVS` takes `(1, 0, 0, 0)` on Linux.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

fn set_rlimit(resource: Resource, limit: u64) -> Result<(), std::io::Error> {
    nix_setrlimit(resource, limit, limit).map_err(|e| std::io::Error::from_raw_os_error(e as i32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::signal::kill;
    use nix::unistd::Pid;
    use std::time::Duration;

    #[tokio::test]
    async fn spawns_pty_reads_output_and_resizes() {
        let spec = SpawnSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "echo hello-pty && stty size".into()],
            env: SpawnSpec::default_env("/tmp", "test"),
            working_dir: PathBuf::from("/tmp"),
            cols: 95,
            rows: 32,
            rlimits: ResourceLimits {
                max_procs: None,
                max_open_files: Some(128),
                max_address_space_bytes: None,
                max_file_size_bytes: Some(1024 * 1024),
                disable_core_dumps: true,
            },
            no_new_privs: true,
            uid: None,
            gid: None,
        };

        let mut session = spawn_pty(&spec).expect("spawn pty");
        session.master.resize(120, 40).expect("resize");

        let mut collected = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(3), session.master.read(&mut buf))
                .await
                .expect("timeout")
                .expect("read");
            if n == 0 {
                break;
            }
            collected.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8_lossy(&collected);
        assert!(text.contains("hello-pty"), "unexpected output: {text:?}");
        let _ = session.guard.try_wait();
    }

    #[tokio::test]
    async fn kill_group_on_drop_terminates_background_subshell() {
        let spec = SpawnSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "sleep 60 & echo $!; wait".into()],
            env: SpawnSpec::default_env("/tmp", "test"),
            working_dir: PathBuf::from("/tmp"),
            cols: 80,
            rows: 24,
            rlimits: ResourceLimits::root_default(),
            no_new_privs: true,
            uid: None,
            gid: None,
        };

        let session = spawn_pty(&spec).expect("spawn");
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(3), session.master.read(&mut buf))
            .await
            .expect("timeout")
            .expect("read");
        let child_pid: i32 = String::from_utf8_lossy(&buf[..n])
            .trim()
            .parse()
            .expect("parse background sleep pid");

        // Drop session: KillGroupOnDrop must kill both shell and background sleep.
        drop(session);
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Signal 0 checks existence; ESRCH means background process is gone.
        let exists = kill(Pid::from_raw(child_pid), None);
        assert!(
            exists.is_err(),
            "background child {child_pid} survived KillGroupOnDrop"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_spawn_pty_never_leaks_ptmx_or_other_pty() {
        use std::collections::HashSet;

        let ls_bin = if Path::new("/bin/ls").exists() {
            PathBuf::from("/bin/ls")
        } else {
            PathBuf::from("/usr/bin/ls")
        };

        let mut tasks = Vec::new();
        for _ in 0..12 {
            let ls_bin = ls_bin.clone();
            tasks.push(tokio::spawn(async move {
                let spec = SpawnSpec {
                    program: ls_bin,
                    args: vec!["-l".into(), "/proc/self/fd".into()],
                    env: SpawnSpec::default_env("/tmp", "test"),
                    working_dir: PathBuf::from("/tmp"),
                    cols: 80,
                    rows: 24,
                    rlimits: ResourceLimits {
                        max_procs: None,
                        max_open_files: Some(128),
                        max_address_space_bytes: None,
                        max_file_size_bytes: Some(1024 * 1024),
                        disable_core_dumps: true,
                    },
                    no_new_privs: true,
                    uid: None,
                    gid: None,
                };

                for _ in 0..50 {
                    let session = spawn_pty(&spec).expect("spawn pty");
                    let mut out = Vec::new();
                    let mut buf = [0u8; 512];
                    loop {
                        let n = tokio::time::timeout(
                            Duration::from_secs(3),
                            session.master.read(&mut buf),
                        )
                        .await
                        .expect("read timeout")
                        .expect("read pty");
                        if n == 0 {
                            break;
                        }
                        out.extend_from_slice(&buf[..n]);
                    }
                    let text = String::from_utf8_lossy(&out);
                    assert!(
                        !text.contains("ptmx"),
                        "child inherited master ptmx fd:\n{text}"
                    );
                    let pts_targets: HashSet<&str> = text
                        .split_whitespace()
                        .filter(|tok| tok.starts_with("/dev/pts/"))
                        .collect();
                    assert_eq!(
                        pts_targets.len(),
                        1,
                        "expected exactly 1 /dev/pts/* fd, got {pts_targets:?}:\n{text}"
                    );
                    drop(session);
                }
            }));
        }

        for task in tasks {
            task.await.expect("worker task panicked");
        }
    }
}
