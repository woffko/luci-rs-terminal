//! RAII process-group teardown guard (`KillGroupOnDrop`).
//!
//! Guarantees that every terminal shell or MicroVM process group receives
//! `SIGHUP` -> grace period -> `SIGKILL` and is reaped via `waitpid`. For a shell
//! this covers its whole session, jobs in the background included. Only a program
//! that has called `setsid` itself, such as a daemon, goes on.

use crate::PtyError;
use nix::errno::Errno;
use nix::sys::signal::{kill, Signal};
use nix::sys::wait::{waitid, waitpid, Id, WaitPidFlag, WaitStatus};
use nix::unistd::Pid;
use std::time::{Duration, Instant};

const DEFAULT_GRACE_PERIOD: Duration = Duration::from_millis(250);
const POLL_INTERVAL: Duration = Duration::from_millis(15);

/// Owns a spawned child process that is the leader of its own process group
/// (`pgid == pid`). On drop, terminates the entire process group and reaps it.
#[derive(Debug)]
pub struct KillGroupOnDrop {
    pid: Pid,
    grace_period: Duration,
    reaped: bool,
    exit_code: Option<i32>,
}

impl KillGroupOnDrop {
    /// Creates a guard for a child process whose process group ID equals `pid`.
    ///
    /// Returns an error if `pid <= 1` to avoid ever signaling PID 0/1 or `-1`.
    pub fn new(raw_pid: u32) -> Result<Self, PtyError> {
        let pid_i32 = i32::try_from(raw_pid).map_err(|_| {
            PtyError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "child pid out of i32 range",
            ))
        })?;
        if pid_i32 <= 1 {
            return Err(PtyError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to guard pid <= 1",
            )));
        }
        Ok(Self {
            pid: Pid::from_raw(pid_i32),
            grace_period: DEFAULT_GRACE_PERIOD,
            reaped: false,
            exit_code: None,
        })
    }

    /// Sets the `SIGHUP` -> `SIGKILL` grace period before forced termination.
    #[must_use]
    pub fn with_grace_period(mut self, grace_period: Duration) -> Self {
        self.grace_period = grace_period;
        self
    }

    /// Returns the guarded child PID (also its PGID).
    #[must_use]
    pub fn pid(&self) -> i32 {
        self.pid.as_raw()
    }

    /// Non-blocking check for child exit. Returns `Ok(Some(exit_code))` once
    /// exited and reaped, or `Ok(None)` if still running.
    pub fn try_wait(&mut self) -> Result<Option<i32>, PtyError> {
        if self.reaped {
            return Ok(self.exit_code);
        }
        match waitpid(self.pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => Ok(None),
            Ok(status) => {
                self.record_status(status);
                Ok(self.exit_code)
            }
            Err(Errno::ECHILD) => {
                self.reaped = true;
                Ok(self.exit_code)
            }
            Err(err) => Err(PtyError::Nix(err)),
        }
    }

    /// Whether the child has ended. It is not reaped, so its number (which is
    /// also the number of its session) cannot be given to another process.
    #[must_use]
    pub fn has_exited(&self) -> bool {
        self.reaped
            || matches!(
                waitid(
                    Id::Pid(self.pid),
                    WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT,
                ),
                Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) | Err(Errno::ECHILD)
            )
    }

    /// Sends `SIGHUP` to every process of the session, waits up to
    /// `grace_period`, then sends `SIGKILL` to what is left and reaps the child.
    /// A shell with job control gives each job a process group of its own, so
    /// signalling the group of the shell alone would leave its jobs running.
    pub fn terminate(&mut self) {
        if self.reaped {
            return;
        }
        let group = Pid::from_raw(-self.pid.as_raw());
        let _ = kill(group, Signal::SIGHUP);
        self.signal_session(Signal::SIGHUP);

        let deadline = Instant::now() + self.grace_period;
        while Instant::now() < deadline {
            if self.has_exited() && !self.signal_session(Signal::SIGHUP) {
                break;
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        let _ = kill(group, Signal::SIGKILL);
        for _ in 0..20 {
            if !self.signal_session(Signal::SIGKILL) {
                break;
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        loop {
            match waitpid(self.pid, None) {
                Ok(status) => {
                    self.record_status(status);
                    break;
                }
                Err(Errno::EINTR) => continue,
                Err(_) => {
                    self.reaped = true;
                    break;
                }
            }
        }
    }

    /// Signals the living processes of the session except its leader and tells
    /// whether there were any.
    fn signal_session(&self, signal: Signal) -> bool {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return false;
        };
        let mut found = false;
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<i32>().ok())
            else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            // pid (name) state ppid pgrp session; the name may contain anything.
            let mut fields = stat.rsplit(')').next().unwrap_or("").split_whitespace();
            let state = fields.next().unwrap_or("Z");
            let session = fields.nth(2).and_then(|f| f.parse::<i32>().ok());
            if pid != self.pid.as_raw()
                && session == Some(self.pid.as_raw())
                && !matches!(state, "Z" | "X")
            {
                found = true;
                let _ = kill(Pid::from_raw(pid), signal);
            }
        }
        found
    }

    fn record_status(&mut self, status: WaitStatus) {
        match status {
            WaitStatus::Exited(_, code) => {
                self.reaped = true;
                self.exit_code = Some(code);
            }
            WaitStatus::Signaled(_, sig, _) => {
                self.reaped = true;
                self.exit_code = Some(128 + (sig as i32));
            }
            _ => {}
        }
    }
}

impl Drop for KillGroupOnDrop {
    fn drop(&mut self) {
        self.terminate();
    }
}
