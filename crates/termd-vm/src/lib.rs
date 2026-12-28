//! Ephemeral `cloud-hypervisor` KVM MicroVM backend (`x86_64` jumpbox/sandbox).
//!
//! Strictly `#![forbid(unsafe_code)]`. Launches one disposable MicroVM per
//! authenticated `vm` session with `--seccomp true`, read-only image mounts,
//! `virtio-console` Unix socket transport, optional `nftables`-isolated TAP
//! networking, and automatic teardown on drop.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod config;
pub mod instance;

use thiserror::Error;

/// Errors returned by KVM MicroVM configuration, preflight checks, or lifecycle.
#[derive(Debug, Error)]
pub enum VmError {
    #[error("MicroVM backend requires x86_64 architecture")]
    UnsupportedArchitecture,
    #[error("KVM unavailable: {0}")]
    KvmUnavailable(String),
    #[error("invalid MicroVM configuration: {0}")]
    InvalidConfig(String),
    #[error("MicroVM runtime I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("process spawn error: {0}")]
    Pty(#[from] termd_pty::PtyError),
    #[error("MicroVM exited before console became ready (exit_code={0:?})")]
    EarlyExit(Option<i32>),
    #[error("timed out waiting for MicroVM console socket at {0}")]
    ConsoleTimeout(String),
}
