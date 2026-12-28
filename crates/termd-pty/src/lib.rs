//! Audited POSIX PTY, `SO_PEERCRED`, process-group teardown (`KillGroupOnDrop`),
//! resource limits, and allowlist `ujail` invocation helpers.
//!
//! This is the ONLY crate in the workspace permitted to call `unsafe` OS APIs
//! (`pre_exec` process setup and `TIOCSWINSZ` ioctl). Every `unsafe` block is
//! minimized and documented with a `SAFETY` invariant.

#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod jail;
pub mod peercred;
pub mod process_group;
pub mod pty;

use thiserror::Error;

/// Errors returned by POSIX PTY, jail, and peer-credential operations.
#[derive(Debug, Error)]
pub enum PtyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("POSIX syscall error: {0}")]
    Nix(#[from] nix::Error),
    #[error("protocol validation error: {0}")]
    Proto(#[from] termd_proto::ProtoError),
    #[error("peer credential rejected (uid={uid}, gid={gid}, pid={pid})")]
    PeerDenied { uid: u32, gid: u32, pid: i32 },
    #[error("invalid jail configuration: {0}")]
    InvalidJailConfig(String),
    #[error("required ujail binary unavailable at {0}")]
    UjailUnavailable(String),
}

/// Process resource limits enforced in child `pre_exec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Max number of processes/threads (`RLIMIT_NPROC`).
    pub max_procs: Option<u64>,
    /// Max open file descriptors (`RLIMIT_NOFILE`).
    pub max_open_files: Option<u64>,
    /// Max virtual address space in bytes (`RLIMIT_AS`).
    pub max_address_space_bytes: Option<u64>,
    /// Max created file size in bytes (`RLIMIT_FSIZE`).
    pub max_file_size_bytes: Option<u64>,
    /// Always disable core dumps (`RLIMIT_CORE = 0`).
    pub disable_core_dumps: bool,
}

impl ResourceLimits {
    /// Conservative resource limits for the `diagnostics` profile.
    #[must_use]
    pub const fn diagnostics_default() -> Self {
        Self {
            max_procs: Some(64),
            max_open_files: Some(128),
            max_address_space_bytes: Some(256 * 1024 * 1024),
            max_file_size_bytes: Some(16 * 1024 * 1024),
            disable_core_dumps: true,
        }
    }

    /// Minimal guardrails for root maintenance sessions (disables core dumps
    /// and bounds open files without breaking legitimate maintenance tools).
    #[must_use]
    pub const fn root_default() -> Self {
        Self {
            max_procs: None,
            max_open_files: Some(1024),
            max_address_space_bytes: None,
            max_file_size_bytes: None,
            disable_core_dumps: true,
        }
    }

    /// Guardrails for the `cloud-hypervisor` VMM process.
    #[must_use]
    pub const fn vmm_default() -> Self {
        Self {
            max_procs: None,
            max_open_files: Some(512),
            max_address_space_bytes: None,
            max_file_size_bytes: Some(64 * 1024 * 1024),
            disable_core_dumps: true,
        }
    }
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self::diagnostics_default()
    }
}
