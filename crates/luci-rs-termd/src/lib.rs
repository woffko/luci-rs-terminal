//! `luci-rs-termd` — Hardened standalone web terminal daemon for `luci-rs` / OpenWrt 25.12+.
//!
//! Strictly `#![forbid(unsafe_code)]`. All POSIX PTY, `SO_PEERCRED`, and
//! `KillGroupOnDrop` syscalls are isolated inside `termd-pty`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod audit;
pub mod backend;
pub mod config;
pub mod session;
pub mod standalone;
pub mod unix_server;

use thiserror::Error;

/// Top-level daemon error type.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("protocol error: {0}")]
    Proto(#[from] termd_proto::ProtoError),
    #[error("PTY error: {0}")]
    Pty(#[from] termd_pty::PtyError),
    #[error("MicroVM error: {0}")]
    Vm(#[from] termd_vm::VmError),
    #[error("backend error: {0}")]
    Backend(#[from] backend::BackendError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(String),
}
