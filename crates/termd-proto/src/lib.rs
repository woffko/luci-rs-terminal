//! Wire protocol, profile definitions, bounded stream framing, and broker-signed
//! single-use ticket verification for `luci-rs-termd`.
//!
//! Strictly `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod codec;
pub mod frame;
pub mod profile;
pub mod ticket;

use thiserror::Error;

/// Maximum payload size for any single terminal frame (64 KiB).
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

/// Minimum allowed terminal width in columns.
pub const MIN_COLS: u16 = 10;
/// Maximum allowed terminal width in columns.
pub const MAX_COLS: u16 = 500;
/// Minimum allowed terminal height in rows.
pub const MIN_ROWS: u16 = 5;
/// Maximum allowed terminal height in rows.
pub const MAX_ROWS: u16 = 200;

/// Default plugin identifier matching `/usr/share/luci-rs/apps/terminal.json`.
pub const DEFAULT_PLUGIN_ID: &str = "luci-rs-terminal";

/// Errors produced by wire framing, validation, and broker ticket verification.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("empty frame")]
    EmptyFrame,
    #[error("frame payload too large ({size} bytes, max {MAX_FRAME_BYTES})")]
    FrameTooLarge { size: usize },
    #[error("unknown frame tag 0x{tag:02x}")]
    UnknownTag { tag: u8 },
    #[error("invalid flow control payload")]
    InvalidFlowControl,
    #[error("invalid resize dimensions: cols={cols} (allowed {MIN_COLS}..={MAX_COLS}), rows={rows} (allowed {MIN_ROWS}..={MAX_ROWS})")]
    InvalidDimensions { cols: u16, rows: u16 },
    #[error("JSON encoding/decoding error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unexpected EOF while reading frame")]
    UnexpectedEof,
    #[error("invalid ticket format")]
    InvalidTicketFormat,
    #[error("invalid ticket signature")]
    InvalidTicketSignature,
    #[error("ticket version {0} is unsupported")]
    UnsupportedTicketVersion(u8),
    #[error("ticket plugin_id mismatch")]
    PluginMismatch,
    #[error("ticket expired or not yet valid")]
    TicketExpired,
    #[error("ticket TTL exceeds maximum allowed window")]
    TicketTtlTooLong,
    #[error("ticket replay detected")]
    TicketReplayed,
    #[error("ticket replay cache saturated")]
    ReplayCacheFull,
    #[error("ticket payload contains invalid field '{0}'")]
    InvalidTicketField(&'static str),
    #[error("requested profile '{0}' is not authorized by ticket")]
    ProfileNotAuthorized(profile::Profile),
    #[error("step-up authentication is required for profile '{0}'")]
    StepUpRequired(profile::Profile),
    #[error("invalid ticket key: {0}")]
    InvalidKey(String),
}
