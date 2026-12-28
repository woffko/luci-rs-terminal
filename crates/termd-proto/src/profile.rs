//! Isolation profiles, ACL group mappings, and termination reasons.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Execution isolation profile for a terminal session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// Allowlist-jailed diagnostics shell (`ujail` / namespaces + seccomp + rlimit).
    Diagnostics,
    /// Full root maintenance shell (disabled by default, CLI/UCI-only, step-up + audit).
    Root,
    /// Ephemeral `cloud-hypervisor` KVM MicroVM jumpbox (`x86_64` only).
    Vm,
}

impl Profile {
    /// Returns the OpenWrt `rpcd` ACL group required for this profile.
    #[must_use]
    pub const fn acl_group(self) -> &'static str {
        match self {
            Self::Diagnostics => "luci-rs-terminal-diag",
            Self::Root => "luci-rs-terminal-root",
            Self::Vm => "luci-rs-terminal-vm",
        }
    }

    /// Returns whether this profile mandates a fresh step-up password check.
    #[must_use]
    pub const fn requires_step_up(self) -> bool {
        matches!(self, Self::Root | Self::Vm)
    }

    /// Returns whether idle timers for this profile must reset ONLY on client
    /// `stdin` input (ignoring noisy background output such as `ping` or `tail -f`).
    #[must_use]
    pub const fn stdin_only_idle_reset(self) -> bool {
        matches!(self, Self::Root)
    }

    /// Parses a profile from its canonical lowercase name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "diagnostics" | "diag" => Some(Self::Diagnostics),
            "root" => Some(Self::Root),
            "vm" => Some(Self::Vm),
            _ => None,
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Diagnostics => f.write_str("diagnostics"),
            Self::Root => f.write_str("root"),
            Self::Vm => f.write_str("vm"),
        }
    }
}

/// Structured reason explaining why a terminal session terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReason {
    /// Child shell or MicroVM exited normally.
    ProcessExited,
    /// Client disconnected or closed the WebSocket/socket cleanly.
    ClientClosed,
    /// Session idle timer elapsed without required activity.
    IdleTimeout,
    /// Hard maximum session lifetime elapsed.
    MaxLifetimeReached,
    /// Parent WebUI session was logged out or revoked.
    SessionRevoked,
    /// Operator explicitly clicked the Kill Session button.
    OperatorKilled,
    /// Daemon shutting down gracefully.
    DaemonShutdown,
    /// Protocol violation or backend I/O error.
    ProtocolError,
    /// Backend failed to start or encountered an unrecoverable I/O error.
    BackendError,
}

impl fmt::Display for TerminationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::ProcessExited => "process_exited",
            Self::ClientClosed => "client_closed",
            Self::IdleTimeout => "idle_timeout",
            Self::MaxLifetimeReached => "max_lifetime_reached",
            Self::SessionRevoked => "session_revoked",
            Self::OperatorKilled => "operator_killed",
            Self::DaemonShutdown => "daemon_shutdown",
            Self::ProtocolError => "protocol_error",
            Self::BackendError => "backend_error",
        };
        f.write_str(label)
    }
}
