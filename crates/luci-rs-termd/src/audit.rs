//! Structured audit logging (tracing + optional OpenWrt `logger` syslog sink).

use std::path::Path;
use termd_proto::profile::{Profile, TerminationReason};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tracing::{info, warn};

/// Emits structured security audit events for terminal session lifecycles.
#[derive(Debug, Clone)]
pub struct AuditLogger {
    syslog_enabled: bool,
}

impl AuditLogger {
    #[must_use]
    pub const fn new(syslog_enabled: bool) -> Self {
        Self { syslog_enabled }
    }

    pub fn log_session_start(
        &self,
        terminal_id: &str,
        session_id: &str,
        username: &str,
        client_ip: &str,
        profile: Profile,
        transport: &str,
    ) {
        info!(
            event = "terminal_session_start",
            terminal_id,
            session_id,
            username,
            client_ip,
            profile = %profile,
            transport,
            "terminal session started"
        );
        if self.syslog_enabled {
            let msg = format!(
                "event=session_start terminal_id={terminal_id} session_id={session_id} user={username:?} client_ip={client_ip} profile={profile} transport={transport}"
            );
            spawn_syslog("authpriv.notice", msg);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_session_end(
        &self,
        terminal_id: &str,
        session_id: &str,
        username: &str,
        client_ip: &str,
        profile: Profile,
        duration_secs: u64,
        reason: TerminationReason,
        exit_code: Option<i32>,
    ) {
        info!(
            event = "terminal_session_end",
            terminal_id,
            session_id,
            username,
            client_ip,
            profile = %profile,
            duration_secs,
            reason = %reason,
            exit_code = ?exit_code,
            "terminal session ended"
        );
        if self.syslog_enabled {
            let exit_str = exit_code.map_or_else(|| "none".into(), |c| c.to_string());
            let msg = format!(
                "event=session_end terminal_id={terminal_id} session_id={session_id} user={username:?} client_ip={client_ip} profile={profile} duration_secs={duration_secs} reason={reason} exit_code={exit_str}"
            );
            spawn_syslog("authpriv.notice", msg);
        }
    }

    pub fn log_auth_denied(&self, transport: &str, detail: &str) {
        warn!(
            event = "terminal_auth_denied",
            transport, detail, "terminal authorization denied"
        );
        if self.syslog_enabled {
            let msg = format!("event=auth_denied transport={transport} detail={detail}");
            spawn_syslog("authpriv.warning", msg);
        }
    }

    pub fn log_revocation(&self, session_id: &str, killed_count: usize) {
        info!(
            event = "terminal_session_revoked",
            session_id, killed_count, "revoked terminal sessions"
        );
        if self.syslog_enabled {
            let msg =
                format!("event=session_revoked session_id={session_id} killed={killed_count}");
            spawn_syslog("authpriv.notice", msg);
        }
    }
}

/// Each entry for the system log starts a process. Entries above this number are
/// only in the output of the daemon, which procd writes to the same log.
static LOGGERS: Semaphore = Semaphore::const_new(4);

fn spawn_syslog(priority: &'static str, message: String) {
    let logger_bin = Path::new("/usr/bin/logger");
    if !logger_bin.exists() {
        return;
    }
    let sanitized: String = message
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(512)
        .collect();
    let Ok(permit) = LOGGERS.try_acquire() else {
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        let _ = Command::new("/usr/bin/logger")
            .args(["-t", "luci-rs-termd", "-p", priority, "--", &sanitized])
            .status()
            .await;
    });
}
