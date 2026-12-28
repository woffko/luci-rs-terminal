//! Daemon configuration with fail-closed defaults and OpenWrt UCI parsing.

use crate::DaemonError;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use termd_proto::profile::Profile;
use termd_proto::DEFAULT_PLUGIN_ID;
use termd_pty::jail::DiagnosticsJailConfig;
use termd_pty::peercred::PeerPolicy;
use termd_pty::ResourceLimits;
use termd_vm::config::CloudHypervisorConfig;

/// Default Unix socket path inside `/var/run/luci-rs-plugins/`.
pub const DEFAULT_SOCKET_PATH: &str = "/var/run/luci-rs-plugins/terminal/plugin.sock";
/// Default broker-private HMAC ticket key path (never mounted in gateway `ujail`).
pub const DEFAULT_TICKET_KEY_PATH: &str = "/var/run/luci-rs-broker-keys/terminal-ticket.key";

/// Opt-in stock LuCI / standalone fallback configuration.
///
/// Disabled by default (`enabled = false`) so `luci-rs-termd` opens ZERO TCP
/// ports when running under `luci-rs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandaloneConfig {
    pub enabled: bool,
    /// Preferred fallback: HTTP/WS over Unix socket behind `nginx`/`caddy` HTTPS
    /// (zero TCP ports on `luci-rs-termd`).
    pub unix_socket: Option<PathBuf>,
    /// Direct HTTPS/WSS fallback listener (TLS mandatory; plaintext HTTP forbidden).
    pub tls_listen: Option<SocketAddr>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Allowed `Host` header values (hostnames or IP literals, no scheme/port).
    pub allowed_hosts: Vec<String>,
    /// Directory holding the vendored zero-CDN terminal frontend (`index.html`, `vendor/*`).
    pub static_dir: PathBuf,
    /// Path to OpenWrt `ubus` binary used for `rpcd` session + ACL verification.
    pub ubus_bin: PathBuf,
    pub cookie_ttl_secs: u64,
    pub step_up_window_secs: u64,
}

impl Default for StandaloneConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            unix_socket: None,
            tls_listen: None,
            tls_cert: None,
            tls_key: None,
            allowed_hosts: Vec::new(),
            static_dir: PathBuf::from("/usr/share/luci-rs/apps/luci-rs-terminal/www"),
            ubus_bin: PathBuf::from("/bin/ubus"),
            cookie_ttl_secs: 1800,
            step_up_window_secs: 120,
        }
    }
}

/// Complete daemon configuration.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub enabled: bool,
    pub plugin_id: String,
    pub socket_path: PathBuf,
    pub socket_mode: u32,
    pub allowed_peer_uids: Vec<u32>,
    pub allowed_peer_gids: Vec<u32>,
    pub ticket_key_path: PathBuf,
    pub allow_diagnostics: bool,
    /// Root maintenance shell: OFF by default, CLI/UCI-only.
    pub allow_root: bool,
    /// KVM MicroVM profile: OFF by default unless `luci-rs-terminal-vm` is configured.
    pub allow_vm: bool,
    pub max_sessions: usize,
    pub max_sessions_per_user: usize,
    pub idle_timeout_diag_secs: u64,
    pub idle_timeout_root_secs: u64,
    pub idle_timeout_vm_secs: u64,
    pub max_lifetime_diag_secs: u64,
    pub max_lifetime_root_secs: u64,
    pub max_lifetime_vm_secs: u64,
    pub audit_syslog: bool,
    pub diagnostics: DiagnosticsJailConfig,
    pub ephemeral_tmp_root: PathBuf,
    pub root_shell: PathBuf,
    pub root_shell_args: Vec<String>,
    pub vm: CloudHypervisorConfig,
    pub standalone: StandaloneConfig,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            plugin_id: DEFAULT_PLUGIN_ID.into(),
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            socket_mode: 0o660,
            // Root (0) is allowed by default; operator/init script configures
            // the `luci-rs` gateway UID/GID explicitly.
            allowed_peer_uids: vec![0],
            allowed_peer_gids: Vec::new(),
            ticket_key_path: PathBuf::from(DEFAULT_TICKET_KEY_PATH),
            allow_diagnostics: true,
            allow_root: false,
            allow_vm: false,
            max_sessions: 4,
            max_sessions_per_user: 2,
            idle_timeout_diag_secs: 1200,
            idle_timeout_root_secs: 600,
            idle_timeout_vm_secs: 1200,
            max_lifetime_diag_secs: 14_400,
            max_lifetime_root_secs: 3_600,
            max_lifetime_vm_secs: 7_200,
            audit_syslog: true,
            diagnostics: DiagnosticsJailConfig::default(),
            ephemeral_tmp_root: PathBuf::from("/tmp/luci-rs-terminal-sessions"),
            root_shell: PathBuf::from("/bin/ash"),
            root_shell_args: vec!["-l".into()],
            vm: CloudHypervisorConfig::default(),
            standalone: StandaloneConfig::default(),
        }
    }
}

impl DaemonConfig {
    /// Returns whether `profile` is permitted by local daemon configuration.
    #[must_use]
    pub const fn is_profile_enabled(&self, profile: Profile) -> bool {
        match profile {
            Profile::Diagnostics => self.allow_diagnostics,
            Profile::Root => self.allow_root,
            Profile::Vm => self.allow_vm,
        }
    }

    /// Returns the idle timeout (seconds) for `profile`.
    #[must_use]
    pub const fn idle_timeout_secs(&self, profile: Profile) -> u64 {
        match profile {
            Profile::Diagnostics => self.idle_timeout_diag_secs,
            Profile::Root => self.idle_timeout_root_secs,
            Profile::Vm => self.idle_timeout_vm_secs,
        }
    }

    /// Returns the hard maximum session lifetime (seconds) for `profile`.
    #[must_use]
    pub const fn max_lifetime_secs(&self, profile: Profile) -> u64 {
        match profile {
            Profile::Diagnostics => self.max_lifetime_diag_secs,
            Profile::Root => self.max_lifetime_root_secs,
            Profile::Vm => self.max_lifetime_vm_secs,
        }
    }

    /// Builds the `SO_PEERCRED` allowlist policy for the primary Unix socket.
    #[must_use]
    pub fn peer_policy(&self) -> PeerPolicy {
        PeerPolicy::new(
            self.allowed_peer_uids.clone(),
            self.allowed_peer_gids.clone(),
        )
    }

    /// Validates all security invariants, failing closed on unsafe settings.
    pub fn validate(&self) -> Result<(), DaemonError> {
        if self.plugin_id.is_empty() || self.plugin_id.len() > 64 {
            return Err(DaemonError::Config("invalid plugin_id".into()));
        }
        if !self.socket_path.is_absolute() {
            return Err(DaemonError::Config("socket_path must be absolute".into()));
        }
        if self.max_sessions == 0 || self.max_sessions > 64 {
            return Err(DaemonError::Config(
                "max_sessions must be within 1..=64".into(),
            ));
        }
        if self.max_sessions_per_user == 0 || self.max_sessions_per_user > self.max_sessions {
            return Err(DaemonError::Config(
                "max_sessions_per_user must be within 1..=max_sessions".into(),
            ));
        }
        let limits = [
            self.idle_timeout_diag_secs,
            self.idle_timeout_root_secs,
            self.idle_timeout_vm_secs,
            self.max_lifetime_diag_secs,
            self.max_lifetime_root_secs,
            self.max_lifetime_vm_secs,
        ];
        if limits.contains(&0) {
            return Err(DaemonError::Config(
                "idle_timeout_* and max_lifetime_* must be at least 1 second".into(),
            ));
        }
        if self.allowed_peer_uids.is_empty() && self.allowed_peer_gids.is_empty() {
            return Err(DaemonError::Config(
                "at least one allowed peer UID or GID must be configured".into(),
            ));
        }
        if self.allow_diagnostics {
            self.diagnostics
                .validate()
                .map_err(|e| DaemonError::Config(e.to_string()))?;
        }
        if self.allow_vm {
            self.vm
                .validate()
                .map_err(|e| DaemonError::Config(e.to_string()))?;
        }
        if self.standalone.enabled {
            if self.standalone.unix_socket.is_none() && self.standalone.tls_listen.is_none() {
                return Err(DaemonError::Config(
                    "standalone.enabled requires standalone.unix_socket or standalone.tls_listen"
                        .into(),
                ));
            }
            if self.standalone.tls_listen.is_some()
                && (self.standalone.tls_cert.is_none() || self.standalone.tls_key.is_none())
            {
                return Err(DaemonError::Config(
                    "standalone.tls_listen requires both tls_cert and tls_key (plaintext HTTP is forbidden)"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    /// Loads configuration from an OpenWrt UCI file (`/etc/config/luci-rs-terminal`).
    pub fn load_uci_file(path: &Path) -> Result<Self, DaemonError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_uci_str(&raw)
    }

    /// Parses an OpenWrt UCI configuration string into [`DaemonConfig`].
    pub fn from_uci_str(input: &str) -> Result<Self, DaemonError> {
        let mut cfg = Self::default();
        let mut section = String::new();
        let mut custom_uids = Vec::new();
        let mut custom_gids = Vec::new();
        let mut custom_ro_mounts = Vec::new();

        for (line_no, raw_line) in input.lines().enumerate() {
            let line = strip_uci_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            let tokens = split_uci_tokens(line).map_err(|msg| {
                DaemonError::Config(format!("UCI syntax error on line {}: {msg}", line_no + 1))
            })?;
            match tokens.as_slice() {
                [kw, sec_type, ..] if kw == "config" => {
                    section = sec_type.clone();
                }
                [kw, key, val] if kw == "option" || kw == "list" => match section.as_str() {
                    "main" => {
                        apply_main_option(&mut cfg, &mut custom_uids, &mut custom_gids, key, val)?
                    }
                    "diagnostics" => {
                        apply_diag_option(&mut cfg, &mut custom_ro_mounts, key, val)?;
                    }
                    "vm" => apply_vm_option(&mut cfg.vm, key, val)?,
                    "standalone" => apply_standalone_option(&mut cfg.standalone, key, val)?,
                    _ => {}
                },
                _ => {
                    return Err(DaemonError::Config(format!(
                        "unrecognized UCI directive on line {}",
                        line_no + 1
                    )));
                }
            }
        }

        if !custom_uids.is_empty() || !custom_gids.is_empty() {
            cfg.allowed_peer_uids = custom_uids;
            cfg.allowed_peer_gids = custom_gids;
        }
        if !custom_ro_mounts.is_empty() {
            cfg.diagnostics.ro_mounts = custom_ro_mounts;
        }
        Ok(cfg)
    }
}

fn apply_main_option(
    cfg: &mut DaemonConfig,
    custom_uids: &mut Vec<u32>,
    custom_gids: &mut Vec<u32>,
    key: &str,
    val: &str,
) -> Result<(), DaemonError> {
    match key {
        "enabled" => cfg.enabled = parse_bool(key, val)?,
        "plugin_id" => cfg.plugin_id = val.to_owned(),
        "socket_path" => cfg.socket_path = PathBuf::from(val),
        "ticket_key_path" => cfg.ticket_key_path = PathBuf::from(val),
        "allow_diagnostics" => cfg.allow_diagnostics = parse_bool(key, val)?,
        "allow_root" => cfg.allow_root = parse_bool(key, val)?,
        "allow_vm" => cfg.allow_vm = parse_bool(key, val)?,
        "max_sessions" => cfg.max_sessions = parse_num(key, val)?,
        "max_sessions_per_user" => cfg.max_sessions_per_user = parse_num(key, val)?,
        "idle_timeout" | "idle_timeout_diag" => cfg.idle_timeout_diag_secs = parse_num(key, val)?,
        "idle_timeout_root" => cfg.idle_timeout_root_secs = parse_num(key, val)?,
        "idle_timeout_vm" => cfg.idle_timeout_vm_secs = parse_num(key, val)?,
        "max_lifetime_diag" => cfg.max_lifetime_diag_secs = parse_num(key, val)?,
        "max_lifetime_root" => cfg.max_lifetime_root_secs = parse_num(key, val)?,
        "max_lifetime_vm" => cfg.max_lifetime_vm_secs = parse_num(key, val)?,
        "audit_syslog" => cfg.audit_syslog = parse_bool(key, val)?,
        "allowed_peer_uid" => custom_uids.push(parse_num(key, val)?),
        "allowed_peer_gid" => custom_gids.push(parse_num(key, val)?),
        "root_shell" => cfg.root_shell = PathBuf::from(val),
        "ephemeral_tmp_root" => cfg.ephemeral_tmp_root = PathBuf::from(val),
        _ => {}
    }
    Ok(())
}

fn apply_diag_option(
    cfg: &mut DaemonConfig,
    custom_ro_mounts: &mut Vec<PathBuf>,
    key: &str,
    val: &str,
) -> Result<(), DaemonError> {
    match key {
        "ujail_bin" => cfg.diagnostics.ujail_bin = PathBuf::from(val),
        "require_ujail" => cfg.diagnostics.require_ujail = parse_bool(key, val)?,
        "seccomp_profile" => cfg.diagnostics.seccomp_profile = Some(PathBuf::from(val)),
        // Empty: no capability, and so no ping and no traceroute.
        "capabilities_profile" => {
            cfg.diagnostics.capabilities_profile =
                Some(val).filter(|val| !val.is_empty()).map(PathBuf::from);
        }
        "shell" => cfg.diagnostics.shell = PathBuf::from(val),
        "user" => cfg.diagnostics.user = Some(val.to_owned()),
        "group" => cfg.diagnostics.group = Some(val.to_owned()),
        "isolate_network" => cfg.diagnostics.isolate_network = parse_bool(key, val)?,
        "ro_mount" => custom_ro_mounts.push(PathBuf::from(val)),
        "max_procs" => {
            cfg.diagnostics.rlimits = ResourceLimits {
                max_procs: Some(parse_num(key, val)?),
                ..cfg.diagnostics.rlimits
            };
        }
        _ => {}
    }
    Ok(())
}

fn apply_vm_option(
    vm: &mut CloudHypervisorConfig,
    key: &str,
    val: &str,
) -> Result<(), DaemonError> {
    match key {
        "binary_path" => vm.binary_path = PathBuf::from(val),
        "kernel_path" => vm.kernel_path = PathBuf::from(val),
        "initramfs_path" => vm.initramfs_path = Some(PathBuf::from(val)),
        "rootfs_image_path" => vm.rootfs_image_path = Some(PathBuf::from(val)),
        "cmdline" => vm.cmdline = val.to_owned(),
        "vcpus" => vm.vcpus = parse_num(key, val)?,
        "memory_mib" => vm.memory_mib = parse_num(key, val)?,
        "runtime_root" => vm.runtime_root = PathBuf::from(val),
        "tap_interface" => vm.tap_interface = Some(val.to_owned()),
        "vsock_cid" => vm.vsock_cid = Some(parse_num(key, val)?),
        "console_connect_timeout_ms" => vm.console_connect_timeout_ms = parse_num(key, val)?,
        "require_kvm" => vm.require_kvm = parse_bool(key, val)?,
        _ => {}
    }
    Ok(())
}

fn apply_standalone_option(
    st: &mut StandaloneConfig,
    key: &str,
    val: &str,
) -> Result<(), DaemonError> {
    match key {
        "enabled" => st.enabled = parse_bool(key, val)?,
        "unix_socket" => st.unix_socket = Some(PathBuf::from(val)),
        "tls_listen" => {
            let addr: SocketAddr = val.parse().map_err(|e| {
                DaemonError::Config(format!("invalid standalone tls_listen '{val}': {e}"))
            })?;
            st.tls_listen = Some(addr);
        }
        "tls_cert" => st.tls_cert = Some(PathBuf::from(val)),
        "tls_key" => st.tls_key = Some(PathBuf::from(val)),
        "allowed_host" => st.allowed_hosts.push(val.to_owned()),
        "static_dir" => st.static_dir = PathBuf::from(val),
        "ubus_bin" => st.ubus_bin = PathBuf::from(val),
        "cookie_ttl_secs" => st.cookie_ttl_secs = parse_num(key, val)?,
        "step_up_window_secs" => st.step_up_window_secs = parse_num(key, val)?,
        _ => {}
    }
    Ok(())
}

fn parse_bool(key: &str, val: &str) -> Result<bool, DaemonError> {
    match val.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(DaemonError::Config(format!(
            "invalid boolean for '{key}': '{val}'"
        ))),
    }
}

fn parse_num<T: std::str::FromStr>(key: &str, val: &str) -> Result<T, DaemonError>
where
    T::Err: std::fmt::Display,
{
    val.parse::<T>()
        .map_err(|e| DaemonError::Config(format!("invalid number for '{key}': '{val}' ({e})")))
}

fn strip_uci_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_uci_tokens(line: &str) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
                out.push(std::mem::take(&mut current));
            } else if ch == '\\' && q == '"' {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            } else {
                current.push(ch);
            }
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
        } else if ch == '\'' || ch == '"' {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            quote = Some(ch);
        } else {
            current.push(ch);
        }
    }
    if quote.is_some() {
        return Err("unclosed quote");
    }
    if !current.is_empty() {
        out.push(current);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openwrt_uci_config_with_safe_defaults() {
        let uci = r#"
# OpenWrt luci-rs-terminal configuration
config main 'main'
    option enabled '1'
    option allow_diagnostics '1'
    option allow_root '0'
    option allow_vm '1'
    option max_sessions '4'
    option max_sessions_per_user '2'
    option idle_timeout_root '300'
    list allowed_peer_uid '0'
    list allowed_peer_gid '844'

config vm 'vm'
    option vcpus '2'
    option memory_mib '512'
    option tap_interface 'vm-diag0'

config standalone 'standalone'
    option enabled '0'
    option tls_listen '127.0.0.1:7682'
    option tls_cert '/etc/uhttpd.crt'
    option tls_key '/etc/uhttpd.key'
    list allowed_host 'router.lan'
"#;
        let cfg = DaemonConfig::from_uci_str(uci).expect("parse uci");
        cfg.validate().expect("valid");
        assert!(cfg.allow_diagnostics);
        assert!(!cfg.allow_root);
        assert!(cfg.allow_vm);
        assert_eq!(cfg.idle_timeout_root_secs, 300);
        assert_eq!(cfg.allowed_peer_uids, vec![0]);
        assert_eq!(cfg.allowed_peer_gids, vec![844]);
        assert_eq!(cfg.vm.vcpus, 2);
        assert_eq!(cfg.vm.memory_mib, 512);
        assert!(!cfg.standalone.enabled);
    }

    #[test]
    fn rejects_standalone_tcp_without_tls_material() {
        let mut cfg = DaemonConfig::default();
        cfg.standalone.enabled = true;
        cfg.standalone.tls_listen = Some("127.0.0.1:7682".parse().expect("addr"));
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_zero_time_limits() {
        type Mutator = fn(&mut DaemonConfig);
        let zero_cases: [(&str, Mutator); 6] = [
            ("idle_timeout_diag", |c| c.idle_timeout_diag_secs = 0),
            ("idle_timeout_root", |c| c.idle_timeout_root_secs = 0),
            ("idle_timeout_vm", |c| c.idle_timeout_vm_secs = 0),
            ("max_lifetime_diag", |c| c.max_lifetime_diag_secs = 0),
            ("max_lifetime_root", |c| c.max_lifetime_root_secs = 0),
            ("max_lifetime_vm", |c| c.max_lifetime_vm_secs = 0),
        ];

        for (uci_key, mutate) in zero_cases {
            let mut cfg = DaemonConfig::default();
            mutate(&mut cfg);
            assert!(
                cfg.validate().is_err(),
                "{uci_key} = 0 must be rejected by validate()"
            );

            let uci = format!("config main 'main'\n\toption {uci_key} '0'\n");
            let parsed = DaemonConfig::from_uci_str(&uci).expect("parse uci");
            assert!(
                parsed.validate().is_err(),
                "UCI option {uci_key} '0' must be rejected"
            );
        }

        // Setting all six limits to 1 second is valid.
        let one_sec = DaemonConfig {
            idle_timeout_diag_secs: 1,
            idle_timeout_root_secs: 1,
            idle_timeout_vm_secs: 1,
            max_lifetime_diag_secs: 1,
            max_lifetime_root_secs: 1,
            max_lifetime_vm_secs: 1,
            ..Default::default()
        };
        assert!(one_sec.validate().is_ok());
    }
}
