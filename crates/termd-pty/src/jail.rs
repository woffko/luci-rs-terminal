//! Allowlist-based OpenWrt `ujail` invocation builder for the `diagnostics` profile.
//!
//! Never mounts host `/` or `/etc` wholesale: instead constructs a strict
//! allowlist of read-only binaries/libraries and minimal network config files,
//! paired with a private per-session ephemeral temp directory, `PR_SET_NO_NEW_PRIVS`
//! (`-c`), PID/proc isolation (`-p`), optional seccomp JSON (`-S`), and
//! unprivileged user/group execution (`-U` / `-G`).

use crate::{PtyError, ResourceLimits};
use std::path::{Component, Path, PathBuf};

/// Forbidden host paths that must NEVER appear in diagnostics allowlist mounts.
const FORBIDDEN_DIAG_MOUNTS: &[&str] = &[
    "/",
    "/etc",
    "/etc/shadow",
    "/etc/passwd",
    "/etc/dropbear",
    "/etc/luci-rs",
    "/etc/config",
    "/etc/ssl",
    "/etc/uhttpd.key",
    "/etc/openvpn",
    "/var/run/luci-rs-broker",
    "/var/run/luci-rs-broker-keys",
    "/var/run/luci-rs-plugins",
    "/root",
];

/// Configuration for the allowlist-jailed `diagnostics` shell.
#[derive(Debug, Clone)]
pub struct DiagnosticsJailConfig {
    pub ujail_bin: PathBuf,
    /// Fail closed when `ujail_bin` is absent (always `true` in production).
    pub require_ujail: bool,
    pub seccomp_profile: Option<PathBuf>,
    /// For `ping` and `traceroute`. Used only together with the filter, which
    /// narrows it down to ICMP.
    pub capabilities_profile: Option<PathBuf>,
    /// Comes with `procd-seccomp`; `ujail` can filter only if that is there.
    pub seccomp_lib: PathBuf,
    pub shell: PathBuf,
    pub user: Option<String>,
    pub group: Option<String>,
    pub isolate_network: bool,
    pub ro_mounts: Vec<PathBuf>,
    pub rlimits: ResourceLimits,
}

impl Default for DiagnosticsJailConfig {
    fn default() -> Self {
        Self {
            ujail_bin: PathBuf::from("/sbin/ujail"),
            require_ujail: true,
            seccomp_profile: Some(PathBuf::from("/etc/seccomp/luci-rs-terminal-diag.json")),
            capabilities_profile: Some(PathBuf::from(
                "/etc/capabilities/luci-rs-terminal-diag.json",
            )),
            seccomp_lib: PathBuf::from("/lib/libpreload-seccomp.so"),
            shell: PathBuf::from("/bin/ash"),
            user: Some("nobody".into()),
            group: Some("nogroup".into()),
            isolate_network: false,
            ro_mounts: vec![
                PathBuf::from("/bin"),
                PathBuf::from("/usr/bin"),
                PathBuf::from("/sbin"),
                PathBuf::from("/usr/sbin"),
                PathBuf::from("/lib"),
                PathBuf::from("/usr/lib"),
                // Programs with alternatives, such as /sbin/ip, are links to it.
                PathBuf::from("/usr/libexec"),
                PathBuf::from("/etc/resolv.conf"),
                PathBuf::from("/etc/hosts"),
                PathBuf::from("/etc/services"),
            ],
            rlimits: ResourceLimits::diagnostics_default(),
        }
    }
}

impl DiagnosticsJailConfig {
    /// Validates paths and rejects forbidden host secret mounts.
    pub fn validate(&self) -> Result<(), PtyError> {
        validate_plain_abs_path(&self.ujail_bin, "ujail_bin")?;
        validate_plain_abs_path(&self.shell, "shell")?;

        if let Some(ref seccomp) = self.seccomp_profile {
            validate_plain_abs_path(seccomp, "seccomp_profile")?;
        }
        if let Some(ref caps) = self.capabilities_profile {
            validate_plain_abs_path(caps, "capabilities_profile")?;
        }
        if let Some(ref user) = self.user {
            validate_identifier(user, "user")?;
        }
        if let Some(ref group) = self.group {
            validate_identifier(group, "group")?;
        }

        if self.ro_mounts.is_empty() {
            return Err(PtyError::InvalidJailConfig(
                "ro_mounts allowlist must not be empty".into(),
            ));
        }

        for mount in &self.ro_mounts {
            validate_plain_abs_path(mount, "ro_mount")?;
            if is_forbidden_diag_mount(mount) {
                return Err(PtyError::InvalidJailConfig(format!(
                    "mount '{}' is forbidden in diagnostics allowlist",
                    mount.display()
                )));
            }
        }
        Ok(())
    }

    /// Makes the user of the jail the owner of its private directory. It has
    /// mode 0700 and is made by root, so the shell could not use it otherwise.
    pub fn give_to_jail_user(&self, dir: &Path) -> Result<(), PtyError> {
        let Some(ref name) = self.user else {
            return Ok(());
        };
        let user = nix::unistd::User::from_name(name)?
            .ok_or_else(|| PtyError::InvalidJailConfig(format!("user '{name}' does not exist")))?;
        std::os::unix::fs::chown(dir, Some(user.uid.as_raw()), None)?;
        Ok(())
    }

    /// Builds the exact `(program, argv)` invocation for OpenWrt `ujail`.
    ///
    /// Only existing `ro_mounts` entries are appended so multi-arch OpenWrt
    /// systems (e.g., without `/usr/lib64`) start cleanly without weakening
    /// the allowlist.
    ///
    /// `ujail` gives the shell only the variables that are named to it: those
    /// of `env`, which the caller has to set for `ujail` itself.
    pub fn build_ujail_command(
        &self,
        session_tag: &str,
        ephemeral_tmp: &Path,
        env: &[(String, String)],
    ) -> Result<(PathBuf, Vec<String>), PtyError> {
        self.validate()?;
        validate_identifier(session_tag, "session_tag")?;
        validate_plain_abs_path(ephemeral_tmp, "ephemeral_tmp")?;

        if !self.ujail_bin.exists() {
            if self.require_ujail {
                return Err(PtyError::UjailUnavailable(
                    self.ujail_bin.display().to_string(),
                ));
            }
            return Ok((self.shell.clone(), vec!["-l".into()]));
        }

        let mut args = vec![
            "-n".into(),
            format!("luci-rs-term-{session_tag}"),
            "-p".into(),
            "-c".into(),
        ];

        if self.isolate_network {
            args.push("-N".into());
        }
        if let Some(ref user) = self.user {
            args.push("-U".into());
            args.push(user.clone());
        }
        if let Some(ref group) = self.group {
            args.push("-G".into());
            args.push(group.clone());
        }
        for (name, _) in env {
            args.push("-e".into());
            args.push(name.clone());
        }
        let seccomp = self.seccomp_profile.as_ref().filter(|p| p.exists());
        if let Some(seccomp) = seccomp {
            args.push("-S".into());
            args.push(seccomp.display().to_string());
        }
        if let Some(ref caps) = self.capabilities_profile {
            if seccomp.is_some() && self.seccomp_lib.exists() && caps.exists() {
                args.push("-C".into());
                args.push(caps.display().to_string());
            }
        }

        for mount in &self.ro_mounts {
            if mount.exists() {
                args.push("-r".into());
                args.push(mount.display().to_string());
            }
        }

        args.push("-w".into());
        args.push(ephemeral_tmp.display().to_string());

        args.push("--".into());
        args.push(self.shell.display().to_string());
        Ok((self.ujail_bin.clone(), args))
    }
}

/// Checks whether `path` is or resides inside a forbidden sensitive host path.
#[must_use]
pub fn is_forbidden_diag_mount(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        &raw
    };

    for &forbidden in FORBIDDEN_DIAG_MOUNTS {
        if forbidden == "/" || forbidden == "/etc" {
            if trimmed == forbidden {
                return true;
            }
        } else if trimmed == forbidden || trimmed.starts_with(&format!("{forbidden}/")) {
            return true;
        }
    }
    false
}

/// Validates a plain absolute path with no `..`, `.`, `:`, NUL, or whitespace.
pub fn validate_plain_abs_path(path: &Path, label: &str) -> Result<(), PtyError> {
    let Some(s) = path.to_str() else {
        return Err(PtyError::InvalidJailConfig(format!(
            "{label} must be valid UTF-8"
        )));
    };
    if !path.is_absolute()
        || s.contains('\0')
        || s.contains(':')
        || s.chars().any(char::is_whitespace)
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(PtyError::InvalidJailConfig(format!(
            "{label} '{s}' is not a plain safe absolute path"
        )));
    }
    Ok(())
}

fn validate_identifier(val: &str, label: &str) -> Result<(), PtyError> {
    if val.is_empty()
        || val.len() > 64
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(PtyError::InvalidJailConfig(format!(
            "invalid {label} '{val}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_allowlist_passes_validation_and_rejects_secret_paths() {
        let cfg = DiagnosticsJailConfig::default();
        assert!(cfg.validate().is_ok());

        for forbidden in [
            "/",
            "/etc",
            "/etc/shadow",
            "/etc/config",
            "/etc/config/wireless",
            "/etc/dropbear/dropbear_ed25519_host_key",
            "/etc/luci-rs/key.pem",
            "/var/run/luci-rs-broker-keys/terminal-ticket.key",
            "/root",
        ] {
            let mut bad = DiagnosticsJailConfig::default();
            bad.ro_mounts.push(PathBuf::from(forbidden));
            assert!(
                bad.validate().is_err(),
                "expected forbidden mount {forbidden} to fail validation"
            );
        }
    }

    #[test]
    fn rejects_colon_and_traversal_in_mount_paths() {
        let mut cfg = DiagnosticsJailConfig::default();
        cfg.ro_mounts.push(PathBuf::from("/bin:/tmp"));
        assert!(cfg.validate().is_err());

        let mut cfg2 = DiagnosticsJailConfig::default();
        cfg2.ro_mounts.push(PathBuf::from("/usr/../etc/shadow"));
        assert!(cfg2.validate().is_err());
    }

    #[test]
    fn fails_closed_when_required_ujail_missing() {
        let cfg = DiagnosticsJailConfig {
            ujail_bin: PathBuf::from("/nonexistent/ujail"),
            require_ujail: true,
            ..Default::default()
        };
        let err = cfg
            .build_ujail_command("s1", Path::new("/tmp/ephemeral-s1"), &[])
            .expect_err("must fail closed");
        assert!(matches!(err, PtyError::UjailUnavailable(_)));
    }

    #[test]
    fn names_the_environment_and_gives_capabilities_only_with_the_filter() {
        // Any file and any directory that exist will do.
        let here = PathBuf::from("/proc/self/status");
        let missing = PathBuf::from("/nonexistent/file");
        let command = |seccomp: &PathBuf, lib: &PathBuf| {
            let cfg = DiagnosticsJailConfig {
                ujail_bin: here.clone(),
                seccomp_profile: Some(seccomp.clone()),
                seccomp_lib: lib.clone(),
                capabilities_profile: Some(here.clone()),
                ..Default::default()
            };
            let env = [("TMPDIR".to_owned(), "/tmp/s1".to_owned())];
            let (_, args) = cfg
                .build_ujail_command("s1", Path::new("/tmp/s1"), &env)
                .expect("command");
            // What stands behind "--" is for the shell.
            let end = args.iter().position(|a| a == "--").expect("end");
            args[..end].to_vec()
        };
        let has = |args: &[String], option: &str, value: &str| {
            args.windows(2).any(|w| w[0] == option && w[1] == value)
        };
        let file = "/proc/self/status";

        let args = command(&here, &here);
        assert!(has(&args, "-e", "TMPDIR"), "{args:?}");
        assert!(!args.iter().any(|a| a.contains("TMPDIR=")), "{args:?}");
        assert!(has(&args, "-S", file) && has(&args, "-C", file));
        for (seccomp, lib) in [(&missing, &here), (&here, &missing)] {
            let args = command(seccomp, lib);
            assert!(!args.iter().any(|a| a == "-C"), "{args:?}");
        }
    }
}
