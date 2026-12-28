//! Validated `cloud-hypervisor` MicroVM configuration and argv builder.

use crate::VmError;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

/// Hard resource ceilings for ephemeral MicroVM sessions.
pub const MIN_VCPUS: u8 = 1;
pub const MAX_VCPUS: u8 = 4;
pub const MIN_MEMORY_MIB: u32 = 64;
pub const MAX_MEMORY_MIB: u32 = 2048;
pub const MIN_VSOCK_CID: u32 = 3;

/// Per-session runtime paths created inside a private `0700` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmRuntimePaths {
    pub dir: PathBuf,
    pub api_socket: PathBuf,
    pub console_socket: PathBuf,
    pub vsock_socket: PathBuf,
}

impl VmRuntimePaths {
    /// Derives all runtime socket paths under `runtime_root/<session_tag>`.
    pub fn for_session(runtime_root: &Path, session_tag: &str) -> Result<Self, VmError> {
        validate_safe_path(runtime_root, "runtime_root")?;
        validate_session_tag(session_tag)?;
        let dir = runtime_root.join(session_tag);
        Ok(Self {
            api_socket: dir.join("api.sock"),
            console_socket: dir.join("console.sock"),
            vsock_socket: dir.join("vsock.sock"),
            dir,
        })
    }
}

/// Configuration for the `cloud-hypervisor` MicroVM profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudHypervisorConfig {
    pub binary_path: PathBuf,
    pub kernel_path: PathBuf,
    pub initramfs_path: Option<PathBuf>,
    /// Optional read-only rootfs disk image (`readonly=on`).
    pub rootfs_image_path: Option<PathBuf>,
    pub cmdline: String,
    pub vcpus: u8,
    pub memory_mib: u32,
    pub runtime_root: PathBuf,
    /// Must remain `true` in production; enforced by `validate()`.
    pub seccomp: bool,
    /// Optional pre-configured `nftables`-isolated TAP interface name.
    pub tap_interface: Option<String>,
    /// Optional `virtio-vsock` guest CID (`>= 3`).
    pub vsock_cid: Option<u32>,
    /// Timeout waiting for `console.sock` readiness (ms).
    pub console_connect_timeout_ms: u64,
    /// Require `/dev/kvm` and `x86_64` host before spawning.
    pub require_kvm: bool,
}

impl Default for CloudHypervisorConfig {
    fn default() -> Self {
        Self {
            binary_path: PathBuf::from("/usr/bin/cloud-hypervisor"),
            kernel_path: PathBuf::from("/usr/share/luci-rs-terminal-vm/vmlinux"),
            initramfs_path: Some(PathBuf::from(
                "/usr/share/luci-rs-terminal-vm/initramfs.cpio.gz",
            )),
            rootfs_image_path: None,
            cmdline: "console=hvc0 ro quiet panic=-1".into(),
            vcpus: 1,
            memory_mib: 256,
            runtime_root: PathBuf::from("/var/run/luci-rs-terminal-vm"),
            seccomp: true,
            tap_interface: None,
            vsock_cid: None,
            console_connect_timeout_ms: 5_000,
            require_kvm: true,
        }
    }
}

impl CloudHypervisorConfig {
    /// Validates paths, resource caps, seccomp requirement, and safe identifiers.
    pub fn validate(&self) -> Result<(), VmError> {
        validate_safe_path(&self.binary_path, "binary_path")?;
        validate_safe_path(&self.kernel_path, "kernel_path")?;
        validate_safe_path(&self.runtime_root, "runtime_root")?;

        if let Some(ref initramfs) = self.initramfs_path {
            validate_safe_path(initramfs, "initramfs_path")?;
        }
        if let Some(ref rootfs) = self.rootfs_image_path {
            validate_safe_path(rootfs, "rootfs_image_path")?;
        }
        if self.initramfs_path.is_none() && self.rootfs_image_path.is_none() {
            return Err(VmError::InvalidConfig(
                "at least one of initramfs_path or rootfs_image_path must be configured".into(),
            ));
        }
        if !(MIN_VCPUS..=MAX_VCPUS).contains(&self.vcpus) {
            return Err(VmError::InvalidConfig(format!(
                "vcpus={} outside allowed range {MIN_VCPUS}..={MAX_VCPUS}",
                self.vcpus
            )));
        }
        if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.memory_mib) {
            return Err(VmError::InvalidConfig(format!(
                "memory_mib={} outside allowed range {MIN_MEMORY_MIB}..={MAX_MEMORY_MIB}",
                self.memory_mib
            )));
        }
        if !self.seccomp {
            return Err(VmError::InvalidConfig(
                "cloud-hypervisor seccomp must remain enabled".into(),
            ));
        }
        if self.cmdline.is_empty()
            || self.cmdline.len() > 512
            || self.cmdline.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(VmError::InvalidConfig(
                "cmdline contains control characters or invalid length".into(),
            ));
        }
        if let Some(ref tap) = self.tap_interface {
            validate_tap_name(tap)?;
        }
        if let Some(cid) = self.vsock_cid {
            if cid < MIN_VSOCK_CID {
                return Err(VmError::InvalidConfig(format!(
                    "vsock_cid must be >= {MIN_VSOCK_CID}"
                )));
            }
        }
        if self.console_connect_timeout_ms < 100 || self.console_connect_timeout_ms > 60_000 {
            return Err(VmError::InvalidConfig(
                "console_connect_timeout_ms must be within 100..=60000".into(),
            ));
        }
        Ok(())
    }

    /// Checks host prerequisites (architecture, `/dev/kvm`, binary, images).
    pub fn check_preflight(&self) -> Result<(), VmError> {
        self.validate()?;

        if self.require_kvm {
            if cfg!(not(target_arch = "x86_64")) {
                return Err(VmError::UnsupportedArchitecture);
            }
            if !Path::new("/dev/kvm").exists() {
                return Err(VmError::KvmUnavailable("/dev/kvm not found".into()));
            }
        }
        if !self.binary_path.exists() {
            return Err(VmError::KvmUnavailable(format!(
                "hypervisor binary not found at {}",
                self.binary_path.display()
            )));
        }
        if !self.kernel_path.exists() {
            return Err(VmError::InvalidConfig(format!(
                "kernel image not found at {}",
                self.kernel_path.display()
            )));
        }
        if let Some(ref initramfs) = self.initramfs_path {
            if !initramfs.exists() {
                return Err(VmError::InvalidConfig(format!(
                    "initramfs image not found at {}",
                    initramfs.display()
                )));
            }
        }
        if let Some(ref rootfs) = self.rootfs_image_path {
            if !rootfs.exists() {
                return Err(VmError::InvalidConfig(format!(
                    "rootfs image not found at {}",
                    rootfs.display()
                )));
            }
        }
        Ok(())
    }

    /// Builds the direct `argv` list for `cloud-hypervisor` (zero shell parsing).
    pub fn build_argv(&self, paths: &VmRuntimePaths) -> Result<Vec<String>, VmError> {
        self.validate()?;

        let mut args = vec![
            "--api-socket".into(),
            paths.api_socket.display().to_string(),
            "--kernel".into(),
            self.kernel_path.display().to_string(),
            "--cmdline".into(),
            self.cmdline.clone(),
            "--cpus".into(),
            format!("boot={}", self.vcpus),
            "--memory".into(),
            format!("size={}M", self.memory_mib),
            "--console".into(),
            format!("socket={}", paths.console_socket.display()),
            "--serial".into(),
            "off".into(),
            "--seccomp".into(),
            "true".into(),
        ];

        if let Some(ref initramfs) = self.initramfs_path {
            args.push("--initramfs".into());
            args.push(initramfs.display().to_string());
        }
        if let Some(ref rootfs) = self.rootfs_image_path {
            args.push("--disk".into());
            args.push(format!("path={},readonly=on", rootfs.display()));
        }
        if let Some(ref tap) = self.tap_interface {
            args.push("--net".into());
            args.push(format!("tap={tap}"));
        }
        if let Some(cid) = self.vsock_cid {
            args.push("--vsock".into());
            args.push(format!("cid={cid},socket={}", paths.vsock_socket.display()));
        }

        Ok(args)
    }
}

fn validate_safe_path(path: &Path, label: &str) -> Result<(), VmError> {
    let Some(s) = path.to_str() else {
        return Err(VmError::InvalidConfig(format!(
            "{label} must be valid UTF-8"
        )));
    };
    if !path.is_absolute()
        || s.contains('\0')
        || s.contains(',')
        || s.chars().any(char::is_whitespace)
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(VmError::InvalidConfig(format!(
            "{label} '{s}' is not a safe plain absolute path"
        )));
    }
    Ok(())
}

fn validate_session_tag(tag: &str) -> Result<(), VmError> {
    if tag.is_empty()
        || tag.len() > 64
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(VmError::InvalidConfig(format!(
            "invalid session_tag '{tag}'"
        )));
    }
    Ok(())
}

fn validate_tap_name(tap: &str) -> Result<(), VmError> {
    if tap.is_empty()
        || tap.len() > 15
        || !tap
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(VmError::InvalidConfig(format!(
            "invalid TAP interface name '{tap}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_hardened_cloud_hypervisor_argv() {
        let cfg = CloudHypervisorConfig {
            rootfs_image_path: Some(PathBuf::from("/usr/share/luci-rs-terminal-vm/rootfs.img")),
            tap_interface: Some("vm-diag0".into()),
            vsock_cid: Some(10),
            ..Default::default()
        };

        let paths = VmRuntimePaths::for_session(Path::new("/var/run/luci-rs-terminal-vm"), "s42")
            .expect("paths");
        let argv = cfg.build_argv(&paths).expect("argv");

        assert!(argv.windows(2).any(|w| w == ["--seccomp", "true"]));
        assert!(argv.windows(2).any(|w| w == ["--serial", "off"]));
        assert!(argv.windows(2).any(|w| w
            == [
                "--console",
                "socket=/var/run/luci-rs-terminal-vm/s42/console.sock"
            ]));
        assert!(argv.windows(2).any(|w| w
            == [
                "--disk",
                "path=/usr/share/luci-rs-terminal-vm/rootfs.img,readonly=on"
            ]));
        assert!(argv.windows(2).any(|w| w == ["--net", "tap=vm-diag0"]));
        assert!(argv.windows(2).any(|w| w
            == [
                "--vsock",
                "cid=10,socket=/var/run/luci-rs-terminal-vm/s42/vsock.sock"
            ]));
    }

    #[test]
    fn rejects_unsafe_vm_settings() {
        let no_seccomp = CloudHypervisorConfig {
            seccomp: false,
            ..Default::default()
        };
        assert!(no_seccomp.validate().is_err());

        let too_much_ram = CloudHypervisorConfig {
            memory_mib: 8192,
            ..Default::default()
        };
        assert!(too_much_ram.validate().is_err());

        let comma_injection = CloudHypervisorConfig {
            rootfs_image_path: Some(PathBuf::from("/tmp/img,readonly=off")),
            ..Default::default()
        };
        assert!(comma_injection.validate().is_err());

        let bad_tap = CloudHypervisorConfig {
            tap_interface: Some("eth0,mac=00:11".into()),
            ..Default::default()
        };
        assert!(bad_tap.validate().is_err());
    }
}
