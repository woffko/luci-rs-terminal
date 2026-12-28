//! Ephemeral `cloud-hypervisor` MicroVM instance lifecycle and console bridge.

use crate::config::{CloudHypervisorConfig, VmRuntimePaths};
use crate::VmError;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use termd_pty::process_group::KillGroupOnDrop;
use termd_pty::pty::spawn_process_group;
use termd_pty::ResourceLimits;
use tokio::net::UnixStream;
use tracing::debug;

/// Removes the private per-session VM runtime directory on drop.
#[derive(Debug)]
pub struct RuntimeDirGuard {
    dir: PathBuf,
}

impl RuntimeDirGuard {
    fn create(dir: PathBuf) -> Result<Self, VmError> {
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir })
    }
}

impl Drop for RuntimeDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Live ephemeral MicroVM instance.
///
/// Field declaration order matters: `guard` drops before `_runtime_dir` so the
/// VMM process group is terminated and reaped before removing its socket dir.
#[derive(Debug)]
pub struct VmInstance {
    pub console: UnixStream,
    pub guard: KillGroupOnDrop,
    _runtime_dir: RuntimeDirGuard,
}

impl VmInstance {
    /// Consumes the instance into its console stream, process-group guard, and
    /// runtime directory guard without dropping any resources prematurely.
    #[must_use]
    pub fn into_parts(self) -> (UnixStream, KillGroupOnDrop, RuntimeDirGuard) {
        (self.console, self.guard, self._runtime_dir)
    }
    /// Launches an ephemeral `cloud-hypervisor` MicroVM and connects to its
    /// `virtio-console` Unix domain socket.
    pub async fn launch(
        config: &CloudHypervisorConfig,
        session_tag: &str,
    ) -> Result<Self, VmError> {
        config.check_preflight()?;
        let paths = VmRuntimePaths::for_session(&config.runtime_root, session_tag)?;
        let runtime_dir = RuntimeDirGuard::create(paths.dir.clone())?;
        let argv = config.build_argv(&paths)?;

        debug!(
            binary = %config.binary_path.display(),
            session_tag,
            vcpus = config.vcpus,
            memory_mib = config.memory_mib,
            "launching ephemeral cloud-hypervisor MicroVM"
        );

        let mut guard = spawn_process_group(
            &config.binary_path,
            &argv,
            &[],
            &paths.dir,
            ResourceLimits::vmm_default(),
            true,
        )?;

        let timeout = Duration::from_millis(config.console_connect_timeout_ms);
        let deadline = Instant::now() + timeout;

        loop {
            match UnixStream::connect(&paths.console_socket).await {
                Ok(console) => {
                    return Ok(Self {
                        console,
                        guard,
                        _runtime_dir: runtime_dir,
                    });
                }
                Err(_) => {
                    if let Some(code) = guard.try_wait()? {
                        return Err(VmError::EarlyExit(Some(code)));
                    }
                    if Instant::now() >= deadline {
                        return Err(VmError::ConsoleTimeout(
                            paths.console_socket.display().to_string(),
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }

    /// Checks whether the hypervisor process has exited without blocking.
    pub fn try_wait(&mut self) -> Result<Option<i32>, VmError> {
        Ok(self.guard.try_wait()?)
    }

    /// Forcefully terminates the MicroVM process group immediately.
    pub fn terminate(&mut self) {
        self.guard.terminate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn mock_vmm_lifecycle_connects_console_and_cleans_up_on_drop() {
        let base = std::env::temp_dir().join(format!("termd-vm-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");

        let kernel = base.join("vmlinux");
        let initramfs = base.join("initramfs.cpio.gz");
        fs::write(&kernel, b"stub").expect("write kernel");
        fs::write(&initramfs, b"stub").expect("write initramfs");

        // Tiny Python mock VMM that parses `--console socket=...`, binds it,
        // echoes one line back, and waits until terminated by KillGroupOnDrop.
        let mock_vmm = base.join("mock-ch.py");
        let script = r#"#!/usr/bin/env python3
import os, socket, sys, time
sock_path = None
for i, arg in enumerate(sys.argv):
    if arg == "--console" and i + 1 < len(sys.argv):
        val = sys.argv[i + 1]
        if val.startswith("socket="):
            sock_path = val[len("socket="):]
assert sock_path, "missing --console socket="
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(1)
conn, _ = srv.accept()
data = conn.recv(64)
conn.sendall(b"vm:" + data)
time.sleep(30)
"#;
        fs::write(&mock_vmm, script).expect("write mock vmm");
        fs::set_permissions(&mock_vmm, fs::Permissions::from_mode(0o755)).expect("chmod");

        let runtime_root = base.join("run");
        let cfg = CloudHypervisorConfig {
            binary_path: mock_vmm,
            kernel_path: kernel,
            initramfs_path: Some(initramfs),
            rootfs_image_path: None,
            cmdline: "console=hvc0 ro".into(),
            vcpus: 1,
            memory_mib: 128,
            runtime_root: runtime_root.clone(),
            seccomp: true,
            tap_interface: None,
            vsock_cid: None,
            console_connect_timeout_ms: 3_000,
            require_kvm: false,
        };

        let mut vm = VmInstance::launch(&cfg, "sess1").await.expect("launch");
        let session_dir = runtime_root.join("sess1");
        assert!(session_dir.exists());

        vm.console.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 32];
        let n = vm.console.read(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"vm:ping");

        // Drop must kill the mock VMM and delete its ephemeral runtime dir.
        drop(vm);
        assert!(
            !session_dir.exists(),
            "ephemeral VM runtime dir was not deleted on drop"
        );
        let _ = fs::remove_dir_all(&base);
    }
}
