# Building the Ephemeral KVM MicroVM Guest Image (`luci-rs-terminal-vm`)

`luci-rs-terminal-vm` boots a disposable `x86_64` guest under **`cloud-hypervisor`** using direct kernel boot (`--kernel vmlinux --initramfs initramfs.cpio.gz --cmdline "console=hvc0 ro quiet panic=-1" --seccomp true`).

## 1. Build the Ephemeral `initramfs.cpio.gz`

Run the rootless builder script (no `sudo` or `docker` required):

```sh
./scripts/build-vm-image.sh --out-dir ./dist/vm-image
```

What this produces:
- `dist/vm-image/initramfs.cpio.gz`: Alpine `x86_64` musl initramfs with network diagnostics (`ip`, `ss`, `ping`, `mtr`, `dig`, `curl`, `ssh`, `tcpdump`), read-only/ephemeral `/tmp` (`noexec,nosuid,nodev,size=32m`), `proc` (`hidepid=2`), non-root `diag` shell on `/dev/hvc0`, and automatic `poweroff -f` on exit.
- `dist/vm-image/SHA256SUMS`: reproducible SHA-256 digest.

The minirootfs is checked against a SHA-256 pinned in the script. The tool packages come over HTTPS from the Alpine mirror and are not checked further. A package that is missing or cannot be unpacked ends the build.

For an offline smoke-test initramfs using a local static `busybox`:

```sh
./scripts/build-vm-image.sh --minimal-host-busybox /bin/busybox --out-dir ./dist/vm-image-smoke
```

## 2. Obtain a `cloud-hypervisor`-Compatible `vmlinux` (`x86_64` PVH)

`cloud-hypervisor` boots an uncompressed `x86_64` ELF `vmlinux` (with `CONFIG_PVH=y`, `CONFIG_VIRTIO_CONSOLE=y`, `CONFIG_VIRTIO_NET=y`, `CONFIG_BLK_DEV_INITRD=y`, `CONFIG_DEVTMPFS=y`).

Recommended sources:
- Official Cloud Hypervisor direct-boot kernel release (`vmlinux.bin` / `vmlinux` from `cloud-hypervisor/linux` releases), or
- A minimal custom kernel built with Cloud Hypervisor's `ch-config-x86_64`.

## 3. Deploy Images to an `x86_64` OpenWrt 25.12 Router

Copy both verified files to `/usr/share/luci-rs-terminal-vm/` (preserved across `sysupgrade` by `/lib/upgrade/keep.d/luci-rs-terminal-vm`):

```sh
install -d -m 0755 /usr/share/luci-rs-terminal-vm
install -m 0644 vmlinux /usr/share/luci-rs-terminal-vm/vmlinux
install -m 0644 initramfs.cpio.gz /usr/share/luci-rs-terminal-vm/initramfs.cpio.gz

uci set luci-rs-terminal.main.allow_vm='1'
uci commit luci-rs-terminal
/etc/init.d/luci-rs-terminal-vm start   # the TAP interface; at every boot from now on
/etc/init.d/luci-rs-terminal restart
```

The package adds the firewall zone `vmdiag` with a forwarding to `wan`. From the VM
only ping and the ports 53, 80 and 443 pass, and only to public addresses; ssh to
port 22 is blocked.
