# Build a disposable guest for luci-rs-terminal

`luci-rs-terminal-vm` boots a disposable `x86_64` guest under [Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor) using direct kernel boot (`--kernel vmlinux --initramfs initramfs.cpio.gz --cmdline "console=hvc0 ro quiet panic=-1" --seccomp true`).

## 1. Build the Ephemeral `initramfs.cpio.gz`

Run the [image builder](../scripts/build-vm-image.sh) as a regular user.

```sh
./scripts/build-vm-image.sh --out-dir ./dist/vm-image
```

The output directory contains two files.

- `dist/vm-image/initramfs.cpio.gz`: Alpine `x86_64` musl initramfs with network diagnostics (`ip`, `ss`, `ping`, `mtr`, `dig`, `curl`, `ssh`, `tcpdump`), temporary `/tmp` (`noexec,nosuid,nodev,size=32m`), `proc` (`hidepid=2`), non-root `diag` shell on `/dev/hvc0`, and automatic `poweroff -f` on exit.
- `dist/vm-image/SHA256SUMS`: reproducible SHA-256 digest.

The downloaded [Alpine](https://alpinelinux.org/) minirootfs is checked against a SHA-256 pinned in the script. The tool packages come over HTTPS from the Alpine mirror and are not checked further. A package that is missing or cannot be unpacked ends the build.

With `--rootfs-tarball FILE` the script uses a local Alpine archive without
checking its checksum. Verify it first. To build Alpine offline, also pass
`--no-extra-tools`. Otherwise the script still downloads the extra packages.
Use `--guest-ip CIDR`, `--guest-gw ADDRESS` and `--guest-dns ADDRESS` to
set the guest's IPv4 address, gateway and resolver.

For a separate offline test, use a local static BusyBox binary.

```sh
./scripts/build-vm-image.sh --minimal-host-busybox /bin/busybox --out-dir ./dist/vm-image-smoke
```

## 2. Obtain a `cloud-hypervisor`-Compatible `vmlinux` (`x86_64` PVH)

`cloud-hypervisor` boots an uncompressed `x86_64` ELF `vmlinux` (with `CONFIG_PVH=y`, `CONFIG_VIRTIO_CONSOLE=y`, `CONFIG_VIRTIO_NET=y`, `CONFIG_BLK_DEV_INITRD=y`, `CONFIG_DEVTMPFS=y`).

Recommended sources:
- Official Cloud Hypervisor direct-boot kernel release (`vmlinux.bin` / `vmlinux` from [kernel releases](https://github.com/cloud-hypervisor/linux/releases)), or
- A minimal custom kernel built with Cloud Hypervisor's `ch-config-x86_64`.

## 3. Deploy Images to an `x86_64` OpenWrt 25.12 Router

Install the [add-on](../README.md#virtual-machine) and the [static x86_64 hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor/releases) at `/usr/bin/cloud-hypervisor`. OpenWrt 25.12 feeds do not supply the hypervisor. Check that `/dev/kvm` is available. Restarting the terminal closes all sessions.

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

The add-on creates the `vmdiag` firewall zone and forwards to `wan`.
Removing the package removes the zone. The forwarding rules allow
rate-limited echo requests and TCP or UDP to ports 53, 80 and 443.
They exclude RFC 1918, link-local and IPv6 unique local destinations.
The guest cannot use router management services or outgoing SSH on port 22.

## Guest settings

The add-on creates section `vm` in `/etc/config/luci-rs-terminal`.
These are the defaults after installation.

| Option | Default | Meaning |
|---|---|---|
| `binary_path` | `/usr/bin/cloud-hypervisor` | Hypervisor executable. |
| `kernel_path` | `/usr/share/luci-rs-terminal-vm/vmlinux` | Direct-boot kernel. |
| `initramfs_path` | `/usr/share/luci-rs-terminal-vm/initramfs.cpio.gz` | Required. Omitting it selects this default. An empty path is invalid. |
| `rootfs_image_path` | Unset | Optional additional read-only disk. The initramfs is still required. |
| `cmdline` | `console=hvc0 ro quiet panic=-1` | Guest kernel arguments. |
| `vcpus` | 1 | From 1 to 4. |
| `memory_mib` | 256 | From 64 to 2,048 MiB. |
| `runtime_root` | `/var/run/luci-rs-terminal-vm` | Parent directory of temporary session sockets. |
| `tap_interface` | `vm-diag0` | Remove this option for an offline guest. Do not rename the interface. Firewall rules and the zone use this exact name. |
| `vsock_cid` | Unset | Optional guest socket ID, at least 3. |
| `console_connect_timeout_ms` | 5000 | Time to wait for the console in milliseconds. |
| `require_kvm` | 1 | Check for an x86_64 host and KVM before starting. |
