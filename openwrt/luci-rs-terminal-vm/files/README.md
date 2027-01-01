# `luci-rs-terminal-vm` (`x86_64` KVM MicroVM Add-On)

Each session starts a disposable Linux virtual machine. Closing the terminal destroys the guest.

## Setup Checklist

1. Check that `/dev/kvm` is available and `/usr/bin/cloud-hypervisor` is installed.
2. Place your read-only guest images in `/usr/share/luci-rs-terminal-vm/`:
   - `vmlinux` (PVH / direct-boot Linux x86_64 kernel with `virtio-console` and `virtio-net`)
   - `initramfs.cpio.gz` (ephemeral read-only network diagnostics initramfs)
3. Restarting the terminal ends all sessions. Enable the `vm` profile in UCI, bring up the isolated TAP interface (never
   bridged into `br-lan`; the init script does it at every boot) and restart
   `luci-rs-terminal`:
   ```sh
   uci set luci-rs-terminal.main.allow_vm='1'
   uci commit luci-rs-terminal
   /etc/init.d/luci-rs-terminal-vm start
   /etc/init.d/luci-rs-terminal restart
   ```

## Network

The add-on creates the `vmdiag` firewall zone and forwards to `wan`.
Removing the package removes the zone. The forwarding rules allow
rate-limited echo requests and TCP or UDP to ports 53, 80 and 443.
They exclude RFC 1918, link-local and IPv6 unique local destinations.
The guest cannot use router management services or outgoing SSH on port 22.
