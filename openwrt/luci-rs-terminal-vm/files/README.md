# `luci-rs-terminal-vm` (`x86_64` KVM MicroVM Add-On)

This package configures ephemeral `cloud-hypervisor` KVM MicroVM jumpbox
sessions for `luci-rs-terminal` with strict `nftables` network isolation.

## Setup Checklist

1. Ensure `/dev/kvm` is available and `/usr/bin/cloud-hypervisor` is installed.
2. Place your read-only guest images in `/usr/share/luci-rs-terminal-vm/`:
   - `vmlinux` (PVH / direct-boot Linux x86_64 kernel with `virtio-console` and `virtio-net`)
   - `initramfs.cpio.gz` (ephemeral read-only network diagnostics initramfs)
3. Enable the `vm` profile in UCI, bring up the isolated TAP interface (never
   bridged into `br-lan`; the init script does it at every boot) and restart
   `luci-rs-terminal`:
   ```sh
   uci set luci-rs-terminal.main.allow_vm='1'
   uci commit luci-rs-terminal
   /etc/init.d/luci-rs-terminal-vm start
   /etc/init.d/luci-rs-terminal restart
   ```

## Network

The package adds the firewall zone `vmdiag` with a forwarding to `wan`. From the VM
only ping and the ports 53, 80 and 443 pass, and only to public addresses; ssh to
port 22 is blocked.
