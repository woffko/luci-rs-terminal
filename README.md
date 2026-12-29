# luci-rs-terminal

**A secure web terminal for OpenWrt 25.12+ (`apk`) and [`luci-rs`](https://github.com/woffko/luci-rs): a Rust daemon, jailed shells, no open TCP port.**

[![CI](https://github.com/woffko/luci-rs-terminal/actions/workflows/ci.yml/badge.svg)](https://github.com/woffko/luci-rs-terminal/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2021%20%7C%20MSRV%201.82-orange?logo=rust)](Cargo.toml)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-25.12%2B%20(apk)-00B5E2?logo=openwrt)](openwrt/luci-rs-terminal/Makefile)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

`luci-rs-terminal` replaces `luci-app-ttyd` and `ttyd` under `luci-rs`. It consists of the daemon `luci-rs-termd`, an `xterm.js` page that loads nothing from other sites, and the OpenWrt packages. An opt-in fallback with mandatory TLS serves stock LuCI and standalone deployments.

<p align="center">
  <img src="docs/screenshots/terminal.png" alt="Jailed diagnostics shell of luci-rs-terminal inside luci-rs on OpenWrt" width="100%" />
</p>

| As installed | `luci-rs-terminal` under `luci-rs` | `luci-app-ttyd` |
|---|---|---|
| Network | Unix socket, no TCP port | `ttyd` listens on TCP port `7681` of the LAN |
| Session start | Single-use ticket signed by the root broker, bound to the web session | The `login` prompt of the system |
| Default shell | User `nobody` in a `ujail` with seccomp, sees neither `/etc/shadow` nor the configuration | Root shell after `login` |
| Root shell | Off by default, allowed only over SSH; asks for the password and a confirmation | The normal case |
| End of the web session | Ends the shell and its background jobs | No connection between the two |

## Security Highlights

- **Zero TCP ports by default:** Listens exclusively on `/var/run/luci-rs-plugins/terminal/plugin.sock` (`0660 root:luci-rs`) verified with kernel `SO_PEERCRED`.
- **Preserves `luci-rs` `gateway ↔ broker` privilege separation:** Verifies single-use, short-lived `HMAC-SHA256` tickets signed by `luci-rs-broker` using `/var/run/luci-rs-broker-keys/terminal-ticket.key` (`0600 root:root`, inside a shared `0711 root:root` directory never mounted into the unprivileged gateway's `ujail`).
- **Three isolation profiles (`v0.1.0`):**
  1. `diagnostics` (default): Allowlist-mounted OpenWrt `ujail` + PID/Mount/UTS/IPC namespaces + OCI `seccomp` + `PR_SET_NO_NEW_PRIVS` + `rlimits` + per-session ephemeral temp directory (never mounts host `/` or `/etc`). `ping` and `traceroute` work: the shell has `CAP_NET_RAW`, and the seccomp profile narrows it down to ICMP (no packet sockets, no other raw sockets, no forged addresses).
  2. `root` (maintenance): Disabled by default (`allow_root = '0'`), CLI/UCI-only (no WebUI ACL grants `write.uci`), mandatory step-up password + Trusted Shell confirmation, structured syslog audit, stdin-only idle timeout, hard 60-minute lifetime cap, unmistakable red `ROOT MAINTENANCE SESSION` bar + one-click Kill button.
  3. `vm` (`x86_64` via `luci-rs-terminal-vm`): Ephemeral `cloud-hypervisor` KVM MicroVM (`--seccomp true`, read-only image, `virtio-console` Unix socket, `nftables`-isolated TAP, destroyed on disconnect).
- **Opt-in stock LuCI / standalone fallback:** Disabled by default (`standalone.enabled = '0'`). Supports reverse-proxy Unix socket (zero TCP ports) or mandatory-TLS HTTPS/WSS (`rustls`, PEM and DER cert/key support, zero plaintext HTTP) authenticating directly against OpenWrt `rpcd`/`ubus` ACL groups with anti-CSWSH `Origin` checks, CSRF tokens, rate limiting, and step-up verification.
- **Rust safety discipline:** `#![forbid(unsafe_code)]` across `termd-proto`, `termd-vm`, and `luci-rs-termd`; all POSIX PTY/ioctl/`pre_exec` syscalls isolated in `crates/termd-pty/src/pty.rs`.

## Quick Start

1. Build the package with the OpenWrt 25.12 SDK. The recipe needs Rust from the packages feed:

   ```sh
   # In the SDK
   ./scripts/feeds update packages && ./scripts/feeds install rust
   ln -s /path/to/luci-rs-terminal/openwrt/luci-rs-terminal package/luci-rs-terminal
   make package/luci-rs-terminal/compile V=s
   ```

2. Install it on the router beside `luci-rs`, and remove the old terminal if it is there:

   ```sh
   apk add --allow-untrusted /tmp/luci-rs-terminal-0.1.0-r*.apk
   apk del luci-app-ttyd ttyd
   ```

3. Reload the page of `luci-rs`, open **`Services › Terminal`**, choose **Diagnostics** and press **Connect**.

4. Only if you need a root shell in the browser, allow it over SSH:

   ```sh
   uci set luci-rs-terminal.main.allow_root=1
   uci commit luci-rs-terminal
   /etc/init.d/luci-rs-terminal restart
   ```

   Each root session asks for the password and a confirmation. It ends after 10 minutes without input and after one hour in any case.

## Installation Notes

`luci-rs-terminal` requires a `luci-rs` build that supports plugin WebSocket sessions (`docs/PLUGINS.md` in `luci-rs`, package `0.1.0-r11` or later).

- Installation order between `luci-rs` and `luci-rs-terminal` does not matter: `luci-rs-terminal` declares both `luci-rs-termd` and `luci-rs` users/groups, and its `postinst`/`postrm` scripts automatically reload `luci-rs-broker` and `luci-rs` (`sighup`) when running.
- Building from source: `luci-rs-terminal` from `0.1.0-r4` on needs `luci-rs` `0.1.0-r20` or later in the same OpenWrt tree, and the other way round. Both recipes name the number of the `luci-rs` user, and the build stops when they differ (`id of user luci-rs collides`). Ready-made packages can be combined freely.
- The package also reloads `rpcd`, which grants already signed-in sessions the newly installed ACL groups (tested on OpenWrt 25.12.7). Reload the browser tab to see the updated menu.

## Rights

Granular ACL groups are installed at `/usr/share/rpcd/acl.d/luci-rs-terminal.json`:

- **Menu entry and `diagnostics` profile:** require the `luci-rs-terminal-diag` ACL group (`read` access).
- **`vm` profile:** requires the `luci-rs-terminal-vm` ACL group, step-up password verification, and `luci-rs-terminal.main.allow_vm='1'`.
- **`root` profile:** `luci-rs-terminal-root` intentionally defines only a `write` section (`access-group`). An `rpcd` login entry in `/etc/config/rpcd` therefore needs `list write 'luci-rs-terminal-root'` or `list write '*'` — `list read '*'` is **not** enough. Opening a root shell also requires `luci-rs-terminal.main.allow_root='1'`, which cannot be set from the web interface and must be enabled over CLI/SSH.

## Configuration

Configuration lives in `/etc/config/luci-rs-terminal` (preserved across upgrades).

- Applying changes via `/etc/init.d/luci-rs-terminal reload` (which LuCI triggers automatically on UCI commit) restarts `luci-rs-termd` whenever `/etc/config/luci-rs-terminal` has changed, because `luci-rs-termd` reads UCI only at startup.
- `diagnostics.capabilities_profile ''` takes `ping` and `traceroute` away from the `diagnostics` shell.
- Restarting the daemon ends any active terminal sessions (sending a `daemon_shutdown` closing notice and waiting up to 3 seconds for sessions to clean up before exit).
- All six timeout limits (`idle_timeout_diag`, `idle_timeout_root`, `idle_timeout_vm`, `max_lifetime_diag`, `max_lifetime_root`, `max_lifetime_vm`) must be at least `1` second; `0` is rejected during configuration validation (`--check-config` and daemon startup).

## Standalone Mode

Standalone / stock LuCI fallback is disabled by default (`standalone.enabled = '0'`), keeping zero TCP ports open when running under `luci-rs`.

- **Direct TLS (`standalone.tls_listen`):** Must be set to a router address that is already up when `luci-rs-termd` starts, or `0.0.0.0:7682`. Binding `127.0.0.1` is reachable only from the router itself.
- **Certificate and key formats:** Both PEM and DER files are accepted (including OpenWrt `uhttpd`'s DER `/etc/uhttpd.crt` and `/etc/uhttpd.key`). `luci-rs-termd --check-config` verifies that the configured TLS files actually load.
- **Reverse proxy (`standalone.unix_socket`):** For deployments behind an HTTPS reverse proxy (such as `nginx` or `caddy`), point `standalone.unix_socket` at a Unix socket instead of opening a TCP listener, and proxy it under the same HTTPS origin (the daemon sends `Content-Security-Policy: ... frame-ancestors 'self'`).

## Limits

- **Session teardown boundary:** On disconnect, idle timeout, kill, or revocation, `luci-rs-termd` terminates every process belonging to the terminal shell's POSIX session (including background jobs that ignore `SIGHUP`), not just its first process group. A process that intentionally creates a new session of its own (`setsid`, such as a system service restarted from a root maintenance shell) continues running after the terminal closes.
- **Targets without seccomp (`riscv64`):** The package depends on `+USE_SECCOMP:procd-seccomp`. On builds without `CONFIG_USE_SECCOMP`, `procd-seccomp` is not installed; `ujail` runs the `diagnostics` shell without the seccomp filter and prints a notice in the terminal. The shell gets no `CAP_NET_RAW` then, so `ping` and `traceroute` do not work.

## VM Add-On (`luci-rs-terminal-vm`, `x86_64`)

- **Hypervisor and guest kernel:** Official OpenWrt 25.12 package feeds do not provide a `cloud-hypervisor` package. Install `/usr/bin/cloud-hypervisor` (upstream static `x86_64` release) and a PVH-bootable `x86_64` `vmlinux` kernel (e.g., from `cloud-hypervisor/linux` releases with `CONFIG_PVH`, `CONFIG_VIRTIO_CONSOLE`, `CONFIG_VIRTIO_NET`, `CONFIG_BLK_DEV_INITRD`, and `CONFIG_DEVTMPFS`) into `/usr/share/luci-rs-terminal-vm/`, alongside `initramfs.cpio.gz` built with [`scripts/build-vm-image.sh`](scripts/build-vm-image.sh). See [`docs/VM_IMAGE_GUIDE.md`](docs/VM_IMAGE_GUIDE.md).
- **Network isolation:** `luci-rs-terminal-vm` configures firewall zone `vmdiag` with forwarding to `wan` and fw4 chains (`luci_rs_vm_input`, `luci_rs_vm_forward`). From inside the MicroVM, only ICMP echo (ping) and TCP/UDP ports `53`, `80`, and `443` pass, and only to public addresses (RFC 1918, link-local, ULA, router host services, and outbound SSH port `22` are dropped).

## Repository Layout

- [DESIGN_BRIEF.md](DESIGN_BRIEF.md) — Security architecture & threat model.
- [docs/LUCI_RS_PLUGIN_WS_SPEC.md](docs/LUCI_RS_PLUGIN_WS_SPEC.md) — Terminal-specific plugin details (companion to `docs/PLUGINS.md` in `luci-rs`).
- [docs/VM_IMAGE_GUIDE.md](docs/VM_IMAGE_GUIDE.md) — Ephemeral KVM MicroVM guest image guide.
- `crates/termd-proto` — Binary wire framing (`0x00`–`0x04`), profile definitions, HMAC ticket verifier.
- `crates/termd-pty` — Audited POSIX PTY, `SO_PEERCRED`, session teardown (`KillGroupOnDrop`), allowlist `ujail` builder.
- `crates/termd-vm` — Ephemeral `cloud-hypervisor` KVM MicroVM backend.
- `crates/luci-rs-termd` — Main daemon (`UnixServer`, `SessionManager`, opt-in `standalone` HTTPS/WSS fallback).
- `frontend/www` — Zero-CDN vendored `@xterm/xterm@6.0.0` + `@xterm/addon-fit@0.11.0` strict-CSP UI.
- `openwrt/luci-rs-terminal` — OpenWrt 25.12 (`apk`) package (all 5 architecture families, `tls-rustcrypto` on MIPS/MIPSEL).
- `openwrt/luci-rs-terminal-vm` — Optional `x86_64` KVM MicroVM, TAP init script, and `nftables` isolation package.

## Development & Verification

Rust 1.82 or later.

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
```

## License

Apache License 2.0, see [LICENSE](LICENSE). The bundled `xterm.js` and its fit add-on are under the MIT license, see [NOTICE](NOTICE) and [`frontend/www/vendor`](frontend/www/vendor).
