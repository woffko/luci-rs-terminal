# Design Brief: `luci-rs-terminal` Security Architecture (`v0.1.0`)

## 1. Purpose and Scope

`luci-rs-terminal` is a standalone, security-hardened web terminal daemon (`luci-rs-termd`) and OpenWrt 25.12+ (`apk`) package designed primarily as a native Unix-socket WebSocket plugin for `luci-rs`, with an opt-in, TLS-only fallback for stock LuCI / standalone deployments.

It replaces stock `ttyd` + `luci-app-ttyd`, eliminating:
- Plaintext mixed-content iframes (`http://<host>:7681/`),
- Always-on C daemons exposing unauthenticated TCP listeners with flat root privileges,
- Coupling of PTY/isolation/hypervisor code into `luci-rs` core.

### Agreed `v0.1.0` Scope
1. **Isolation profiles included in `v0.1.0`:**
   - **`diagnostics` (default):** Allowlist-based `ujail` / Linux namespace sandbox + `seccomp` + `no_new_privs` + `rlimit`/`cgroups` + unprivileged UID.
   - **`root` (maintenance, CLI/UCI-only):** Disabled by default (`allow_root = 0`), toggleable **only** via local CLI/UCI (never via WebUI), gated on `luci-rs-terminal-root` ACL + mandatory step-up authentication + Trusted Shell confirmation + syslog audit trail + stdin-only idle timeout + absolute session lifetime cap.
   - **`vm` (`cloud-hypervisor` KVM MicroVM, `x86_64`):** Ephemeral hardware-virtualized jumpbox/sandbox via `cloud-hypervisor` (`--seccomp true`, read-only image, `virtio-console`/`AF_VSOCK` Unix socket, `nftables`-isolated TAP or offline mode, destroyed on disconnect). Modularized in `crates/termd-vm` so non-`x86_64` builds remain zero-bloat and `luci-rs-terminal-vm` packages cleanly as an `x86_64`-only add-on.
2. **Integration transports:**
   - **Primary (`luci-rs`, default — zero TCP ports):** Unix domain socket `/var/run/luci-rs-plugins/terminal/plugin.sock` (`0660 root:luci-rs`) with `SO_PEERCRED` verification **and** broker-signed single-use HMAC-SHA256 tickets.
   - **Fallback (stock LuCI / standalone — disabled by default):** Opt-in via `standalone_enabled = 1`; supports either a reverse-proxy Unix socket (`nginx`/`caddy` over HTTPS, still zero TCP ports on `luci-rs-termd`) or a built-in **TLS-only** HTTPS/WSS listener (plaintext HTTP is forbidden), authenticating directly against OpenWrt `rpcd`/`ubus` ACL groups with strict `Host`/`Origin` checks and step-up authentication.

---

## 2. Threat Model and Security Invariants

### 2.1 Preserving the `luci-rs` Gateway/Broker Privilege Boundary

In `luci-rs`, the network-facing `luci-rs` **gateway** runs unprivileged (`user luci-rs`) inside `ujail` without `ubusd` access, while **`luci-rs-broker`** owns sessions, ACL evaluation, and step-up verification.

**Risk:** If `luci-rs-termd` trusted JSON identity fields (`username`, `allowed_profiles`, `step_up`) sent by the gateway solely on the strength of `SO_PEERCRED` (`uid == luci-rs`), a gateway compromise would allow forging a `root` or `vm` terminal request and bypassing `luci-rs-broker`.

**Mitigation (Broker-Signed One-Time Tickets):**
1. A 256-bit HMAC key lives at `/var/run/luci-rs-broker-keys/terminal-ticket.key` (`0600 root:root`, inside the shared `0711 root:root` directory that is never mounted into the gateway's `ujail`).
2. Before upgrading a terminal WebSocket, `luci-rs-broker` verifies the session cookie, ACL groups (`luci-rs-terminal-{diag,root,vm}`), and fresh step-up password / Trusted Shell confirmation (mandatory for `root` and `vm`), then mints a short-lived (default 30 s TTL), single-use `BrokerTicket` signed with `HMAC-SHA256`.
3. The gateway proxies the opaque ticket over `/var/run/luci-rs-plugins/terminal/plugin.sock`.
4. `luci-rs-termd` independently verifies:
   - `SO_PEERCRED` peer UID/GID matches the configured `luci-rs` peer policy,
   - `HMAC-SHA256` signature in constant time (`subtle`),
   - Ticket version, non-expired timestamp (with bounded clock skew), and single-use `jti` replay cache,
   - Requested profile is explicitly authorized in the signed ticket AND enabled in local UCI config,
   - `step_up == true` for `root` and `vm` profiles.
5. `RevokeSession` events (signed by broker or sent over a dedicated broker control socket) immediately kill all active PTYs and MicroVMs for that `session_id`.

### 2.2 Isolation Profile Design

| Profile | Primary Boundary | Default State | Step-Up Auth | Idle Reset | Max Lifetime | Key Hardening |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `diagnostics` | Allowlist `ujail` + PID/Mount/UTS/IPC ns + `seccomp` + `rlimit` | Enabled | Optional (ACL `luci-rs-terminal-diag`) | Real payload | 4 h (configurable) | Empty `tmpfs` `/`, explicit read-only allowlist mounts (no `/etc/shadow`, `/etc/dropbear`, `/etc/luci-rs`, `/etc/config`), `/proc` `hidepid=2`, `no_new_privs`, non-root UID, `tmpfs` `/tmp` (`noexec,nosuid,nodev`) |
| `root` | Process-group PTY + ACL + step-up + audit | **Disabled (`0`), CLI/UCI-only** | **Mandatory** + Trusted Shell confirm | **Client `stdin` ONLY** | **60 min hard cap** | Excluded from WebUI UCI writes; dedicated `setsid`+`TIOCSCTTY` group; `KillGroupOnDrop`; structured syslog audit (start/end/user/IP/duration/reason) |
| `vm` (`x86_64`) | KVM hardware virtualization (`cloud-hypervisor`) | Disabled (`0`) unless `luci-rs-terminal-vm` configured | **Mandatory** (ACL `luci-rs-terminal-vm`) | Real payload | 2 h (configurable) | Separate guest kernel; `--seccomp true`; read-only rootfs/initramfs; no host FS mounts; `virtio-console` Unix socket; `nftables`-isolated TAP or offline; ephemeral runtime dir deleted on drop |

#### Why Allowlist Mounts Over Blacklist Masking for `diagnostics`
Mounting host `/` or `/etc` read-only and masking a few known secret paths is fragile: third-party OpenWrt packages routinely store WireGuard/OpenVPN/IPsec keys, Wi-Fi PSKs, PPPoE secrets, and TLS keys in `/etc/config/*`, `/etc/ssl`, `/etc/uhttpd.key`, `/var/run`, or `/tmp`. Instead, `diagnostics` constructs a minimal allowlist mount tree inside `ujail` containing only the required binaries, shared libraries, `/etc/resolv.conf`, and `/etc/hosts`, with a fresh `tmpfs` `/tmp` (`noexec,nosuid,nodev`) and PID-namespaced `/proc`.

#### Why `cloud-hypervisor` MicroVM Over Unprivileged LXC
Unprivileged LXC still shares the host router kernel and relies on unprivileged `userns`, which has a long history of Linux kernel privilege-escalation CVEs (`nf_tables`, `overlayfs`) and pulls `liblxc` onto the router. `cloud-hypervisor` provides a hardware virtualization boundary (VT-x/AMD-V + separate guest kernel) with a minimal Rust VMM and built-in seccomp filtering.

### 2.3 Stock LuCI / Standalone Fallback Security
When `standalone_enabled = 0` (the default), **zero TCP ports are opened**.
When explicitly enabled (`standalone_enabled = 1`):
1. **Preferred fallback (`standalone_unix_socket`):** HTTP/WS served on a Unix socket behind `nginx`/`caddy` HTTPS on `:443` (still zero TCP ports on `luci-rs-termd`).
2. **Direct TLS fallback (`standalone_tls_listen`):**
   - **Mandatory TLS (rustls)** using configured cert/key; plaintext HTTP is rejected at startup.
   - Strict `Host` allowlist and `Origin` same-origin checks (blocks CSWSH and DNS rebinding).
   - Authenticates against OpenWrt `rpcd`/`ubus` (`session.login` + `session.access`) mapped to the exact same `luci-rs-terminal-{diag,root,vm}` ACL groups.
   - `HttpOnly; Secure; SameSite=Strict` session cookies, per-IP login/step-up rate limiting, and mandatory step-up re-authentication for `root` and `vm`.
   - Enforces the exact same `allow_root` CLI/UCI-only policy, session caps, wire protocol, and `KillGroupOnDrop` lifecycle.

### 2.4 Process Lifecycle and DoS Containment
- **Zero idle processes:** No PTY, shell, or MicroVM exists unless an authenticated terminal session is open.
- **`KillGroupOnDrop`:** Every session runs in its own session and process group (`setsid` + `TIOCSCTTY`). On disconnect, idle timeout, max-lifetime expiry, or `RevokeSession`, `luci-rs-termd` sends `SIGHUP` to `-pgid`, waits a short grace period, sends `SIGKILL` to `-pgid`, and reaps the child.
- **Bounded memory & backpressure:**
  - Maximum frame size: `64 KiB` (`65536` bytes).
  - Bounded async channels between backend reader and socket writer.
  - Explicit `FlowControl::Pause` / `FlowControl::Resume` (`0x02`) stops reading from the PTY/VM when the client or proxy falls behind (preventing `cat /dev/urandom` from OOMing the router or browser).
- **Hard concurrency caps:** Default `max_sessions = 4` global and `max_sessions_per_user = 2`, enforced atomically via RAII slot guards.

### 2.5 Rust Safety Discipline
- `#![forbid(unsafe_code)]` across `termd-proto`, `termd-vm`, and `luci-rs-termd`.
- All POSIX PTY, `TIOCSWINSZ`, `SO_PEERCRED`, process-group signaling, and `prctl`/`rlimit` syscalls are isolated inside one small audited crate (`crates/termd-pty`).
- Zero `unwrap()` / `expect()` in production code; clean `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`.

---

## 3. Wire Protocol

The same compact binary framing is used over both the internal Unix socket (length-prefixed `u32 BE` + frame bytes) and WebSocket binary messages (raw frame bytes):

| Tag | Name | Direction | Payload | Validation |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | `Data` | Bidirectional | Raw terminal bytes (`stdin` / `stdout`) | `len <= 65536` |
| `0x01` | `Resize` | Client → Daemon | UTF-8 JSON `{"cols":120,"rows":36}` | `cols in 10..=500`, `rows in 5..=200` |
| `0x02` | `FlowControl` | Client → Daemon | 1 byte: `0x00` = Resume, `0x01` = Pause | Exact length 1 |
| `0x03` | `Status` | Daemon → Client | UTF-8 JSON `StatusEvent` (`ready`, `idle_warning`, `closing`, `error`) | `len <= 65536` |
| `0x04` | `Control` | Bidirectional (`luci-rs` ↔ `termd`) | UTF-8 JSON `ControlMessage`: from browser `open_session` (first frame) and `kill_session`; from broker `revoke_session`; to client `session_opened`, `revoked`, `error` | Browser frames filtered by gateway; revocations broker-signed |

---

## 4. Workspace Layout

```text
luci-rs-terminal/
├── Cargo.toml
├── DESIGN_BRIEF.md
├── docs/
│   ├── LUCI_RS_PLUGIN_WS_SPEC.md
│   └── VM_IMAGE_GUIDE.md
└── crates/
    ├── termd-proto/        # #![forbid(unsafe_code)] Wire framing, profiles, HMAC broker tickets
    ├── termd-pty/          # Minimal audited POSIX PTY, SO_PEERCRED, KillGroupOnDrop, rlimits/ujail
    ├── termd-vm/           # #![forbid(unsafe_code)] cloud-hypervisor MicroVM backend & lifecycle
    └── luci-rs-termd/      # #![forbid(unsafe_code)] Daemon, SessionManager, Unix & opt-in TLS/WS transports
```

---

## 5. Package Split (OpenWrt 25.12+ `apk`)

1. **`luci-rs-terminal`** (`x86_64`, `aarch64`, `arm`, `mips`/`mipsel`, `riscv64`):
   - `/usr/sbin/luci-rs-termd`, `/etc/init.d/luci-rs-terminal`, `/etc/config/luci-rs-terminal`
   - `/etc/seccomp/luci-rs-terminal-diag.json`
   - `/usr/share/rpcd/acl.d/luci-rs-terminal.json` (`luci-rs-terminal-diag`, `luci-rs-terminal-root`, `luci-rs-terminal-vm`)
   - `/usr/share/luci-rs/apps/terminal.json` + `/usr/share/luci-rs/apps/luci-rs-terminal/www/` (vendored `xterm.js` + `xterm-addon-fit`, zero CDN)
2. **`luci-rs-terminal-vm`** (optional add-on, `x86_64` only):
   - Depends on `luci-rs-terminal`, KVM kernel modules (`kmod-kvm-x86`, `kmod-kvm-intel`, `kmod-kvm-amd`), `kmod-tun`, `ip-full`, and `nftables-json` (`cloud-hypervisor` and the guest `vmlinux` kernel are installed separately into `/usr/bin` and `/usr/share/luci-rs-terminal-vm/`)
   - Ships TAP init/setup scripts, firewall zone configuration, and `nftables` TAP isolation chains
