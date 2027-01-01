# How luci-rs-terminal protects sessions

## 1. Scope

On OpenWrt 25.12 and later, `luci-rs-termd` runs separately from
[the luci-rs gateway and broker](https://github.com/woffko/luci-rs/blob/main/docs/ARCHITECTURE.md).
The default plugin uses a Unix socket. It replaces the ttyd menu entry
without embedding a separate HTTP page or opening another TCP port.
The daemon owns the terminals, jails and virtual machines.

The three profiles and their limits are listed below. Stock LuCI and
standalone installations can use HTTPS or a Unix socket behind an HTTPS
proxy. Both require explicit setup in the [settings](docs/SETTINGS.md).

## 2. Threat Model and Security Invariants

### 2.1 Preserving the `luci-rs` Gateway/Broker Privilege Boundary

In `luci-rs`, the network-facing `luci-rs` **gateway** runs unprivileged (`user luci-rs`) inside `ujail` without `ubusd` access, while **`luci-rs-broker`** owns sessions, ACL evaluation, and step-up verification.

**Risk:** If `luci-rs-termd` trusted JSON identity fields (`username`, `allowed_profiles`, `step_up`) sent by the gateway solely on the strength of `SO_PEERCRED` (`uid == luci-rs`), a gateway compromise would allow forging a `root` or `vm` terminal request and bypassing `luci-rs-broker`.

**Mitigation (Broker-Signed One-Time Tickets):**
1. A 256-bit HMAC key lives at `/var/run/luci-rs-broker-keys/terminal-ticket.key` (`0600 root:root`, inside the shared `0711 root:root` directory that is never mounted into the gateway's `ujail`).
2. Before upgrading a terminal WebSocket, `luci-rs-broker` verifies the session cookie, ACL groups (`luci-rs-terminal-{diag,root,vm}`), and a recent password check for `root` and `vm` and confirmation for `root` only, then mints a short-lived (default 30 s TTL), single-use `BrokerTicket` signed with `HMAC-SHA256`.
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
| `diagnostics` | Allowlist `ujail` + PID/Mount/UTS/IPC ns + `seccomp` + `rlimit` | Enabled | No (ACL `luci-rs-terminal-diag`) | Real payload | 4 h (configurable) | Empty `tmpfs` `/`, explicit read-only allowlist mounts (no `/etc/shadow`, `/etc/dropbear`, `/etc/luci-rs`, `/etc/config`), `no_new_privs`, non-root UID, private temporary directory |
| `root` | PTY in a separate POSIX session + ACL + step-up + audit | **Disabled (`0`), enabled over SSH** | Password check and, in luci-rs, confirmation | **Client `stdin` ONLY** | 60 min by default | Excluded from WebUI UCI writes; dedicated `setsid`+`TIOCSCTTY` group; `KillGroupOnDrop`; structured syslog audit (start/end/user/IP/duration/reason) |
| `vm` (`x86_64`) | KVM hardware virtualization (`cloud-hypervisor`) | Disabled (`0`) unless `luci-rs-terminal-vm` configured | **Mandatory** (ACL `luci-rs-terminal-vm`) | Real payload | 2 h (configurable) | Separate guest kernel; `--seccomp true`; read-only rootfs/initramfs; no host FS mounts; `virtio-console` Unix socket; `nftables`-isolated TAP or offline; ephemeral runtime dir deleted on drop |

#### Why Allowlist Mounts Over Blacklist Masking for `diagnostics`
Mounting host `/` or `/etc` read-only and masking a few known secret paths is fragile: third-party OpenWrt packages routinely store WireGuard/OpenVPN/IPsec keys, Wi-Fi PSKs, PPPoE secrets, and TLS keys in `/etc/config/*`, `/etc/ssl`, `/etc/uhttpd.key`, `/var/run`, or `/tmp`. Instead, `diagnostics` constructs a minimal allowlist mount tree inside `ujail` containing only the required binaries, shared libraries, `/etc/resolv.conf`, `/etc/hosts` and `/etc/services`. Each session has a private directory under `/tmp/luci-rs-terminal-sessions`. The guest image builder sets up its own `/tmp` and requests `hidepid=2` inside the virtual machine.

#### Why `cloud-hypervisor` MicroVM Over Unprivileged LXC
Unprivileged LXC still shares the host router kernel and relies on unprivileged `userns`, which has a long history of Linux kernel privilege-escalation CVEs (`nf_tables`, `overlayfs`) and pulls `liblxc` onto the router. [Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor) provides a hardware virtualization boundary (VT-x/AMD-V + separate guest kernel) with a minimal Rust VMM and built-in seccomp filtering.

### 2.3 Stock LuCI / Standalone Fallback Security
By default `standalone.enabled` is 0 and the daemon opens no TCP port.
With `enabled` set to 1 in the `standalone` section, choose one of these transports.

1. **Preferred fallback (`standalone.unix_socket`):** HTTP/WS served on a Unix socket behind `nginx`/`caddy` HTTPS on `:443` (no TCP listener in `luci-rs-termd`).
2. **Direct TLS fallback (`standalone.tls_listen`):**
   - **Mandatory TLS (rustls)** using configured cert/key; plaintext HTTP is rejected at startup.
   - The daemon checks the HTTPS origin. It restricts hostnames only if the `allowed_host` list has entries.
   - Authenticates against OpenWrt `rpcd`/`ubus` (`session.login` + `session.access`) mapped to the exact same `luci-rs-terminal-{diag,root,vm}` ACL groups.
   - `HttpOnly; Secure; SameSite=Strict` session cookies, per-IP login/step-up rate limiting, and mandatory step-up re-authentication for `root` and `vm`.
   - Enforces the exact same SSH-only policy for enabling `allow_root`, session caps, wire protocol, and `KillGroupOnDrop` lifecycle.

### 2.4 Process Lifecycle and DoS Containment
- **On demand.** No PTY, shell, or MicroVM exists unless an authenticated terminal session is open.
- **`KillGroupOnDrop`:** Every session runs in its own session and process group (`setsid` + `TIOCSCTTY`). On disconnect, idle timeout, max-lifetime expiry, or `RevokeSession`, `luci-rs-termd` ends all processes in the shell's POSIX session, including other process groups. A process that creates a separate session can outlive the terminal.
- **Bounded memory & backpressure:**
  - Maximum frame size: `64 KiB` (`65536` bytes).
  - Bounded async channels between backend reader and socket writer.
  - Explicit `FlowControl::Pause` / `FlowControl::Resume` (`0x02`) stops reading from the PTY/VM when the client or proxy falls behind (preventing `cat /dev/urandom` from OOMing the router or browser).
- **Hard concurrency caps:** Default `max_sessions = 4` global and `max_sessions_per_user = 2`, enforced atomically via RAII slot guards.

### 2.5 System calls in Rust
- `#![forbid(unsafe_code)]` across `termd-proto`, `termd-vm`, and `luci-rs-termd`.
- All POSIX PTY, `TIOCSWINSZ`, `SO_PEERCRED`, process-group signaling, and `prctl`/`rlimit` syscalls are isolated inside one small audited crate (`crates/termd-pty`).
- Check the workspace with `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`.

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
│   ├── SETTINGS.md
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
   - `/usr/share/luci-rs/apps/terminal.json` + `/usr/share/luci-rs/apps/luci-rs-terminal/www/` (vendored `xterm.js` + `xterm-addon-fit`, served locally)
2. **`luci-rs-terminal-vm`** (optional add-on, `x86_64` only):
   - Depends on `luci-rs-terminal`, KVM kernel modules (`kmod-kvm-x86`, `kmod-kvm-intel`, `kmod-kvm-amd`), `kmod-tun`, `ip-full`, and `nftables-json` (`cloud-hypervisor` and the guest `vmlinux` kernel are installed separately into `/usr/bin` and `/usr/share/luci-rs-terminal-vm/`)
   - Ships TAP init/setup scripts, firewall zone configuration, and `nftables` TAP isolation chains
