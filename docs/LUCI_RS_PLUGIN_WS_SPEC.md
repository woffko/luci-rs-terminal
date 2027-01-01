# `luci-rs-terminal` Plugin Integration Reference

The generic plugin contract is defined by [the luci-rs plugin reference](https://github.com/woffko/luci-rs/blob/main/docs/PLUGINS.md); that document is the reference for the gateway, broker, shell messages, ticket signing format, WebSocket framing, and revocation delivery. This file documents only what is specific to `luci-rs-terminal`.

## 1. Shipped Manifest

Installed at `/usr/share/luci-rs/apps/terminal.json`:

- `id`: `"luci-rs-terminal"`
- `route`: `"admin/services/luci-rs-terminal"` (same route as `/usr/share/luci/menu.d/luci-rs-terminal.json`, so only one "Terminal" menu entry appears)
- `replaces`: `["admin/services/ttyd"]`
- `required_acl`: `["luci-rs-terminal-diag"]`
- `kind.type`: `"socket"`
- `kind.socket_path` / `kind.ws_socket`: `"/var/run/luci-rs-plugins/terminal/plugin.sock"`
- `kind.static_dir`: `"/usr/share/luci-rs/apps/luci-rs-terminal/www"`
- `kind.ticket_key_path`: `"/var/run/luci-rs-broker-keys/terminal-ticket.key"`

## 2. Profiles and Access Control

ACL groups are installed in `/usr/share/rpcd/acl.d/luci-rs-terminal.json`. None of them grant `write` access to UCI `luci-rs-terminal`.

| Profile | ACL Group | ACL Grant Type | Password (`step_up`) | Confirmation (`confirm`) | Local UCI Gate (default) | Idle Reset / Hard Cap |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `diagnostics` | `luci-rs-terminal-diag` | `read` | No | No | `allow_diagnostics` (`1`) | Any payload / 20 min idle, 4 h max |
| `root` | `luci-rs-terminal-root` | `write` (`access-group`) | Yes | Yes | `allow_root` (`0`, CLI/UCI-only) | Client `stdin` only / 10 min idle, 60 min max |
| `vm` | `luci-rs-terminal-vm` | `read` | Yes | No | `allow_vm` (`0`) | Any payload / 20 min idle, 2 h max |

Because `luci-rs-terminal-root` defines only a `write` section with `access-group`, an `rpcd` account with `list read '*'` does not receive the root profile; `list write 'luci-rs-terminal-root'` or `list write '*'` is required.

## 3. Ticket Key File

- Path: `/var/run/luci-rs-broker-keys/terminal-ticket.key`
- Permissions: `0600 root:root` inside the shared `/var/run/luci-rs-broker-keys` directory (`0711 root:root`, never mounted into the `luci-rs` gateway `ujail`).
- Created by `/etc/init.d/luci-rs-terminal` via `luci-rs-termd --generate-key` (32 random bytes hex-encoded, opened with mode `0600`).
- `luci-rs-termd` re-reads the key file before verifying every ticket and every revocation notice so key rotation takes effect immediately without restarting the daemon.
- Standalone mode (`standalone.enabled = '1'`) generates and uses its own separate in-memory key, independent of `terminal-ticket.key`.

## 4. Daemon Ticket Validation

On `/var/run/luci-rs-plugins/terminal/plugin.sock` (`0660 root:luci-rs`, created inside a `2750 root:luci-rs` directory), `luci-rs-termd` enforces:

1. `SO_PEERCRED` peer UID/GID must match `allowed_peer_uid` / `allowed_peer_gid` (`0` for `luci-rs-broker`, plus the dynamic UID of user `luci-rs` passed by the init script).
2. Non-root peers are bounded to at most 32 pending handshakes (`MAX_PENDING_HANDSHAKES = 32`); root (`uid == 0`) bypasses this cap so broker revocations are never starved.
3. Initial frame must arrive within 5 seconds and be `0x04` (`open_session` or `revoke_session`).
4. For `open_session`, `luci-rs-termd` verifies:
   - Constant-time `HMAC-SHA256` signature against the freshly loaded key file,
   - `v == 1` and `plugin_id == "luci-rs-terminal"`,
   - `iat`/`exp` validity (`exp > iat`, `exp - iat <= 60s`, clock skew <= 5 s),
   - Single-use `jti` not present in the bounded replay cache (4096 entries),
   - `username` length `1..=64` bytes with no control characters, and valid `client_ip`,
   - `requested_profile` is present in `allowed_profiles` AND enabled in local UCI (`allow_diagnostics` / `allow_root` / `allow_vm`),
   - `step_up == true` when `requested_profile` is `root` or `vm`,
   - `session_id` is not in the daemon's 120-second revoked-session memory,
   - Global (`max_sessions`, default 4) and per-user (`max_sessions_per_user`, default 2) session limits.

## 5. Daemon Frames and Responses

Incoming client frames handled after `open_session`:
- `0x00`: terminal `stdin` bytes (up to 64 KiB per frame; resets idle clock).
- `0x01`: JSON resize `{"cols": N, "rows": M}` (validated `cols 10..=500`, `rows 5..=200`).
- `0x02`: flow control (`0x01` pause PTY/VM reader, `0x00` resume).
- `0x04`: `{"op": "kill_session"}` terminates the active session (`operator_killed`).

Outgoing daemon frames:
- `0x04` `{"op": "session_opened", "terminal_id", "profile", "idle_timeout_secs", "max_lifetime_secs"}` — sent immediately after backend launch.
- `0x04` `{"op": "revoked", "session_id", "killed_count"}` — reply to a broker `revoke_session`.
- `0x04` `{"op": "error", "code", "message"}` — control-plane error (`unauthorized`, `profile_disabled`, `session_revoked`, `limit_reached`, `backend_start_failed`, `internal_error`, `invalid_handshake`, `handshake_timeout`, `protocol_error`).
- `0x03` `{"event": "ready" | "idle_warning" | "closing" | "error", ...}` — session lifecycle events.
- `0x00` — raw terminal `stdout` bytes.

## 6. Revocation Handling

When `luci-rs-broker` sends `0x04 {"op": "revoke_session", "signed_revoke": "..."}`:

1. `luci-rs-termd` re-reads `terminal-ticket.key` and verifies the revocation signature, version, `plugin_id`, and expiry **without** consulting or inserting into the ticket `jti` replay cache (so a full ticket cache never blocks revocation).
2. Records `session_id` in revoked-session memory for 120 seconds (exceeding maximum ticket lifetime + clock skew), rejecting any earlier ticket that arrives after revocation with `error` code `session_revoked`.
3. Immediately signals every active terminal session matching `session_id` to terminate (`TerminationReason::SessionRevoked`), terminating every process in each shell's session (`SIGHUP` → grace → `SIGKILL`) and sending `0x03 {"event": "closing", "reason": "session_revoked", ...}`.
4. Replies with `0x04 {"op": "revoked", "session_id": "...", "killed_count": N}`.
