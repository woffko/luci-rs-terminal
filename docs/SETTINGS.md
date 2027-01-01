# Terminal settings

Edit `/etc/config/luci-rs-terminal` over SSH. Run `luci-rs-termd --check-config` before
`/etc/init.d/luci-rs-terminal reload`. **A reload after a change restarts the daemon
and ends all sessions.** The daemon sends `daemon_shutdown` and waits up to three
seconds for cleanup. Keep your SSH session open.

## main

| Option | Default | Meaning |
|---|---|---|
| `enabled` | 1 | Run the service. |
| `allow_diagnostics` | 1 | Offer the diagnostics shell. |
| `allow_root` | 0 | Allow the root shell. Only change this over SSH. |
| `allow_vm` | 0 | Allow the virtual machine after installing the add-on and images. |
| `max_sessions` | 4 | Total concurrent sessions, 1 to 64. |
| `max_sessions_per_user` | 2 | Sessions per user, 1 through `max_sessions`. |
| `idle_timeout_diag` | 1200 | Diagnostics idle limit in seconds. `idle_timeout` is an alias. |
| `idle_timeout_root` | 600 | Root idle limit in seconds. Only input resets it. |
| `idle_timeout_vm` | 1200 | Guest idle limit in seconds. |
| `max_lifetime_diag` | 14400 | Total diagnostics session time in seconds. |
| `max_lifetime_root` | 3600 | Total root session time in seconds. |
| `max_lifetime_vm` | 7200 | Total guest session time in seconds. |
| `audit_syslog` | 1 | Record session events without commands. |
| `root_shell` | `/bin/ash` | Program to run as root. |
| `ephemeral_tmp_root` | `/tmp/luci-rs-terminal-sessions` | Parent of private session directories. |
| `allowed_peer_uid` | 0 | Keep the broker's UID. The init script adds the gateway account. |
| `allowed_peer_gid` | None | Additional trusted local groups. Leave empty. |
| `plugin_id` | `luci-rs-terminal` | Must match the plugin manifest. |
| `socket_path` | `/var/run/luci-rs-plugins/terminal/plugin.sock` | Local plugin socket. |
| `ticket_key_path` | `/var/run/luci-rs-broker-keys/terminal-ticket.key` | Broker signing key file. |

All six time limits must be positive. The warning comes one minute before
idle expiry or a quarter of the idle limit before expiry, whichever is shorter.
Leave peer lists and manifest paths at their packaged values.

## diagnostics

| Option | Default | Meaning |
|---|---|---|
| `shell` | `/bin/ash` | Program to start inside the jail. |
| `user`, `group` | `nobody`, `nogroup` | Unprivileged shell account. |
| `isolate_network` | 0 | Give the session its own network namespace when enabled. |
| `max_procs` | 64 | Process limit. |
| `ujail_bin` | `/sbin/ujail` | Jail program. |
| `require_ujail` | 1 | Require the jail. Keep enabled. |
| `seccomp_profile` | `/etc/seccomp/luci-rs-terminal-diag.json` | System call filter. |
| `capabilities_profile` | `/etc/capabilities/luci-rs-terminal-diag.json` | Set to `''` to remove the capability for ping and traceroute. |
| `ro_mount` | List below | Paths visible read-only in the jail. A custom list replaces the defaults. |

The package lists `/bin`, `/usr/bin`, `/sbin`, `/usr/sbin`, `/lib`,
`/usr/lib`, `/usr/libexec`, `/etc/resolv.conf`, `/etc/hosts` and `/etc/services`.
The daemon refuses sensitive paths such as `/etc/config` and `/etc/ssl` even if listed.

## standalone

See the [HTTPS example](../README.md#with-stock-luci-or-on-its-own).
The listener accepts HTTPS and WSS only. Choose a Unix socket for an HTTPS proxy.

| Option | Default | Meaning |
|---|---|---|
| `enabled` | 0 | Enable access without luci-rs. |
| `unix_socket` | None | Local socket for the proxy. Use the same HTTPS origin as LuCI. |
| `tls_listen` | None | Router address and port. `0.0.0.0:7682` listens on all IPv4 interfaces. Loopback is reachable only from the router. |
| `tls_cert`, `tls_key` | None | Certificate and private key paths for direct TLS. PEM and DER work. The configuration check loads both files. |
| `allowed_host` | Empty list | Allowed names without the port. An empty list accepts any hostname. Origin checks still apply. |
| `static_dir` | `/usr/share/luci-rs/apps/luci-rs-terminal/www` | Local page files. |
| `ubus_bin` | `/bin/ubus` | Client for rpcd authentication and permissions. |
| `cookie_ttl_secs` | 1800 | Sign-in lifetime in seconds. |
| `step_up_window_secs` | 120 | How long another password check counts, in seconds. |

The limit is eight sign-in attempts per minute per address.
Behind a Unix socket proxy, clients share the loopback address.

## vm

See the [guest settings and image paths](VM_IMAGE_GUIDE.md#guest-settings).
