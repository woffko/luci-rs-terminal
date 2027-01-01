# luci-rs-terminal

Open a shell on your OpenWrt 25.12+ router from **Services → Terminal**
in [luci-rs](https://github.com/woffko/luci-rs), an alternative web interface for OpenWrt. The default
shell lets you run network checks as `nobody` without access to the
router's configuration or passwords. It shares your web sign-in and opens
no TCP port of its own.

**Build this package from source.** There are no prebuilt terminal packages yet.
The recipe builds for x86_64, aarch64, arm, mips/mipsel and riscv64.
The MicroVM needs x86_64.
You can also use it with [stock LuCI or on its own](#with-stock-luci-or-on-its-own).

[![CI](https://github.com/woffko/luci-rs-terminal/actions/workflows/ci.yml/badge.svg)](https://github.com/woffko/luci-rs-terminal/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2021%20%7C%20MSRV%201.82-orange?logo=rust)](Cargo.toml)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-25.12%2B%20(apk)-00B5E2?logo=openwrt)](openwrt/luci-rs-terminal/Makefile)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

The terminal takes the place of [luci-app-ttyd](https://github.com/openwrt/luci/tree/master/applications/luci-app-ttyd)
in the luci-rs menu. Here is how it compares with the usual [ttyd](https://github.com/tsl0922/ttyd) setup.

<p align="center">
  <img src="docs/screenshots/terminal.png" alt="Jailed diagnostics shell of luci-rs-terminal inside luci-rs on OpenWrt" width="100%" />
</p>

| As installed | `luci-rs-terminal` under `luci-rs` | `luci-app-ttyd` |
|---|---|---|
| Network | Unix socket, no TCP port | `ttyd` listens on TCP port `7681` of the LAN |
| Session start | Single-use ticket signed by the [privileged broker](https://github.com/woffko/luci-rs/blob/main/docs/ARCHITECTURE.md), bound to the web session | The `login` prompt of the system |
| Default shell | User `nobody` in a `ujail` with seccomp where available, sees neither `/etc/shadow` nor the configuration | Root shell after `login` |
| Root shell | Off by default, enabled only over SSH, requires a recent password check and confirmation | The normal case |
| End of the web session | Ends the shell and its background jobs | No connection between the two |

## Choose a shell

These are the defaults under luci-rs. A password check in the last two minutes counts for either protected shell.

| Button | What you get | Enabled | Password check | Confirm each time | Idle / total |
|---|---|---|---|---|---|
| Diagnostics | A restricted shell with `ping` and `traceroute` | Yes | No | No | 20 min / 4 h |
| Root | Full control of the router | No | Yes | Yes | 10 min / 1 h |
| MicroVM | A disposable Linux virtual machine on x86_64 | No | Yes | No | 20 min / 2 h |

The page shows the connection state and time left before the idle timeout.
It warns you one minute before that timeout by default and shows why a session ended.
The total lifetime has no countdown. Only input resets the root shell's idle timer.
The red bar has a **Kill Root Session** button.

Use **A-** and **A+** to choose a font size from 10 to 24.
You can scroll back 5,000 lines, clear the view or end the session.
**Reconnect starts a new session.** A lost connection ends the old one.
Use another way to run jobs that must survive a disconnect.

The English-only page follows the light or dark theme, palette and accent
color of luci-rs. The terminal stays dark. [xterm.js](https://github.com/xtermjs/xterm.js)
and its fit add-on are bundled. The page loads nothing from other sites.

## Install with luci-rs

The [plugin interface](https://github.com/woffko/luci-rs/blob/main/docs/PLUGINS.md)
requires luci-rs 0.1.0-r11 or later. Every [published release](https://github.com/woffko/luci-rs/releases)
supports it. **When building both packages in one tree**, pair terminal r4
or later with [luci-rs r20](https://github.com/woffko/luci-rs/releases/tag/v0.1.0-r20) or later.
Mixing the old and new user IDs stops the build with `id of user luci-rs collides`.

1. Build the package with the OpenWrt 25.12 SDK. The recipe needs Rust from the packages feed:

   ```sh
   # In the SDK
   ./scripts/feeds update packages && ./scripts/feeds install rust
   ln -s /path/to/luci-rs-terminal/openwrt/luci-rs-terminal package/luci-rs-terminal
   make package/luci-rs-terminal/compile V=s
   ```

2. Copy the APK you built to `/tmp` on the router. Install it there.
   Run the second command only if the old terminal is installed.

   ```sh
   apk add --allow-untrusted /tmp/luci-rs-terminal-0.1.0-r*.apk
   apk del luci-app-ttyd ttyd
   ```

3. Reload the page of `luci-rs`, open **Services → Terminal**, choose **Diagnostics** and press **Connect**.

4. Only if you need a root shell in the browser, allow it over SSH:

   ```sh
   uci set luci-rs-terminal.main.allow_root=1
   uci commit luci-rs-terminal
   /etc/init.d/luci-rs-terminal restart
   ```

   The web interface cannot enable root access. Confirm each root session
   and enter your password again unless you did so in the last two minutes.

Install the two packages in either order. The terminal package reloads the
running luci-rs gateway and broker. Reloading `rpcd` gives existing sign-ins
the new permissions. This last step was tested on OpenWrt 25.12.7.

## Rights

The ACL groups are installed at `/usr/share/rpcd/acl.d/luci-rs-terminal.json`:

- **Menu entry and `diagnostics` profile:** require the `luci-rs-terminal-diag` ACL group (`read` access).
- **`vm` profile:** requires the `luci-rs-terminal-vm` ACL group, a recent password check, and `luci-rs-terminal.main.allow_vm='1'`.
- **`root` profile:** `luci-rs-terminal-root` intentionally defines only a `write` section (`access-group`). An `rpcd` login entry in `/etc/config/rpcd` therefore needs `list write 'luci-rs-terminal-root'` or `list write '*'`. `list read '*'` is **not** enough. Opening a root shell also requires `luci-rs-terminal.main.allow_root='1'`, which cannot be set from the web interface and must be enabled over CLI/SSH.

## Settings

The router keeps `/etc/config/luci-rs-terminal` across sysupgrade with
settings preserved. `max_sessions` defaults to four and `max_sessions_per_user`
to two. Change the `idle_timeout_*` and `max_lifetime_*` values in seconds.
Each must be at least one. `allow_root` and `allow_vm` enable the optional shells.

**Restarting the daemon ends all sessions.** Reloading after a configuration
change also restarts it. Use `luci-rs-termd --check-config` to check settings
and `luci-rs-termd --version` to see the version. See [all settings](docs/SETTINGS.md).

## With stock LuCI or on its own

By default **Terminal** in stock LuCI shows a hint. To open the terminal
in a new tab, enable its HTTPS listener over SSH. Replace the example address
with the router's management address and the name with the one you use in
the browser. The address must be up when the daemon starts. This example
uses the certificate and key of `uhttpd`.

```sh
uci set luci-rs-terminal.standalone.enabled='1'
uci set luci-rs-terminal.standalone.tls_listen='192.0.2.1:7682'
uci set luci-rs-terminal.standalone.tls_cert='/etc/uhttpd.crt'
uci set luci-rs-terminal.standalone.tls_key='/etc/uhttpd.key'
uci add_list luci-rs-terminal.standalone.allowed_host='router.example.org'
uci commit luci-rs-terminal
luci-rs-termd --check-config && /etc/init.d/luci-rs-terminal restart
```

Open `https://router.example.org:7682/` with your own hostname.
Sign in with an OpenWrt account. The same three access groups apply.
A sign-in lasts 30 minutes by default. Root and virtual machine sessions
require a fresh password check, valid for two minutes. **There is no
separate confirmation for root in this mode.** Signing out ends the shells.

Alternatively, set `standalone.unix_socket` and use an HTTPS reverse
proxy on the same origin. Stock LuCI embeds the terminal at
`/luci-rs-terminal/`. The log shows the proxy connection as `127.0.0.1`.

## Virtual machine

Follow the [image guide](docs/VM_IMAGE_GUIDE.md) to install
[Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor),
a guest kernel and an initramfs. Build the add-on in the same x86_64 SDK.

```sh
ln -s /path/to/luci-rs-terminal/openwrt/luci-rs-terminal-vm package/luci-rs-terminal-vm
make package/luci-rs-terminal-vm/compile V=s
```

Copy the APK to the router and run `apk add --allow-untrusted /tmp/luci-rs-terminal-vm-0.1.0-r*.apk`.
Set `allow_vm` only after installing the images. The guest is destroyed
on disconnect. The default firewall limits outgoing connections to ping and
ports 53, 80 and 443 toward the WAN. See the guide for the address restrictions.

## Limits

- On disconnect, idle timeout, kill, or revocation, `luci-rs-termd` terminates every process belonging to the terminal shell's POSIX session (including background jobs that ignore `SIGHUP`). A process that intentionally creates a new session of its own (`setsid`, such as a system service restarted from a root maintenance shell) continues running after the terminal closes.
- **Targets without seccomp (`riscv64`):** The package depends on `+USE_SECCOMP:procd-seccomp`. On builds without `CONFIG_USE_SECCOMP`, `procd-seccomp` is not installed; `ujail` runs the `diagnostics` shell without the seccomp filter and prints a notice in the terminal. The shell gets no `CAP_NET_RAW` then, so `ping` and `traceroute` do not work.

On a router pair using [woffko's HA feed](https://github.com/woffko/openwrt-ha-feed/blob/master/ha-cluster/README.md#maintenance),
ha-cluster r35 or later keeps luci-rs running when you start a firmware
upgrade from this terminal so the shell can finish the handoff.

## How sessions are protected

- The daemon accepts local connections through a Unix socket and checks the caller.
- Each luci-rs session start needs a single-use ticket signed by the privileged broker.
- Signing out, expiry or revocation of the luci-rs session closes its terminals.
- Output pauses if the browser falls behind.
- By default the system log records starts, ends, refusals and revocations.
  It includes the user, address, shell, duration, exit reason and code where available.
  It does not record commands.

## Documentation

- [Settings and defaults](docs/SETTINGS.md)
- [Design and source layout](DESIGN_BRIEF.md)
- [Terminal protocol](docs/LUCI_RS_PLUGIN_WS_SPEC.md) and [luci-rs plugins](https://github.com/woffko/luci-rs/blob/main/docs/PLUGINS.md)
- [Guest image guide](docs/VM_IMAGE_GUIDE.md)

## Development

Rust 1.82 or later.

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
```

## License

Apache License 2.0, see [LICENSE](LICENSE). The bundled `xterm.js` and its fit add-on are under the MIT license, see [NOTICE](NOTICE) and [`frontend/www/vendor`](frontend/www/vendor).
