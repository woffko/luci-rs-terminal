# SPDX-License-Identifier: Apache-2.0
#
# OpenWrt 25.12+ (apk) package Makefile for luci-rs-terminal.
# Supports all 5 target architecture families: aarch64, x86_64, arm, mips/mipsel, riscv64.

# When built from a git checkout (directly or via a `src-link` feed),
# automatically use the enclosing repository unless LUCI_RS_TERM_FROM_TARBALL=1.
# When copied standalone into an OpenWrt feed, fetch the tagged release tarball.
LUCI_RS_TERM_RECIPE_DIR := $(dir $(realpath $(lastword $(MAKEFILE_LIST))))
LUCI_RS_TERM_AUTO_REPO := $(abspath $(LUCI_RS_TERM_RECIPE_DIR)/../..)
ifeq ($(strip $(LUCI_RS_TERM_FROM_TARBALL)),)
  ifeq ($(origin LUCI_RS_TERM_REPO),undefined)
    ifneq ($(wildcard $(LUCI_RS_TERM_AUTO_REPO)/Cargo.lock),)
      LUCI_RS_TERM_REPO := $(LUCI_RS_TERM_AUTO_REPO)
    endif
  endif
endif

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-rs-terminal
PKG_VERSION:=0.1.0
PKG_RELEASE:=5

ifeq ($(strip $(LUCI_RS_TERM_REPO)),)
  PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
  PKG_SOURCE_URL:=https://codeload.github.com/woffko/luci-rs-terminal/tar.gz/v$(PKG_VERSION)?
  PKG_HASH:=skip
endif

PKG_MAINTAINER:=woffko <woffko@users.noreply.github.com>
PKG_LICENSE:=Apache-2.0 AND MIT
PKG_LICENSE_FILES:=LICENSE NOTICE frontend/www/vendor/LICENSE-xterm.txt frontend/www/vendor/LICENSE-addon-fit.txt

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

# Select pure-Rust rustls-rustcrypto on MIPS/MIPSEL (where ring has no assembly backend),
# and audited ring on x86_64, aarch64, arm, and riscv64.
ifneq ($(filter mips mipsel mips64 mips64el,$(ARCH)),)
  TERMD_CARGO_FLAGS:=--no-default-features --features tls-rustcrypto
else
  TERMD_CARGO_FLAGS:=--features tls-ring
endif

define Package/luci-rs-terminal
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Hardened Unix-socket web terminal daemon & UI for luci-rs (OpenWrt 25.12+)
  URL:=https://github.com/woffko/luci-rs-terminal
  # luci-rs is there too, so that the order of the installation does not matter;
  # its number has to be the one in the recipe of luci-rs. The numbers are fixed,
  # because a dynamic one depends on the image, and sysupgrade can bring it to a
  # system where another account already has it. An account that exists keeps its
  # number.
  USERID:=luci-rs-termd=6444:luci-rs-termd=6444 luci-rs=6443:luci-rs=6443
  DEPENDS:=$(RUST_ARCH_DEPENDS) +procd-ujail +USE_SECCOMP:procd-seccomp +rpcd
endef

define Package/luci-rs-terminal/description
  Standalone, privilege-separated Rust web terminal daemon (luci-rs-termd) and
  zero-CDN xterm.js frontend for luci-rs on OpenWrt 25.12+. Communicates over a
  Unix domain socket with zero TCP listening ports by default, SO_PEERCRED
  verification, broker-signed single-use HMAC tickets, allowlist-jailed
  diagnostics shells, CLI/UCI-only root maintenance shells, and an opt-in
  mandatory-TLS fallback for stock LuCI / standalone deployments.
endef

define Package/luci-rs-terminal/conffiles
/etc/config/luci-rs-terminal
endef

ifneq ($(strip $(LUCI_RS_TERM_REPO)),)
define Build/Prepare
	[ -f "$(LUCI_RS_TERM_REPO)/Cargo.lock" ] || { \
		echo "luci-rs-terminal: no Cargo.lock in LUCI_RS_TERM_REPO=$(LUCI_RS_TERM_REPO)" >&2; exit 1; }
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) $(LUCI_RS_TERM_REPO)/LICENSE $(LUCI_RS_TERM_REPO)/NOTICE $(LUCI_RS_TERM_REPO)/Cargo.toml $(LUCI_RS_TERM_REPO)/Cargo.lock \
		$(LUCI_RS_TERM_REPO)/crates $(LUCI_RS_TERM_REPO)/frontend \
		$(PKG_BUILD_DIR)/
endef
endif

define Build/Compile
	$(call Build/Compile/Cargo,crates/luci-rs-termd,--bin luci-rs-termd $(TERMD_CARGO_FLAGS))
endef

define Package/luci-rs-terminal/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/luci-rs-termd $(1)/usr/sbin/luci-rs-termd

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/luci-rs-terminal.init $(1)/etc/init.d/luci-rs-terminal

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/luci-rs-terminal.config $(1)/etc/config/luci-rs-terminal

	$(INSTALL_DIR) $(1)/etc/seccomp
	$(INSTALL_DATA) ./files/luci-rs-terminal.seccomp.json $(1)/etc/seccomp/luci-rs-terminal-diag.json

	$(INSTALL_DIR) $(1)/etc/capabilities
	$(INSTALL_DATA) ./files/luci-rs-terminal.capabilities.json $(1)/etc/capabilities/luci-rs-terminal-diag.json

	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/luci-rs-terminal.keep $(1)/lib/upgrade/keep.d/luci-rs-terminal

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./files/luci-rs-terminal.rpcd-acl.json $(1)/usr/share/rpcd/acl.d/luci-rs-terminal.json

	$(INSTALL_DIR) $(1)/usr/share/luci-rs/apps/luci-rs-terminal/www/vendor
	$(INSTALL_DATA) ./files/terminal.manifest.json $(1)/usr/share/luci-rs/apps/terminal.json
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/frontend/www/index.html $(1)/usr/share/luci-rs/apps/luci-rs-terminal/www/index.html
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/frontend/www/terminal.css $(1)/usr/share/luci-rs/apps/luci-rs-terminal/www/terminal.css
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/frontend/www/terminal.js $(1)/usr/share/luci-rs/apps/luci-rs-terminal/www/terminal.js
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/frontend/www/vendor/xterm.js $(1)/usr/share/luci-rs/apps/luci-rs-terminal/www/vendor/xterm.js
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/frontend/www/vendor/xterm.css $(1)/usr/share/luci-rs/apps/luci-rs-terminal/www/vendor/xterm.css
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/frontend/www/vendor/xterm-addon-fit.js $(1)/usr/share/luci-rs/apps/luci-rs-terminal/www/vendor/xterm-addon-fit.js
	# The two minified files carry no notice of their own; the MIT license asks for one in every copy.
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/frontend/www/vendor/LICENSE-xterm.txt $(1)/usr/share/luci-rs/apps/luci-rs-terminal/www/vendor/LICENSE-xterm.txt
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/frontend/www/vendor/LICENSE-addon-fit.txt $(1)/usr/share/luci-rs/apps/luci-rs-terminal/www/vendor/LICENSE-addon-fit.txt

	# Optional stock LuCI menu/view fallback (shadowed natively by luci-rs replaces).
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d $(1)/www/luci-static/resources/view/luci-rs-terminal
	$(INSTALL_DATA) ./files/luci-menu.json $(1)/usr/share/luci/menu.d/luci-rs-terminal.json
	$(INSTALL_DATA) ./files/luci-view-terminal.js $(1)/www/luci-static/resources/view/luci-rs-terminal/terminal.js
endef

define Package/luci-rs-terminal/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/*
if [ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd running >/dev/null 2>&1; then
	/etc/init.d/rpcd reload >/dev/null 2>&1 || true
fi
if [ -x /etc/init.d/luci-rs-terminal ]; then
	if /etc/init.d/luci-rs-terminal enabled >/dev/null 2>&1 || /etc/init.d/luci-rs-terminal running >/dev/null 2>&1; then
		/etc/init.d/luci-rs-terminal restart >/dev/null 2>&1 || true
	fi
fi
# Gateway and broker of luci-rs read the plugin manifests only when told to.
for call in luci-rs-broker:reload luci-rs:sighup; do
	init="/etc/init.d/$${call%:*}"
	if [ -x "$$init" ] && "$$init" running >/dev/null 2>&1; then
		"$$init" "$${call#*:}" >/dev/null 2>&1 || true
	fi
done
exit 0
endef

define Package/luci-rs-terminal/prerm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	[ -x /etc/init.d/luci-rs-terminal ] && /etc/init.d/luci-rs-terminal stop >/dev/null 2>&1 || true
fi
exit 0
endef

define Package/luci-rs-terminal/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/*
if [ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd running >/dev/null 2>&1; then
	/etc/init.d/rpcd reload >/dev/null 2>&1 || true
fi
# Only the files of this package: both directories belong to all plugins.
rm -f /var/run/luci-rs-broker-keys/terminal-ticket.key
rm -f /var/run/luci-rs-plugins/terminal/plugin.sock
rmdir /var/run/luci-rs-plugins/terminal /tmp/luci-rs-terminal-sessions 2>/dev/null
# Gateway and broker of luci-rs read the plugin manifests only when told to.
for call in luci-rs-broker:reload luci-rs:sighup; do
	init="/etc/init.d/$${call%:*}"
	if [ -x "$$init" ] && "$$init" running >/dev/null 2>&1; then
		"$$init" "$${call#*:}" >/dev/null 2>&1 || true
	fi
done
exit 0
endef

$(eval $(call BuildPackage,luci-rs-terminal))
