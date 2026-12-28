# SPDX-License-Identifier: GPL-2.0-only
#
# OpenWrt 25.12+ (apk) optional x86_64 add-on package: luci-rs-terminal-vm.
# Configures ephemeral cloud-hypervisor KVM MicroVM jumpbox isolation,
# dedicated TAP networking, and nftables firewall rules without pulling KVM
# dependencies onto non-x86_64 routers.

LUCI_RS_TERM_VM_RECIPE_DIR := $(dir $(realpath $(lastword $(MAKEFILE_LIST))))
LUCI_RS_TERM_REPO ?= $(abspath $(LUCI_RS_TERM_VM_RECIPE_DIR)/../..)

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-rs-terminal-vm
PKG_VERSION:=0.1.0
PKG_RELEASE:=2

PKG_MAINTAINER:=woffko <woffko@users.noreply.github.com>
PKG_LICENSE:=GPL-2.0-only
PKG_LICENSE_FILES:=LICENSE

include $(INCLUDE_DIR)/package.mk

define Package/luci-rs-terminal-vm
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Ephemeral cloud-hypervisor KVM MicroVM jumpbox backend for luci-rs-terminal (x86_64)
  URL:=https://github.com/woffko/luci-rs-terminal
  DEPENDS:=@TARGET_x86_64 +luci-rs-terminal +kmod-kvm-x86 +kmod-kvm-intel +kmod-kvm-amd +kmod-tun +ip-full +nftables-json
endef

define Package/luci-rs-terminal-vm/description
  Optional x86_64 add-on for luci-rs-terminal providing nftables-isolated TAP
  networking and UCI configuration for ephemeral cloud-hypervisor KVM MicroVM
  jumpbox sessions. Requires cloud-hypervisor and a read-only guest kernel +
  initramfs image under /usr/share/luci-rs-terminal-vm/.
endef

define Package/luci-rs-terminal-vm/conffiles
/etc/nftables.d/95-luci-rs-terminal-vm.nft
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	[ -f "$(LUCI_RS_TERM_REPO)/LICENSE" ] && $(CP) $(LUCI_RS_TERM_REPO)/LICENSE $(PKG_BUILD_DIR)/ || true
endef

define Build/Configure
	true
endef

define Build/Compile
	true
endef

define Package/luci-rs-terminal-vm/install
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/luci-rs-terminal-vm.uci-defaults $(1)/etc/uci-defaults/99-luci-rs-terminal-vm

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/luci-rs-terminal-vm.init $(1)/etc/init.d/luci-rs-terminal-vm

	$(INSTALL_DIR) $(1)/etc/nftables.d
	$(INSTALL_DATA) ./files/luci-rs-terminal-vm.nft $(1)/etc/nftables.d/95-luci-rs-terminal-vm.nft

	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/luci-rs-terminal-vm.keep $(1)/lib/upgrade/keep.d/luci-rs-terminal-vm

	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) ./files/luci-rs-terminal-vm-net $(1)/usr/libexec/luci-rs-terminal-vm-net

	$(INSTALL_DIR) $(1)/usr/share/luci-rs-terminal-vm
	$(INSTALL_DATA) ./files/README.md $(1)/usr/share/luci-rs-terminal-vm/README.md
endef

define Package/luci-rs-terminal-vm/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
# Not "running": the firewall has no process, so that is always false.
if [ -x /etc/init.d/firewall ] && /etc/init.d/firewall enabled; then
	/etc/init.d/firewall reload >/dev/null 2>&1 || true
fi
exit 0
endef

define Package/luci-rs-terminal-vm/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
for section in luci_rs_vm_wan luci_rs_vm; do
	uci -q delete "firewall.$$section"
done
uci commit firewall
# Not "running": the firewall has no process, so that is always false.
if [ -x /etc/init.d/firewall ] && /etc/init.d/firewall enabled; then
	/etc/init.d/firewall reload >/dev/null 2>&1 || true
fi
exit 0
endef

$(eval $(call BuildPackage,luci-rs-terminal-vm))
