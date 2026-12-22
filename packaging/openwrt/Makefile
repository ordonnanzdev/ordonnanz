# OpenWrt package definition (feed package) for ordonnanz 25.12+ (musl/apk).
include $(TOPDIR)/rules.mk

PKG_NAME:=ordonnanz
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=AGPL-3.0-or-later
PKG_MAINTAINER:=The ordonnanz authors <maintainers@ordonnanz.invalid>
PKG_BUILD_PARALLEL:=1
RUST_TARGET?=x86_64-unknown-linux-musl

include $(INCLUDE_DIR)/package.mk

define Package/ordonnanz
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Native Rust VPN client and server core
  DEPENDS:=+kmod-tun +nftables +firewall4 +ca-bundle
  CONFLICTS:=sing-box
endef

define Package/ordonnanz/description
 ordonnanz provides a native Rust VPN client and server core, a persistent
 control daemon, a privilege-split TUN helper and an OpenWrt netifd protocol
 handler. Built against musl only; LuCI is shipped separately.
endef

define Package/ordonnanz/conffiles
/etc/config/ordonnanz
endef

define Build/Compile
	mkdir -p $(PKG_BUILD_DIR)/.cargo
	cd $(PKG_BUILD_DIR) && cargo build --release --locked --offline --target $(RUST_TARGET)
endef

define Package/ordonnanz/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/libexec
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/$(RUST_TARGET)/release/ordonnanz $(1)/usr/bin/ordonnanz
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/$(RUST_TARGET)/release/ordonnanzd $(1)/usr/bin/ordonnanzd
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/$(RUST_TARGET)/release/ordonnanz-server $(1)/usr/bin/ordonnanz-server
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/$(RUST_TARGET)/release/ordonnanz-mcp $(1)/usr/bin/ordonnanz-mcp
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/$(RUST_TARGET)/release/ordonnanz-helper $(1)/usr/libexec/ordonnanz-helper
	$(INSTALL_DIR) $(1)/etc/init.d $(1)/etc/config $(1)/etc/ordonnanz/profiles
	$(INSTALL_BIN) ./files/ordonnanz.init $(1)/etc/init.d/ordonnanz
	$(INSTALL_CONF) ./files/ordonnanz.config $(1)/etc/config/ordonnanz
	$(INSTALL_DIR) $(1)/lib/netifd/proto
	$(INSTALL_BIN) ./files/ordonnanz.sh $(1)/lib/netifd/proto/ordonnanz.sh
	$(INSTALL_DIR) $(1)/usr/share/doc/ordonnanz
	$(INSTALL_DATA) ./files/artifacts.json $(1)/usr/share/doc/ordonnanz/artifacts.json
endef

$(eval $(call BuildPackage,ordonnanz))
