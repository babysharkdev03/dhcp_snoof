include $(TOPDIR)/rules.mk


PKG_NAME:=dhcp-snoop
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_MAINTAINER:=you <you@example.com>


include $(INCLUDE_DIR)/package.mk


define Package/dhcp-snoop
SECTION:=net
CATEGORY:=Network
TITLE:=Lightweight DHCP sniffer (libpcap)
DEPENDS:=+libpcap
endef


define Package/dhcp-snoop/description
A tiny DHCP sniffer that logs MAC, src/dst IP, hostname, DNS, gateway, lease time, and option summary as JSON lines.
endef


TARGET_CFLAGS += -Os -Wall -Wextra


define Build/Prepare
mkdir -p $(PKG_BUILD_DIR)
$(CP) ./src/* $(PKG_BUILD_DIR)/
endef


define Build/Compile
$(TARGET_CC) $(TARGET_CFLAGS) \
$(PKG_BUILD_DIR)/dhcp_snoop.c -o $(PKG_BUILD_DIR)/dhcp-snoop \
-lpcap
endef


define Package/dhcp-snoop/install
$(INSTALL_DIR) $(1)/usr/sbin
$(INSTALL_BIN) $(PKG_BUILD_DIR)/dhcp-snoop $(1)/usr/sbin/dhcp-snoop
$(INSTALL_DIR) $(1)/etc/init.d
$(INSTALL_BIN) ./files/etc/init.d/dhcp-snoop $(1)/etc/init.d/dhcp-snoop
endef


$(eval $(call BuildPackage,dhcp-snoop))