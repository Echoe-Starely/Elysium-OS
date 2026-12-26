include $(TOPDIR)/rules.mk

PKG_NAME:=elysiumd
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0-or-later
ELYSIUM_WORLD_INCLUDED:=0
ELYSIUM_CHAT_INCLUDED?=0

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
ELYSIUM_OS_ROOT?=$(abspath $(realpath $(CURDIR))/../../../..)
ELYSIUMD_ARTIFACT?=$(ELYSIUM_OS_ROOT)/.tmp/openwrt-artifacts/x86_64/elysiumd
ELYSIUMD_CHECKSUM?=$(dir $(ELYSIUMD_ARTIFACT))elysiumd.sha256
ELYSIUM_NETWORKD_ARTIFACT?=$(dir $(ELYSIUMD_ARTIFACT))elysium-networkd
ELYSIUM_NETWORKD_CHECKSUM?=$(dir $(ELYSIUMD_ARTIFACT))elysium-networkd.sha256

ifeq ($(ELYSIUM_CHAT_INCLUDED),1)
PKG_FILE_DEPENDS+=$(CURDIR)/src/qq-native-jail.c $(CURDIR)/src/qq-native-browser.h $(CURDIR)/src/qq-native-seccomp.h
PKG_FILE_DEPENDS+=$(ELYSIUM_OS_ROOT)/platform/openwrt/tools/elysium_browser_component.py $(CURDIR)/files/chat-browser-component.json
endif

include $(INCLUDE_DIR)/package.mk

# The pinned OpenWrt e2fsprogs APK omits e2image. Build the matching upstream
# utility for the router so recovery never depends on a host-side executable.
E2FSPROGS_VERSION:=1.47.3
E2FSPROGS_SOURCE:=e2fsprogs-$(E2FSPROGS_VERSION).tar.xz
E2FSPROGS_DIR:=$(PKG_BUILD_DIR)/e2fsprogs-$(E2FSPROGS_VERSION)
define Download/elysium_e2image
  FILE:=$(E2FSPROGS_SOURCE)
  URL:=@KERNEL/linux/kernel/people/tytso/e2fsprogs/v$(E2FSPROGS_VERSION)/
  HASH:=857e6ef800feaa2bb4578fbc810214be5d3c88b072ea53c5384733a965737329
endef
$(eval $(call Download,elysium_e2image))
$(STAMP_PREPARED): $(DL_DIR)/$(E2FSPROGS_SOURCE)

define Package/elysiumd
  SECTION:=base
  CATEGORY:=Elysium OS
  TITLE:=Elysium OS local system services
  DEPENDS:=@TARGET_x86_64 +procd +mwan3 +ddns-scripts +ddns-scripts-services +ddns-scripts-cloudflare +ddns-scripts-noip +wireguard-tools +kmod-wireguard +tune2fs +resize2fs +uclient-fetch +ca-bundle +libustream-mbedtls
  DEPENDS+=+coreutils-stty
  DEPENDS+=+curl
  DEPENDS+=$(if $(filter 1,$(ELYSIUM_WORLD_INCLUDED)),+ip-full +kmod-nft-tproxy +kmod-nft-socket)
endef

define Package/elysiumd/description
  Local read-only state service and protected network transaction service for Elysium OS.
endef

define Package/elysiumd/conffiles
/etc/config/elysiumd
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	tar -xJf "$(DL_DIR)/$(E2FSPROGS_SOURCE)" -C "$(PKG_BUILD_DIR)"
	test -f "$(ELYSIUMD_ARTIFACT)"
	test -f "$(ELYSIUMD_CHECKSUM)"
	test -f "$(ELYSIUM_NETWORKD_ARTIFACT)"
	test -f "$(ELYSIUM_NETWORKD_CHECKSUM)"
	(cd "$(dir $(ELYSIUMD_ARTIFACT))" && sha256sum -c "$(notdir $(ELYSIUMD_CHECKSUM))")
	(cd "$(dir $(ELYSIUM_NETWORKD_ARTIFACT))" && sha256sum -c "$(notdir $(ELYSIUM_NETWORKD_CHECKSUM))")
	$(CP) "$(ELYSIUMD_ARTIFACT)" $(PKG_BUILD_DIR)/elysiumd
	$(CP) "$(ELYSIUM_NETWORKD_ARTIFACT)" $(PKG_BUILD_DIR)/elysium-networkd
	$(if $(filter 1,$(ELYSIUM_CHAT_INCLUDED)),python3 "$(ELYSIUM_OS_ROOT)/platform/openwrt/tools/elysium_browser_component.py" --stage-seeds "$(PKG_BUILD_DIR)/chat-browser-seeds")
endef

define Build/Compile
	cd "$(E2FSPROGS_DIR)" && $(TARGET_CONFIGURE_OPTS) \
		CFLAGS="$(TARGET_CFLAGS)" LDFLAGS="-static" ./configure \
		--build=$(GNU_HOST_NAME) --host=$(GNU_TARGET_NAME) --disable-nls \
		--disable-elf-shlibs --enable-libuuid --enable-libblkid --disable-uuidd \
		--disable-fuse2fs --without-libmagic
	+$(MAKE) -C "$(E2FSPROGS_DIR)" libs BUILD_CC="$(HOSTCC)"
	+$(MAKE) -C "$(E2FSPROGS_DIR)/misc" e2image BUILD_CC="$(HOSTCC)"
	$(if $(filter 1,$(ELYSIUM_CHAT_INCLUDED)),$(call Compile/ElysiumChat))
endef

define Compile/ElysiumChat
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) $(TARGET_LDFLAGS) \
		-std=c11 -D_GNU_SOURCE -static -Wall -Wextra -Werror \
		-o "$(PKG_BUILD_DIR)/native-jail" "$(CURDIR)/src/qq-native-jail.c"
endef

define Package/elysiumd/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) "$(E2FSPROGS_DIR)/misc/e2image" $(1)/usr/sbin/e2image
	$(INSTALL_DIR) $(1)/usr/share/licenses/e2image
	$(INSTALL_DATA) "$(E2FSPROGS_DIR)/NOTICE" $(1)/usr/share/licenses/e2image/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/elysiumd $(1)/usr/sbin/elysiumd
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/elysium-networkd $(1)/usr/sbin/elysium-networkd
	$(INSTALL_BIN) ./files/elysium-set-admin-password $(1)/usr/sbin/elysium-set-admin-password
	$(INSTALL_BIN) ./files/elysium-console $(1)/usr/sbin/elysium-console
	$(INSTALL_BIN) ./files/elysium-console-screen $(1)/usr/sbin/elysium-console-screen
	$(INSTALL_DIR) $(1)/usr/share/elysium/storage
	$(INSTALL_BIN) ./files/elysium-maintenance-files $(1)/usr/share/elysium/storage/maintenance-files
	$(INSTALL_BIN) ./files/elysium-maintenance-init $(1)/usr/share/elysium/storage/maintenance-init
	$(INSTALL_DIR) $(1)/usr/share/elysium/terminal
	$(INSTALL_DATA) ./files/elysium-banner-wide.txt $(1)/usr/share/elysium/terminal/banner-wide.txt
	$(INSTALL_DATA) ./files/elysium-banner-wide.ansi $(1)/usr/share/elysium/terminal/banner-wide.ansi
	$(INSTALL_DATA) ./files/elysium-banner-compact.txt $(1)/usr/share/elysium/terminal/banner-compact.txt
	$(INSTALL_DATA) ./files/elysium-banner-compact.ansi $(1)/usr/share/elysium/terminal/banner-compact.ansi
	$(INSTALL_DIR) $(1)/etc/profile.d
	$(INSTALL_DATA) ./files/elysium-console.hush $(1)/etc/profile.d/apk-cheatsheet.hush
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/elysiumd.config $(1)/etc/config/elysiumd
	$(INSTALL_DIR) $(1)/usr/share/elysium/applications
	$(INSTALL_DATA) ./files/elysium-system.application.json $(1)/usr/share/elysium/applications/elysium.system.json
	$(INSTALL_DATA) ./files/data-growth-v1 $(1)/usr/share/elysium/data-growth-v1
	$(INSTALL_DATA) ./files/access-policy-v1 $(1)/usr/share/elysium/access-policy-v1
	$(INSTALL_DATA) ./files/application-data-v1 $(1)/usr/share/elysium/application-data-v1
	$(INSTALL_DATA) ./files/container-runtime-v1 $(1)/usr/share/elysium/container-runtime-v1
	$(INSTALL_DATA) ./files/native-network-services-v1 $(1)/usr/share/elysium/native-network-services-v1
	$(INSTALL_DATA) ./files/boot-mode-v1 $(1)/usr/share/elysium/boot-mode-v1
	$(INSTALL_DATA) ./files/configuration-restore-v1 $(1)/usr/share/elysium/configuration-restore-v1
	$(INSTALL_DIR) $(1)/etc/elysium
	$(INSTALL_DATA) ./files/containers.json $(1)/etc/elysium/containers.json
	chmod 0600 $(1)/etc/elysium/containers.json
	$(INSTALL_DIR) $(1)/etc/elysium/auth
	chmod 0700 $(1)/etc/elysium/auth
	$(INSTALL_DIR) $(1)/etc/elysium/package-transactions
	chmod 0700 $(1)/etc/elysium/package-transactions
	$(INSTALL_DIR) $(1)/etc/elysium/package-file-publications
	chmod 0700 $(1)/etc/elysium/package-file-publications
	$(INSTALL_DIR) $(1)/etc/elysium/service-release
	chmod 0700 $(1)/etc/elysium/service-release
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/elysiumd.init $(1)/etc/init.d/elysiumd
	$(INSTALL_BIN) ./files/elysium-networkd.init $(1)/etc/init.d/elysium-networkd
	$(INSTALL_BIN) ./files/elysium-network-recovery.init $(1)/etc/init.d/elysium-network-recovery
	$(INSTALL_BIN) ./files/elysium-package-rpcd.init $(1)/etc/init.d/elysium-package-rpcd
	$(INSTALL_BIN) ./files/elysium-update-health.init $(1)/etc/init.d/elysium-update-health
	$(INSTALL_BIN) ./files/elysium-update-configuration.init $(1)/etc/init.d/elysium-update-configuration
	$(INSTALL_BIN) ./files/elysium-native-network.init $(1)/etc/init.d/elysium-native-network
	$(INSTALL_BIN) ./files/elysium-data-volume.init $(1)/etc/init.d/elysium-data-volume
	$(INSTALL_BIN) ./files/elysium-data-growth.init $(1)/etc/init.d/elysium-data-growth
	$(INSTALL_BIN) ./files/elysium-root-growth.init $(1)/etc/init.d/elysium-root-growth
	$(INSTALL_BIN) ./files/elysium-access-policy.init $(1)/etc/init.d/elysium-access-policy
	$(INSTALL_BIN) ./files/elysium-boot-observer.init $(1)/etc/init.d/elysium-boot-observer
	$(INSTALL_BIN) ./files/elysium-boot-mode.init $(1)/etc/init.d/elysium-boot-mode
	$(INSTALL_BIN) ./files/elysium-containers.init $(1)/etc/init.d/elysium-containers
	$(INSTALL_DIR) $(1)/etc/rc.d
	$(LN) ../init.d/elysium-root-growth $(1)/etc/rc.d/S99elysium-root-growth
	$(LN) ../init.d/elysium-update-configuration $(1)/etc/rc.d/S14elysium-update-configuration
	$(LN) ../init.d/elysium-native-network $(1)/etc/rc.d/S20elysium-native-network
	$(LN) ../init.d/elysium-access-policy $(1)/etc/rc.d/S17elysium-access-policy
	$(LN) ../init.d/elysium-boot-observer $(1)/etc/rc.d/S98elysium-boot-observer
	$(LN) ../init.d/elysium-boot-mode $(1)/etc/rc.d/S19elysium-boot-mode
	$(LN) ../init.d/elysium-containers $(1)/etc/rc.d/S95elysium-containers
	$(if $(filter 1,$(ELYSIUM_WORLD_INCLUDED)),$(call Install/ElysiumWorld,$(1)))
	$(if $(filter 1,$(ELYSIUM_CHAT_INCLUDED)),$(call Install/ElysiumChat,$(1)))
endef

define Install/ElysiumChat
	$(INSTALL_DIR) $(1)/usr/lib/elysium-chat
	$(INSTALL_DATA) ./files/elysium-chat.application.json $(1)/usr/share/elysium/applications/elysium.chat.json
	$(INSTALL_BIN) ./files/elysium-chat.init $(1)/etc/init.d/elysium-chat
	$(INSTALL_BIN) ./files/elysium-chat-prepare.init $(1)/etc/init.d/elysium-chat-prepare
	$(INSTALL_BIN) ./files/elysium-qq-service $(1)/usr/sbin/elysium-qq-service
	$(INSTALL_DATA) ./files/chat_behavior.py $(1)/usr/lib/elysium-chat/chat_behavior.py
	$(INSTALL_DATA) ./files/chat_browser.py $(1)/usr/lib/elysium-chat/chat_browser.py
	$(INSTALL_DATA) ./files/chat_browser_login.py $(1)/usr/lib/elysium-chat/chat_browser_login.py
	$(INSTALL_DATA) ./files/chat_browser_network.py $(1)/usr/lib/elysium-chat/chat_browser_network.py
	$(INSTALL_DATA) ./files/chat_browser_payload.py $(1)/usr/lib/elysium-chat/chat_browser_payload.py
	$(INSTALL_DATA) ./files/chat_browser_sidecar.py $(1)/usr/lib/elysium-chat/chat_browser_sidecar.py
	$(INSTALL_DATA) ./files/chat_library.py $(1)/usr/lib/elysium-chat/chat_library.py
	$(INSTALL_DATA) ./files/chat_media.py $(1)/usr/lib/elysium-chat/chat_media.py
	$(INSTALL_DATA) ./files/chat_social.py $(1)/usr/lib/elysium-chat/chat_social.py
	$(INSTALL_DATA) ./files/chat_social_bridge.py $(1)/usr/lib/elysium-chat/chat_social_bridge.py
	$(INSTALL_DATA) ./files/chat_social_browser.py $(1)/usr/lib/elysium-chat/chat_social_browser.py
	$(INSTALL_DATA) ./files/chat_social_model.py $(1)/usr/lib/elysium-chat/chat_social_model.py
	$(INSTALL_DATA) ./files/chat_social_qq.py $(1)/usr/lib/elysium-chat/chat_social_qq.py
	$(INSTALL_DATA) ./files/chat_social_runtime.py $(1)/usr/lib/elysium-chat/chat_social_runtime.py
	$(INSTALL_DATA) ./files/chat_social_service.py $(1)/usr/lib/elysium-chat/chat_social_service.py
	$(INSTALL_DATA) ./files/chat_turn_tools.py $(1)/usr/lib/elysium-chat/chat_turn_tools.py
	$(INSTALL_DATA) ./files/chat_web.py $(1)/usr/lib/elysium-chat/chat_web.py
	$(INSTALL_DATA) ./files/chat_social_page.js $(1)/usr/lib/elysium-chat/chat_social_page.js
	$(INSTALL_DATA) ./files/chat_social_publish.js $(1)/usr/lib/elysium-chat/chat_social_publish.js
	$(INSTALL_DATA) ./files/worker.py $(1)/usr/lib/elysium-chat/worker.py
	$(INSTALL_DATA) ./files/qq-native.py $(1)/usr/lib/elysium-chat/qq-native.py
	$(INSTALL_BIN) ./files/qq-native-install $(1)/usr/lib/elysium-chat/native-install
	$(INSTALL_BIN) ./files/elysium-chat-browser-runner $(1)/usr/lib/elysium-chat/browser-runner
	$(INSTALL_DATA) ./files/chat-component.json $(1)/usr/lib/elysium-chat/component.json
	$(INSTALL_DATA) ./files/chat-browser-component.json $(1)/usr/lib/elysium-chat/browser-component.json
	$(INSTALL_DATA) ./files/chat-seccomp.LICENSE.txt $(1)/usr/lib/elysium-chat/seccomp.LICENSE.txt
	$(INSTALL_DATA) "$(ELYSIUM_OS_ROOT)/packages/contracts/src/qq-faces.json" $(1)/usr/lib/elysium-chat/qq-faces.json
	$(INSTALL_DATA) "$(ELYSIUM_OS_ROOT)/platform/openwrt/tools/patch-chat-login.py" $(1)/usr/lib/elysium-chat/patch-login.py
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/native-jail $(1)/usr/lib/elysium-chat/native-jail
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/chat-browser-seeds/browser-engine.gz $(1)/usr/lib/elysium-chat/browser-engine.gz
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/chat-browser-seeds/browser-worker.gz $(1)/usr/lib/elysium-chat/browser-worker.gz
	$(LN) ../init.d/elysium-chat-prepare $(1)/etc/rc.d/S96elysium-chat-prepare
	$(LN) ../init.d/elysium-chat $(1)/etc/rc.d/S97elysium-chat
endef

define Install/ElysiumWorld
	$(INSTALL_DATA) ./files/elysium-world.application.json $(1)/usr/share/elysium/applications/elysium.world.json
	$(INSTALL_BIN) ./files/elysium-world-guard.init $(1)/etc/init.d/elysium-world-guard
	$(INSTALL_BIN) ./files/elysium-apps.init $(1)/etc/init.d/elysium-apps
	$(INSTALL_BIN) ./files/elysium-world.init $(1)/etc/init.d/elysium-world
	$(LN) ../init.d/elysium-world-guard $(1)/etc/rc.d/S19elysium-world-guard
	$(LN) ../init.d/elysium-world $(1)/etc/rc.d/S96elysium-world
endef

$(eval $(call BuildPackage,elysiumd))
