# 受管 SSH 密码登录组件

本目录构建 x86-64 固件的专用 Dropbear 服务、私有 Linux-PAM 库及 Elysium 认证模块。固件的 `/etc/init.d/dropbear` 按设备的访问策略选择服务程序。网页密码模式使用 `/etc/pam.d/elysium-ssh`，公钥模式使用 OpenWrt 自带的 Dropbear。

## 重建

使用项目 N5105 配置指定的 OpenWrt 25.12.5 x86-64 SDK、对应版本的 base 和 packages feeds，以及已准备好的 libjson-c、mbedTLS 开发库。Linux 主机需要 Python 3.11 或以上版本、GNU make、binutils、mount、unshare 和 overlayfs。将两个上游源包放在同一目录。脚本在配置之前核对两个 SHA-256。

| 上游源包 | SHA-256 |
| --- | --- |
| [Dropbear 2025.89](https://sources.openwrt.org/dropbear-2025.89.tar.bz2) | `0d1f7ca711cfc336dc8a85e672cab9cfd8223a02fe2da0a4a7aeb58c9e113634` |
| [Linux-PAM 1.7.1](https://sources.openwrt.org/Linux-PAM-1.7.1.tar.xz) | `21dbcec6e01dd578f14789eac9024a18941e6f2702a05cf91b28c232eeb26ab0` |

从项目根目录运行，下面三个路径替换为本机 SDK、源包目录和全新输出目录。

```sh
sudo unshare --mount --propagation private python3 platform/openwrt/ssh/build-runtime.py \
  --sdk /path/to/openwrt-sdk-25.12.5-x86-64_gcc-14.3.0_musl.Linux-x86_64 \
  --archives /path/to/source-archives \
  --output /path/to/fresh-output
```

SDK 使用临时覆盖层。编译采用 OpenWrt 的 Dropbear 2025.89-r3 和 Linux-PAM 1.7.1-r5 配方，保留发行版适用的上游补丁，再应用 `managed-pam.patch`。密码服务及模块使用 ELF 自带的相对库路径。系统提供 libjson-c 和 libmbedcrypto。

输出的 `runtime.json` 记录补丁、源码及每个安装文件的 SHA-256，`build.log` 记录编译过程。将 `elysium-ssh-runtime-x86_64.tar.gz` 放入 `platform/openwrt/package/elysiumd/files/` 后，按正常固件打包流程安装。归档含 `/usr/libexec/elysium-ssh/dropbear`、`/usr/libexec/elysium-ssh/lib/{libpam.so.0,pam_elysium.so}` 和 `/usr/share/elysium/ssh/licenses/` 下的五个上游许可文件。
