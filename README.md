# Elysium OS

面向 x86-64 软路由的 OpenWrt 发行版。通过浏览器管理系统与网络，在同一控制台打开 [Elysium World](https://github.com/Echoe-Starely/Elysium-World) 和 [Elysium Chat](https://github.com/Echoe-Starely/Elysium-Chat)。

## 功能模块

| 模块 | 目录 |
| --- | --- |
| 管理控制台 | [Vue 前端](apps/console) · [共享数据契约](packages/contracts) |
| 系统服务 | [管理网关](crates/elysiumd) · [OpenWrt 软件包与镜像](platform/openwrt) |
| 网络应用 | [World 路由核心](crates/world-core) · [订阅与配置](crates/elysium-world) |
| 构建与测试 | [基础设施](Infrastructure) · [测试](tests) |

## 本地构建与测试

在仓库根目录使用 Node.js 22.12 或更高版本和 Rust 工具链。

```sh
npm ci
npm run build
npm test
cargo test --locked --workspace
cargo test --locked --manifest-path crates/world-core/Cargo.toml
```

制作签名升级包还需要 OpenWrt 构建环境、对应的发行输入和授权签名环境。

单系统发布工具 [Build-ElysiumSingleRelease.py](platform/openwrt/tools/Build-ElysiumSingleRelease.py) 使用上一个签名更新、校验过的工厂镜像、静态管理服务、已构建的控制台和两个独立签名应用生成发布文件。构建者须使用自己的签名环境和可信公钥。

## 安装、升级与恢复

从 [Elysium OS Releases](https://github.com/Echoe-Starely/Elysium-OS/releases) 下载匹配的 x86-64 UEFI 单系统文件，并核对同名 `.sha256` 文件。当前镜像使用开发签名，需要关闭 Secure Boot。

| 场景 | 操作 |
| --- | --- |
| 已有系统 | 备份重要数据，在「系统 → 系统升级」检查公开更新，或上传 `Single-Update.elyupd`。r1284 及更早的兼容设备需先手动上传一次。以后可直接在线更新，无需 GitHub 令牌。建议应用分区至少留出 1.2 GiB 空间。 |
| 全新安装 | **工厂安装会清空目标磁盘。** 解压 `PE.zip` 并运行 `Elysium-OS-Setup.exe` 可自定义分区。也可直写 `Factory.img` 或先解压 `Factory.img.gz`。参见[安装与首次启动](platform/installer/FIRST_START.md)。 |
| r1287 或 r1288 工厂安装异常 | 若应用模块为空、缺少安装记录，先查看 [r1289](https://github.com/Echoe-Starely/Elysium-OS/releases/tag/r1289) 的 `Factory-Repair.zip` 内的 `RECOVERY.txt`。已有代码与安装记录不符时修复工具会停止。旧直写镜像的 512 MiB 系统区需要使用修复包里的升级工具，128 MiB 应用区需先确认扩容条件。 |

从 r1290 开始，系统检查 GitHub 更新和下载更新包时优先使用本机 World 代理。如果代理连接失败或传输中断，系统会尝试直连。页面显示当前线路、近期平均下载速度和预计剩余时间。「World 代理」表示请求已交给 World，出口由 World 的规则决定。

下载时可以关闭管理页面。重新打开「系统升级」可查看进度、暂停或继续下载。继续下载时会尝试从断点接收，服务器只提供完整文件时会从头下载。要改用本地镜像，请点「取消下载」，等临时文件清理完成后再上传。暂停状态和未完成的下载仅在本次运行期间保留。下载完成后还需校验签名和内容，安装和重启需要另行确认。

首次启动自动安装随系统提供的签名 World 和 Chat。系统升级只在来源及权限匹配、内置版本和发布计数都更高时更新应用，保留同版或更高版本、用户数据、配置与启停选择。也可以在「生态」中单独更新应用。

[第三方声明](THIRD_PARTY_NOTICES.md)
