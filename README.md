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

系统在线更新从 [Elysium-OS Releases](https://github.com/Echoe-Starely/Elysium-OS/releases) 读取公开的签名文件，不需要 GitHub 令牌。应用在控制台的「生态」页面单独更新。

系统包同时携带当前完整的 World 与 Chat 应用包。升级或首次启动时，相同发布来源的已装应用只有在内置版本和发布计数都更新时才会升级；用户已安装同版或更高版本时保持不动。应用的账户、配置和聊天等用户数据始终保存在独立数据卷，不随系统或应用更新覆盖。

r1284 及更早版本的更新器仍带有旧的私有仓库令牌检查。请先从 Release 下载 r1285 或更新的更新包，在「系统 → 系统升级」中手动安装并重启一次；确认运行带匿名更新修复的版本后，后续正式版可以直接在线更新。

## 安装介质

正式 Release 同时提供：

- `Elysium-OS-x86-64-r<编号>-Single-Update.elyupd`：给现有系统上传的签名增量更新。
- `Elysium-OS-x86-64-r<编号>-Factory.img` 及其 `.gz` 压缩文件：可直接写入独立磁盘或用于虚拟机的完整工厂镜像。
- `Elysium-OS-x86-64-r<编号>-PE.zip`：Windows PE 安装包，内含原生 `Elysium-OS-Setup.exe` 与压缩工厂镜像。安装器可在支持的磁盘上选择系统与应用分区容量，写入后校验镜像与 GPT，并在首次启动时扩展文件系统。

[第三方声明](THIRD_PARTY_NOTICES.md)
