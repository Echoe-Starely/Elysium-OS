<p align="center">
  <img src="apps/console/src/assets/elysium-logo-translucent.svg" width="158" alt="">
</p>

<h1 align="center">Elysium OS</h1>

<p align="center">
  <strong>内置原生应用平台的开源软路由系统</strong>
</p>

<p align="center">
  <code>x86-64</code> &nbsp; <code>UEFI</code> &nbsp; <code>GPL-3.0-or-later</code>
</p>

<p align="center">
  <a href="https://github.com/Echoe-Starely/Elysium-OS/releases/latest">下载最新版</a> &nbsp;·&nbsp;
  <a href="platform/installer/FIRST_START.md">安装指南</a> &nbsp;·&nbsp;
  <a href="https://github.com/Echoe-Starely/Elysium-World">World</a> &nbsp;·&nbsp;
  <a href="https://github.com/Echoe-Starely/Elysium-Chat">Chat</a>
</p>

## 项目简介

**Elysium OS** 是面向 x86-64 设备的 OpenWrt 发行版。基于 [Elysium UI System](https://github.com/Echoe-Starely/Elysium-UI-System) 开发了独立的 Web 控制台。你可以在同一处配置宽带和局域网、查看每个网口的连接状态、为系统和应用分配磁盘空间。

系统自带两款可以独立更新的原生应用。

- **Elysium World** 将多个订阅分组管理。你可以给 YouTube 单独选择线路，让其他流量继续走默认线路。
- **Elysium Chat** 接入 AI 服务商的 API 后，可以按你设定的规则和人设回复 QQ 消息。你还可以创建一个独立的 AI 角色，让它按兴趣浏览 B 站视频，用自己的口吻写日记。

升级系统时，应用配置和用户数据会保留。已单独升级到更高版本的应用也不会被降级。

## 功能特性

| 模块 | 主要功能 |
| --- | --- |
| 首页 | 查看网络是否在线、设备连接情况、物理端口状态和系统资源。 |
| 网络 | 对照各网口的地址、协商速率和累计收发量，配置宽带、局域网、DHCP、DNS 和 IPv6。 |
| 生态 | 安装、启动和更新原生应用。World 和 Chat 随系统提供，也能单独更新。 |
| 存储 | 查看磁盘分区和各类空间占用，包括应用数据、Chat 组件和升级暂存。 |
| 状态 | 检查本机服务和外网连接，查看最近 1 分钟或 5 分钟的 CPU 曲线，筛选和展开重复事件。 |
| 系统 | 管理登录、外观和时间，检查 GitHub 更新或上传本地签名包。 |

### 如何判断网络是否正常

在「状态」页选择「检测网络」。路由器用本机 DNS 解析 `example.com`，同时通过固定地址访问 `dns.alidns.com`，连接失败时尝试 `cloudflare-dns.com`。测试验证 HTTPS 证书，并显示成功站点的 TCP 建连耗时。它只能反映检测时的这条路径。刷新本机读数不会发起外部检测。

「事件与诊断」按来源汇总系统日志和部分管理操作。展开重复事件可以查看各时间点的记录次数。若列表只有 World，可展开「采集范围」查看系统日志是否可读、是否已达上限。系统日志会轮转，列表不包含各应用的全部内部活动。

### 调整分区时需要重启吗

先备份重要数据，再打开「存储 → 调整分区」。如果只想把盘尾的未分配空间加给「应用空间」，请保持「系统空间」不变。设备检查通过后可以在线扩展，通常无需重启。

调整系统空间会移动后面的应用分区。即使系统只增加 1 GiB，设备也要读回整个应用分区进行校验。缩小应用分区同样需要离线维护。重启后，网络和管理页可能中断数分钟或更久。请保持通电，勿强制重启。可在连接软路由的显示器上查看进度，等设备自动启动后再回到「存储」核对结果。

## 下载哪个文件

已有设备请下载[最新升级包](https://github.com/Echoe-Starely/Elysium-OS/releases/latest)。全新安装请使用 [r1300 的 PE 安装工具或工厂镜像](https://github.com/Echoe-Starely/Elysium-OS/releases/tag/r1300)，首次启动后再检查更新。下载后可用同名 `.sha256` 核对完整性。当前镜像适用于 **x86-64 UEFI** 设备，采用开发签名，需要关闭 Secure Boot。

| 你的设备 | 选择 | 怎么用 |
| --- | --- | --- |
| 已运行 Elysium OS | `Single-Update.elyupd` | 进入「系统 → 系统升级」在线更新，或上传此文件。升级前先备份重要数据。 |
| 新设备，想自己分配磁盘容量 | `PE.zip` | 解压到 U 盘，在 x64 WinPE 中运行 `Elysium-OS-Setup.exe`，选择目标盘和分区大小。 |
| 新设备，准备直接写盘 | `Factory.img.gz` | 解压得到完整的 `.img` 工厂镜像，再写入目标盘。 |

**工厂安装会清空目标磁盘。** 已有系统请使用升级包。首次安装请先阅读[安装与首次启动](platform/installer/FIRST_START.md)，从 LAN 口连接控制台并设置管理员密码，再接入外网。

## 两款随系统提供的应用

### [Elysium World](https://github.com/Echoe-Starely/Elysium-World)

在「订阅」中选择 `Elysium.yaml`，填写订阅链接，保存后每个订阅都会在控制面板中单独成组。还可以设置前置节点与独立出口，让特定应用使用链式代理。[查看 World 的配置方法](https://github.com/Echoe-Starely/Elysium-World#第一次配置)

### [Elysium Chat](https://github.com/Echoe-Starely/Elysium-Chat)

在「模型账户」连接 AI 服务后，可以分别设置「QQ 人设」和「养鱼人设」。例如，让 QQ 角色只在指定群聊里被 @ 时回复，再给「养鱼」角色选好兴趣和阅读时段。打开「养鱼 → 日记」，就能按日期翻看它选了哪些视频、看完后有什么想法。[查看 Chat 的配置方法](https://github.com/Echoe-Starely/Elysium-Chat#第一次使用)

## 系统升级与恢复

推荐给应用分区预留至少 1.2 GiB 可用空间。运行 r1284 或更早版本的兼容设备，需要先手动上传一次签名更新包，之后即可在线更新。

在「GitHub 在线更新」中，可以选择「World 代理」或「直连」。默认使用本机 World 代理检查和下载系统更新，实际出口由 World 规则决定。连接失败时不会自动换线。需要直连时，请手动选择「直连」。正在运行的下载会保留所选线路，重新打开页面也能查看。r1290 至 r1296 的更新器仍会在代理失败时尝试直连。

如果 GitHub API 明确返回限流，更新器会沿用所选线路，改从同一仓库的 GitHub Releases 公开下载地址读取文件。系统会校验签名，并按已确认的版本号下载更新包。这个过程无需登录 GitHub。

下载时可以关闭管理页面。重新打开「系统升级」可查看进度、暂停或继续下载。下载中切换线路会重新连接，已有进度时遇到网络中断会暂停。暂停时可以先换线，再点「继续下载」。换线和继续下载都会尝试从断点接收，服务器只提供完整文件时会从头下载。要改用本地镜像，请点「取消下载」，等临时文件清理完成后再上传。暂停状态和未完成的下载仅在本次运行期间保留。下载完成后还需校验签名和内容，安装和重启需要另行确认。

从 r1292 开始，在线下载和本地上传的更新包都在上方「系统升级」卡片中安装或移除。下载完成后，点「查看待安装更新」即可跳转到待安装版本。安装失败时，请按卡片中的提示处理。如果没有收到安装回执，请先刷新状态，确认设备是否已经开始升级。

r1300 是单系统更新格式的过渡版本。已运行 r1299 的设备可直接安装 r1300。新装镜像增加了应用区预留空间。升级不会改动现有分区大小。需要回退时，请在升级前制作整盘备份。系统会拒绝上传旧版升级包。

从 r1293 开始，系统确认新版本正常启动后，会自动移除本次使用的更新包，释放磁盘空间。安装失败或启动尚未确认时，系统会保留更新包，方便重试。

首次启动自动安装随系统提供的签名 World 和 Chat。系统升级只在来源及权限匹配、内置版本和发布计数都更高时更新应用，保留同版或更高版本、用户数据、配置与启停选择。也可以在「生态」中单独更新应用。

r1300 内置 [Chat 1.0.10](https://github.com/Echoe-Starely/Elysium-Chat/releases/tag/v1.0.10) 和 [World 1.1.13](https://github.com/Echoe-Starely/Elysium-World/releases/tag/v1.1.13)。Chat 的消息处理、模型调用和哔哩哔哩任务，以及 World 的预设解析、配置生成和路由核心，都能在「生态」中随应用更新。系统负责开机启动、权限隔离、凭据保护、存储和网络接管。新增系统权限或底层能力时仍需对应的系统支持。

从 r1291 起，「生态」和应用切换栏会显示应用随包提供的标志，随浅色、深色主题切换。以后应用更换标志时，单独更新应用即可。没有提供标志的旧应用仍可使用，系统为它们显示通用图标。

<details>
<summary>r1287 或 r1288 工厂安装后应用异常</summary>

如果应用模块为空或缺少安装记录，先阅读 [r1289 发布页](https://github.com/Echoe-Starely/Elysium-OS/releases/tag/r1289) 中 `Factory-Repair.zip` 内的 `RECOVERY.txt`。已有代码与安装记录不一致时，修复工具会停止。旧直写镜像的 512 MiB 系统区需要使用修复包中的升级工具，128 MiB 应用区需先确认扩容条件。

</details>

## 开发与构建

| 模块 | 目录 |
| --- | --- |
| 管理控制台 | [Vue 前端](apps/console) · [共享数据契约](packages/contracts) |
| 系统服务 | [管理网关](crates/elysiumd) · [OpenWrt 软件包与镜像](platform/openwrt) |
| 网络应用 | [World 路由核心](crates/world-core) · [订阅与配置](crates/elysium-world) |
| 构建与测试 | [基础设施](Infrastructure) · [测试](tests) |

### 本地构建与测试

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

默认从母包所在目录的上一级读取本地正式应用归档，也可用 `--app-releases` 指定目录。按 `Elysium-World-版本-GitHub/elysium-world.elyapp` 和 `Elysium-Chat-版本-GitHub/elysium-chat.elyapp` 放置文件。工具核验签名和内容，按版本号与发布序号选择最新的一对。归档缺失、签名不符、顺序冲突或相对母包降级时停止构建。要复现指定版本，可以同时传入 `--world` 和 `--chat`。

单系统升级按签名声明的文件系统长度校验，并为设备实际安装的应用预留迁移空间。旧版读取器只能接受 512 MiB 的根文件系统，首次过渡包仍需符合这个尺寸。后续构建可按需扩大镜像，`--root-slot-mib` 可指定新装分区容量并限制目标镜像大小。现有设备升级不会移动分区。系统区或应用区空间不足时会停止。新版应用和用户数据会保留，单系统回退仍需升级前的整盘备份。

新装镜像会按根文件系统大小安排系统区和应用区。默认系统区多留 128 MiB，应用区同时考虑更新包、待安装副本、应用数据和文件系统开销。安装器可在新装时分配更大的空间。单系统的根文件系统上限为 32 GiB，实际可用容量还受目标系统区、应用区和工厂镜像布局约束。

通过浏览器上传或从 GitHub 下载升级包时，连续的全零数据可以稀疏存放，减少临时占盘。传输总量、续传偏移和签名校验仍按原文件计算。接收时持续检查可用空间，单系统在准备安装前还会为待安装副本和 16 MiB 余量检查空间。空间不足时不会启动安装。

构建镜像时保留完整的 apps/console/dist，包括 console-manifest.json。镜像和单系统发布工具共用[控制台资源安装器](platform/openwrt/tools/elysium_console_assets.py)，它检查入口、样式、按需加载的页面和图片，并在离线系统目录中生成 gzip 副本。浏览器可复用带内容哈希的文件。HTML、管理接口和独立应用的固定入口不使用长期缓存。若升级前打开的标签页提示加载失败，请先保存编辑内容，再刷新页面。

单系统更新会保留签名基包中上一版控制台引用的资源原件。这样，即使浏览器在重启前收到 HTML、重启后才请求脚本或样式，也能完成加载。新打开的页面直接使用新版资源。需要立即切换旧标签页时，请保存更改后刷新，无需清空浏览器缓存。

### 为应用提供图标

将两张透明 PNG 放在应用自己的资源目录中，分别命名为 `icon-light.png` 和 `icon-dark.png`。每张图片的宽高均不得超过 512 像素，文件不得超过 64 KiB。两种主题使用相同图案时可以复用同一份图片。

World 和 Chat 各自通过 `console/build-app.mjs` 将图片写进独立的前端模块。签名覆盖整个模块。系统只读取已安装包的图标，展示图标时无需启动应用或访问外部网站。

其他 ELYKIT1 应用可在签名前将下面的注释放到 HTML 界面的第一行。将两个占位符替换为 PNG 的标准 Base64 编码，不带数据网址前缀，行末保留换行符。

```html
<!--ElysiumIcons=["LIGHT_PNG_BASE64","DARK_PNG_BASE64"]-->
```

## 许可证

Elysium OS 自有代码采用 [GPL-3.0-or-later](LICENSE)。第三方组件的来源与许可见[第三方声明](THIRD_PARTY_NOTICES.md)。
