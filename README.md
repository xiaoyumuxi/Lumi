<p align="center">
  <img src="assets/lumi.png" width="96" alt="Lumi" />
</p>
<h1 align="center">Lumi</h1>
<p align="center"><em>穿过雨幕，遇见晨光。</em></p>
<p align="center">
  <strong>简体中文</strong> · <a href="README.en.md">English</a>
</p>

**Lumi 是一款基于 [Rill Rust 网络内核](rill/README.md) 和原生 Rust 界面（[NSH](https://github.com/longbridge/nsh)）的跨平台代理客户端**，支持 macOS、Windows 和 Android。你可以导入 Clash 订阅、sing-box 配置或 WireGuard 配置，按规则或模式分流流量，对比节点延迟，并实时查看每条连接的去向。

> 当前主分支已完成向 Rust 内核（Rill）与原生 UI 的迁移，不再依赖 sing-box。GitHub Releases 中截至 v0.0.7 的公开安装包仍为历史版本。

## 核心特性

- **多协议支持**：VLESS（TLS / WebSocket(WSS) / REALITY）、Hysteria 2（支持 Salamander 混淆）、Shadowsocks（AEAD）、Trojan、VMess（AEAD）、WireGuard（实验性），以及 Direct 与回环 SOCKS5 出站；桌面端同时支持 HTTP（含普通 HTTP 转发与 CONNECT）、SOCKS5 和 Mixed 本地入站及签名动态模块（ABI v3）。
- **分流与网络栈**：内置编译型规则引擎与 `.rrs` 规则集管理，支持零重启切换路由模式、有序前置分流（`exitRoute`）、内置 DNS / FakeIP、`allow-lan`，以及 macOS / Windows 系统代理和独立特权 TUN 助手（`lumi-tun-helper`，macOS 支持一键安装/卸载后台服务）。
- **Tailscale 集成**：内置用户态 Tailscale 助手（`lumi-tailscale`），支持无订阅的 Tailscale-only 模式（可按模式与规则走 Exit Node）及与代理共存路由，并保留可选的官方客户端联动。
- **可观测与日常管理**：实时连接列表与速率监控、批量测速与节点热切换、连通性检测、日志与指标查看、配置备份与恢复。
- **跨平台原生体验**：桌面端基于 `nsh` 构建原生界面（支持托盘、Dock/快捷键唤起与 Web 预览），Android arm64 使用 [Rill 移动核心](rill/mobile/)（无需 Go/gomobile）。

## 分流与协议开关

桌面与 Android：进入 **规则 → 按协议分流**。规则模式下，各协议默认使用当前规则方案。点选协议切换为「仅代理」后，该协议的新连接跳过方案中的全部规则（包括 REJECT），仍使用当前代理，不会切为直连。开关跨订阅生效，不修改全局或直连模式，也不会断开已有连接。独立的全局故障切换与系统 VPN 权限仍由原设置控制。

两端共用 `lumi-shared` 的 JSON 读写、规则配置更新与计划编译。Rill 在发布计划前将匹配条件编成内存中的 `.rrs`，不为每条规则创建磁盘文件；顺序和动作保留在计划中，首次命中生效。旧版 v1/v2 可读，普通规则仍写 v2，NETWORK 与 MATCH 使用 v3。协议驱动不重复解析规则。Android 在「规则」页可粘贴规则文本、HTTPS 地址或 `base64:` 开头的 `.rrs`，点选规则集将其填入编辑器，再添加到当前方案（注意放在兜底 MATCH 之前）。远程来源可手动更新。复制方案后可设为默认或绑定当前订阅，绑定优先。移动备份包含自定义规则集，恢复后为本地副本，不携带规则下载地址。

**Flow 管理**：Android TUN 与桌面 SOCKS5 规则模式共用 Rill 的选路、连接跟踪与 UDP 会话管理。每个入口按来源和原始目标复用 UDP 会话，支持连续回包；规则或节点切换后重新选路，已建立的 TCP 连接保留原出口。代理不支持 UDP 或连接失败时不会回退直连。桌面全局模式仍由协议驱动管理 UDP 关联。

## 协议与导入格式

下表列出 Rill 出站能力。桌面端的 HTTP（含 CONNECT）、SOCKS5 和 Mixed 是**本地入站**，不代表能导入同名远程代理。

| 出站协议 | TCP | UDP | 支持范围与限制 |
| --- | :---: | :---: | --- |
| VLESS | ✓ | 原生传输 | TLS、REALITY、WebSocket、gRPC；WS / gRPC 不转发 UDP |
| Hysteria 2 | ✓ | ✓ | QUIC，支持 Salamander 混淆 |
| Shadowsocks | ✓ | ✓ | AEAD：AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305；不支持插件和 SS2022 |
| Trojan | ✓ | TLS 直连传输 | TLS、WSS、gRPC；WSS / gRPC 不转发 UDP |
| VMess | ✓ | 原生传输 | AEAD（alterId = 0），支持 TLS、WS、gRPC；WS / gRPC 不转发 UDP |
| WireGuard（实验性） | ✓ | ✓ | 单 Peer，IPv4 / IPv6、PSK、AllowedIPs、MTU（1280–9000）、Keepalive、隧道内 DNS |
| Direct | ✓ | ✓ | 内置直连路由，不是订阅节点 |
| SOCKS5 | ✓ | IPv4 | 仅回环地址，UDP 需新版内置 Tailscale 助手，不支持分片 |

| 导入格式 | 入口或结构 | 支持内容 |
| --- | --- | --- |
| Clash YAML（.yaml / .yml） | `proxies` | 上表前六种协议；只导入节点，不接管订阅的策略组、规则或全局 DNS |
| sing-box JSON（.json） | `outbounds` | VLESS、Hysteria 2、Shadowsocks、Trojan、VMess；不支持 WireGuard endpoints |
| wg-quick（.conf） | 一个 `[Interface]` 和一个 `[Peer]` | 必填 Address、PrivateKey、PublicKey、Endpoint、AllowedIPs；可选 PresharedKey、DNS、MTU、PersistentKeepalive；不执行脚本 |
| HTTPS 订阅 | 配置页粘贴链接 | 返回上述配置文本，可外包一层 Base64；订阅上限 1 MiB |

**WireGuard DNS**：Clash 使用 `pre-shared-key` 配置 PSK。设置 `dns` 后默认在隧道内解析目标域名（可用 `remote-dns-resolve: false` 关闭）；显式开启时必须提供 DNS。wg-quick 的 `DNS` 同样启用隧道解析。服务器须为 AllowedIPs 内的 IP 地址（UDP 53），查询失败不会回退直连。未开启时及解析隧道端点自身时使用直连解析器。配置与备份含密钥，请勿公开。

## 下载安装

前往 [GitHub Releases](https://github.com/xiaoyumuxi/Lumi/releases/latest)，按设备选择安装包：

| 平台 | 架构 | 安装包 |
| --- | --- | --- |
| macOS | Apple Silicon (arm64) | `.dmg` |
| Windows | x64 | `.exe` |
| Android | arm64 | `.apk` |

首次安装请选择上表中的文件，`.update.zip` 仅用于桌面端更新。下载后可对照同一版本的 `SHA256SUMS` 校验安装包。

## 第一次使用

1. **导入配置**：在配置页粘贴订阅链接，或导入 Clash YAML、sing-box JSON、WireGuard `.conf` 文件。也可以不导入订阅，直接开启 Tailscale-only 模式。
2. **选择节点**：启用配置后，在代理页批量测速，按延迟排序并切换节点。
3. **开启代理**：桌面端可在仪表盘开启系统代理或 TUN（macOS 可在应用内一键安装 `lumi-tun-helper` 后台服务）；Android 首次连接时按系统提示授权 VPN。

**从 Clash Verge 迁移**：请从开始菜单打开 Lumi。导入会保留兼容节点，不会原样迁移 DNS、策略组和规则；在「规则」中选择分流方案。Windows 开启 TUN 前会检查 FakeIP 冲突，不会替你关闭其他代理。请先关闭旧客户端的 TUN 或选择不重叠的受支持网段。

**Windows 一键安装 TUN**：从普通桌面权限启动 Lumi，使用带有匹配助手和官方 Wintun 的 x64 安装包。点击「授权安装并启用 TUN」后仍需在 Windows 授权窗口确认。如果 UAC 已关闭，或管理员提升策略为「无需提示」，Lumi 会拒绝一键安装，不会自行更改系统策略。安装服务与隧道激活是两步，请以「TUN 已激活」为准。新版服务会在激活时用随机的 `.test` 域名检查 Windows 默认解析是否经过本次隧道；若重试仍失败，会撤销本次网卡配置，不覆盖其他网卡的 DNS。请先排查其他 TUN 或系统 DNS 策略。此检查不涵盖自带加密 DNS 的应用。

**桌面组网**：从仅 Tailscale 切换到普通订阅不再关闭内置组网，需要时请在 Tailscale 页关闭。新版内置助手支持 TCP 与 IPv4 UDP。UDP 通过 tsnet 用户态网络发送，需可达的设备、子网或出口；不可达时不回退系统直连。TUN 不替换默认路由。Windows 需同步更新 TUN 服务；最多接管 256 个已知设备的 IPv4 主机路由，跳过系统已有的组网路由。macOS 仅在启用内置分流时申请组网网段。规则检查模拟的是进入 Lumi 后的策略，并非系统实际路径。

想确认流量走了哪条线路？打开「连接」查看实时请求和代理链。如果网站打不开，可以先用连通性检测检查目标地址，再结合规则和日志排查。

**自动网络诊断**：macOS、Windows 和 Android 首页会提示当前网络或 VPN 线路异常，Android 的 VPN 常驻通知也会同步更新。点击线路提示可以选节点，其他异常可进入连通性检测。系统明确报告断网时优先提示断网；双路都失败且系统无法确认断网时，不猜测故障归属。

首页的「首次响应」从开始建连计时，包含解析、连接、隧道和 TLS 握手，直到收到有效的 HTTP 响应状态。它和节点页优先在预热后测量的延迟不同。

诊断依据最近的 TCP 首次响应、失败和超时，只有持续异常才用直连和当前节点分别向 Apple、Cloudflare 的固定连通性地址发送 HTTPS HEAD 请求（直连会向检测服务暴露本地出口 IP）。不重放用户访问的网址，不会自动切换节点或将用户流量回退到直连。网络空闲后停止复测；纯直连、Tailscale 专用出口或缺少直连驱动时不做双路径比较。

## 项目结构

| 目录 | 说明 |
| --- | --- |
| [ui/](ui/) | 基于 `longbridge/nsh` 的原生 Rust UI 与桌面壳（支持 `--target web`） |
| [rill/](rill/) | Rill Rust 代理内核、协议实现、规则引擎、DNS/FakeIP 与连接追踪 |
| [rill/src/flow.rs](rill/src/flow.rs) | 统一 Flow 管理层：TCP/UDP 选路、连接追踪、流量统计与 UDP 会话复用和回收 |
| [rill/shared/](rill/shared/) | 桌面与 Android 共用的 `lumi-shared`：配置校验、订阅、节点转换与路由配置 |
| [rill/lumi/](rill/lumi/) | 桌面适配层（`lumi-core`）：Worker、HTTP API、持久化与系统集成 |
| [rill/tun-helper/](rill/tun-helper/) | 桌面特权 TUN 助手（`lumi-tun-helper`）：macOS `utun` 与 Windows Wintun（IPv4 FakeIP 和内置 Tailscale 设备路由） |
| [rill/modules/](rill/modules/) | 可独立构建与验签加载的动态协议模块（`direct` / `vless` / `hy2` / `ss`） |
| [rill/mobile/](rill/mobile/) | Android arm64 Rust VPN 适配层：将 `VpnService` 的 TUN 文件描述符接入 Rill Flow 层 |
| [tailscale-helper/](tailscale-helper/) | 内嵌用户态 Tailscale 助手（`lumi-tailscale`，基于 Go `tsnet`） |
| [android/](android/) | Android 应用壳与打包脚本 |
| [packaging/](packaging/) | 桌面端原生打包脚本、启动器、增量更新与镜像工具 |

## 开发与构建

### 环境依赖

- Rust stable 工具链
- [longbridge/nsh v0.11.0](https://github.com/longbridge/nsh/releases/tag/v0.11.0)（原生 UI 工具链，非同名 Shell；对照上游校验值验证下载包，解压后将 `nsh/bin` 加入 `PATH`，用 `nsh --version` 确认）
- Go（构建 `tailscale-helper` 时需要，版本见 [tailscale-helper/go.mod](tailscale-helper/go.mod)）
- Python 3（仅用于运行发布/增量测试脚本）

### 启动桌面开发版

macOS 运行 `./start.sh`（加 `--web` 可启动 Web 预览），Windows PowerShell 运行 `.\start.ps1`（加 `-Web` 可启动 Web 预览）。脚本会自动构建并启动 `lumi-core` 与 `rill`，开发数据默认保存在 `.lumi-rust-dev/`，API 和 IPC 分别监听 `127.0.0.1:9091` 和 `127.0.0.1:9092`。

### 检查、测试与打包

```sh
# 静态检查与单元测试
nsh check .
cargo test --locked --manifest-path ui/Cargo.toml --lib
cargo test --locked --manifest-path rill/Cargo.toml -p lumi-core
cargo test --locked --manifest-path rill/Cargo.toml --workspace

# 构建原生 UI Release
nsh build . --release

# 构建桌面测试安装包
bash packaging/build-macos.sh --mode test        # macOS arm64 (.dmg)
./packaging/build-windows.ps1 -Mode test         # Windows x64 (.exe)
```

Android arm64 构建见 [rill/README.md](rill/README.md) 与 [android/build-rust.sh](android/build-rust.sh)。界面无头测试不覆盖系统权限和实际网络行为。

## 版本发布

发版前更新[更新日志](CHANGELOG.md)，将「未发布」改为发布日期，注明新功能、修复和升级注意事项。只为审核过的提交打标签。通过 Release Lumi 工作流传入中文说明或使用附注标签，不要用自动生成的提交对比链接代替更新日志。

增量任务和镜像同步完成后，核对源仓库与公开下载页的版本、正文、安装包和校验文件。镜像自动追加已验签的 latest.json 更新说明，保留校验指引和手写正文。请勿在更新日志中加入内部链接或未发布内容。更多打包、签名、增量与镜像细节见 [CI](.github/workflows/ci.yml)、[桌面发布](.github/workflows/release.yml)、[Android 构建](.github/workflows/android.yml)、[增量任务](.github/workflows/delta.yml) 和 [发布说明](packaging/RELEASES.md)。

## 提交前检查

测试请使用合成数据。不要提交真实订阅、用户配置、密钥、日志、运行状态、Taildrop 文件或构建产物。仓库默认忽略未列入白名单的文件，新增源码时请检查 [忽略规则](.gitignore)。忽略规则对已跟踪的文件无效，推送前请检查 `git ls-files`、`git diff --cached` 和待推送的提交历史。
