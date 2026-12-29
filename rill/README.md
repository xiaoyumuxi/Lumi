# Rill · Lumi 的 Rust 网络内核

Rill 与 Lumi 同仓维护，可独立构建和测试。桌面开发启动器默认使用 [lumi-core](lumi/) 管理独立 Rill Worker；[core](core/) 只负责能力注册和生命周期。Android arm64 使用 [Rust 移动核心](mobile/)。

## Rust 桌面后台（`lumi-core`）

在仓库根目录执行 `./start.sh` 或 `./start.ps1`。默认编译 `lumi-core` 和 `rill`。不复用不兼容的后台。建议设置 `NEXA_DATA_DIR` 为独立开发目录。

桌面后台现已支持：
- **入站与分流**：回环或受控局域网（`allow-lan`）Mixed / SOCKS5 / HTTP（含 CONNECT 与普通 HTTP 转发）入站、编译型规则引擎与 `.rrs` 规则集、零重启模式切换、有序前置分流（`exitRoute`），以及显式授权的备用出站与故障策略。
- **协议与配置**：VLESS（TLS / WSS / REALITY）、Hysteria 2（含 Salamander 混淆）、Shadowsocks（AEAD）、Trojan、VMess（AEAD）、Direct 与回环 SOCKS5（Tailscale/tsnet）出站；支持 Clash 订阅导入/更新与本地配置管理；`LUMI_RILL_NODE` 可指定唯一节点。
- **系统网络与 Tailscale**：内置 DNS / FakeIP、macOS / Windows 系统代理、独立特权 TUN 助手（`lumi-tun-helper`，macOS 支持一键安装/卸载后台服务），以及内嵌用户态 Tailscale 助手（`lumi-tailscale`）和无订阅 Tailscale-only 模式；同时保留可选的官方系统客户端联动。
- **观测与运维**：连接追踪、实时速率、批量测速、节点热切换、连通性检测、日志/指标与配置备份恢复。

| 路径 | 负责内容 |
| --- | --- |
| [src/cli](src/cli/) · [presets](presets/) | 参数、预设和启动装配 |
| [src/inbound](src/inbound/) | SOCKS5、HTTP（普通转发 / CONNECT）与 Mixed |
| [src/forward](src/forward/) | 协议驱动转发接口与 UDP 数据报收发 |
| [src/flow.rs](src/flow.rs) | `FlowManager`：TCP/UDP 选路、连接追踪与计量，UDP 会话复用、取消和回收 |
| [src/outbound](src/outbound/) | 通用模型、协议驱动（Direct / VLESS / HY2 / SS / Trojan / VMess / SOCKS5）、工厂和动态模块适配 |
| [lumi](lumi/) | 桌面后台服务（`lumi-core`）：配置、订阅、规则集、Worker、API、系统代理、TUN 服务与 Tailscale 管理 |
| [tun-helper](tun-helper/) | 桌面特权 TUN 助手（`lumi-tun-helper`）：macOS `utun` 与 Windows Wintun（IPv4 FakeIP 和内置 Tailscale 设备路由） |
| [mobile](mobile/) | Android arm64 Rust VPN 适配层：将 `VpnService` 的 TUN 文件描述符接入 Rill Flow 层 |
| [types](types/) | 守护进程和 Android 核心告诉界面的状态、设置与订阅摘要的类型 |
| [loader](loader/) · [sdk](sdk/) · [modules](modules/) · [tools](tools/) | （[已冻结](MODULES.md)）ABI v3 验签加载、模块 SDK、独立动态库（`direct` / `vless` / `hy2` / `ss`）和构建验证工具 |
| [relay](relay/) | 自适应窗口转发器 |
| [tests](tests/) | 回环、协议互通与扩展测试 |

本机程序 → SOCKS5（TCP / UDP）或 HTTP / CONNECT（TCP）→ Direct / VLESS / Hysteria 2 / Shadowsocks / Trojan / VMess / 回环 SOCKS5。无需 sing-box、Lumi UI 或订阅文件即可独立运行 CLI。一次启动选择一个出站，默认监听 `127.0.0.1:1080`。入口无认证，默认仅允许回环地址。

## Android arm64（Rust）

安装 Rust stable 和 aarch64-linux-android 目标、NDK 28.2.13676358、JDK、Android SDK、Kotlin、NSH。仓库根执行：

```sh
rustup target add aarch64-linux-android
cargo test --locked --manifest-path rill/mobile/Cargo.toml --lib
LUMI_ANDROID_OUT="$PWD/android/out/rust" bash android/package.sh
```

默认 release；传 debug 可使用未优化的调试核心。脚本使用临时调试签名，不可直接作为商店更新包。无需 gomobile 或 Go。Kotlin 申请 VPN 权限、保留主 FD 并排除应用自身以防出口回环，Rust 复制 FD，负责用户态 TCP/IP、UDP、DNS 和静态 Rill 协议。仅接管 IPv4；不提供全机 Kill Switch、ICMP 或动态换模块。停机后由用户显式重新选点，不自动切换或直连。

首次使用须重新导入 HTTPS 订阅、Clash / sing-box 配置或其标准 Base64 包装（最多 1 MiB）；订阅、规则和设置与桌面端使用同一套 [共用逻辑](shared/)，不读取或改写旧 Go 配置。订阅下载与节点域名引导使用系统网络。上限为 128 条 TCP、64 条 UDP 流、32 个并发 DNS 查询。状态只在应用内读取，不提供桌面的 Mixed 监听。

## 通用前置分流（桌面 TCP）

按列表顺序选择第一条命中规则，指定当前订阅中的唯一节点名（VLESS / HY2，含对应签名模块），或指定本机 Tailscale SOCKS5 端口。最多 16 组，每组最多 128 个域名后缀、IP 或规范 CIDR。规则只选出站，既不参与出站内的协议处理，也不参与失败降级。域名按完整标签匹配，`example.org` 包含 `a.example.org`，不包含 `badexample.org`。

`PATCH /api/v1/settings` 示例（节点须在活动配置中存在）：

```json
{"exitRoute":[{"node":"Office","rules":["docs.example.org"]},{"port":1055,"rules":["example.org","192.0.2.0/24"]}]}
```

调整顺序会改变结果；更新会重启转发。重复引用同一个订阅节点只传递一份路由驱动配置。为防止新订阅里同名节点接管流量，请先移除按节点名绑定的规则再更换配置。兼容旧的单对象端口规则；设为 `null` 关闭，空数组无效。

由外部独立的用户态 Tailscale 实例选择并保持 Exit Node，提供仅监听本机的专用 SOCKS5 入口。Lumi 不修改系统默认路由，不自动启动或配置该实例。系统全局 Exit Node 不等价于专用入口，可能影响所有未命中流量。仅使用可信、独占且已验证出口的端口：SOCKS5 握手不能证明对端身份或实际公网 IP。

关闭分流则恢复原节点策略。分流独立于设备联动和故障回退。命中流量只尝试指定出站；不命中才执行主/备/直连策略。仅使用客户端交付的地址，不做本地 DNS 猜测：若应用先解析成 IP，请使用网段规则或让代理接收域名。开启后拒绝全部 SOCKS UDP ASSOCIATE。未接管不经过 Lumi 的连接。

## Rust 桌面故障策略

设置页两个选项分别保存，旧配置未设置时均为 false。仅在 TCP 建连遇到可重试的网络故障时生效，按连接从主节点开始，不重放已发送的数据，也不切换 UDP。不是系统级 Kill Switch。切换授权会重启 Worker，现有连接会断开；换配置文件会清空授权。

| autoSwitch | directFallback | 新 TCP 连接尝试顺序 |
|---|---|---|
| 关 | 关 | 只试主节点，失败断开（严格） |
| 开 | 关 | 主节点 → backupNode 指定的唯一备用代理 → 断开 |
| 关 | 开 | 主节点 → 直连（暴露本机网络出口 IP） |
| 开 | 开 | 主节点 → 备用代理 → 直连 |

备用节点必须与主节点不同，取自同一配置，不能是 Direct。多节点需 LUMI_RILL_NODE 指定主节点。签名模式需事先提供所需签名模块，加载失败不会降级。GET /api/v1/clash/proxies 的 GLOBAL.now 表示主节点，lastTcpExit 表示启用回退时最近成功打开的 TCP 出站，不代表隧道完成认证或所有应用正在使用该出口。

## 先跑起来

使用支持 Rust 2024 edition 的近期 stable 工具链，在 Lumi 根目录执行：

```sh
cd rill
cargo test --locked
cargo run --locked -- --listen 127.0.0.1:1080 direct
```

`direct` 仅用于对照，直接连接目标，不经过上游节点。按 Ctrl+C 停止后再换出站。`cargo run --locked -- --help` 可查看参数。程序前台运行，不修改系统代理、TUN 或 DNS。监听成功只表示本地端口已打开，上游在有请求时才连接。

## 启动时装配

默认入站是 SOCKS5。可显式选 `--inbound http`，支持 HTTP/1.0、HTTP/1.1 CONNECT 隧道以及普通 absolute-form HTTP 代理转发（含流式响应、长连接逐请求路由与 `Upgrade`，最多 16 KiB 请求头）。`--inbound mixed` 或 `inbound.mixed` 允许在同一本机端口同时使用 SOCKS5（含 UDP ASSOCIATE）、普通 HTTP 转发和 HTTP CONNECT。也可以用本地预设替代入站和出站名称。在 `rill/` 下任选一行：

```sh
cargo run --locked -- --inbound http direct
cargo run --locked -- --preset presets/http-direct.json
cargo run --locked -- --preset presets/socks5-direct.json
# 下两行需要先设置对应环境变量，并换成自己的服务地址
cargo run --locked -- --preset presets/http-vless.json --server node.example:443
cargo run --locked -- --preset presets/socks5-hy2.json --server node.example:443
```

[预设示例](presets/http-direct.json) 只含 `name` 和 `modules`，限 64 KiB，必须恰好选择一个 `inbound.*` 和一个 `outbound.*`。不接受额外字段、凭据字段、模块路径或下载地址；不与 `--inbound`、出站模式名混用。仅装配已注册的模块，不下载或执行外部代码。

[独立核心](core/src/lib.rs) 只依赖标准库。`Registry::plan` 检查所选依赖，`start` 只运行所需工厂；使用 `Dependencies::get` 取得已声明的实例。失败时倒序回收已启动模块。入口捕获 Ctrl+C，停止监听、取消并回收连接任务后逆序关闭。独立验证：`cargo test --locked -p rill-core`。出站只有一种描述：可序列化的 `rill::model::NodeConfig`（含 Shadowsocks 与 WireGuard）。订阅、`--lumi-pool-stdin` 文档和命令行参数都先转成它，再由 `NodeConfig::build` 校验并构造驱动。新增协议时加一个枚举成员和对应驱动，不需要修改公共转发逻辑。它序列化后含凭据，不要写入日志。

## 使用已有节点

在启动进程的环境里设置对应变量，避免把认证值写进命令行、仓库或日志。下面的主机名和端口仅示意，需换成有权限使用的服务端地址。不要把含凭据的整条分享链接传给 `--server`。

| 出站 | 环境变量 | 范围 |
| --- | --- | --- |
| `vless` | `RILL_VLESS_UUID` | 原生 TCP（默认 TLS）、WSS（仅 TCP）或 REALITY（`--reality-pbk`、`--reality-sid`），支持 `--flow xtls-rprx-vision` |
| `hy2` / `hysteria2` | `RILL_HY2_AUTH` | 标准 Hysteria 2，固定 UDP 端口，QUIC 上承载 TCP/UDP 流；支持 `--obfs salamander`（密码来自 `RILL_HY2_OBFS_PASSWORD`） |
| `ss` / `shadowsocks` | `RILL_SS_PASSWORD` | AEAD：`aes-256-gcm` / `aes-128-gcm` / `chacha20-poly1305`，支持 TCP 与 UDP |
| `trojan` | `RILL_TROJAN_PASSWORD` | TLS 或 WSS；TLS 下支持 TCP/UDP，WebSocket 下禁用 UDP |
| `vmess` | `RILL_VMESS_UUID` | 仅 AEAD（`auto` / `aes-128-gcm` / `chacha20-poly1305` / `none`），可选 `--tls` 或 WSS；WebSocket 下禁用 UDP |
| `socks5` / `tailscale` | 无 | 仅限回环地址的无认证 SOCKS5；新版内置 tsnet 助手支持 TCP 和 IPv4 UDP。UDP 每个目标单独关联，固定来源端口，不支持分片，不回退系统直连 |

```sh
# 在 rill/ 下，二选一
cargo run --locked -- vless --server node.example:443
cargo run --locked -- hy2 --server node.example:443
```

对 Clash 的 `network: ws` + `tls: true` 节点，使用 `vless --server node.example:443 --sni node.example --ws-host node.example --ws-path-env`，把 `ws-opts.path` 通过 `RILL_WS_PATH` 传入；`--ws-host` 对应 WebSocket Host，独立于 TLS 的 `servername`。公开路径也可用 `--ws-path /example`。

所有 TLS 模式默认按服务端主机名校验证书。若用 IP 连接，使用 `--sni` 指定证书对应的域名；私有 CA 可用 `--ca /path/to/ca.pem`；仅在显式传入 `--insecure` 时才跳过证书校验（与 `--ca` 互斥）。VLESS 的 `--plain` 仅允许回环 IP 测试端，不可与 `--sni`、`--ca` 或 REALITY 同用。

在另一个终端让应用走 SOCKS5，例如测试一个你控制的 HTTPS 服务：

```sh
curl --proxy socks5h://127.0.0.1:1080 --noproxy '' --max-time 20 https://service.example/
```

用实际可访问的测试地址替换 `service.example`。`socks5h` 把目标域名交给代理。VLESS 对端可能等待首段应用数据才返回协议响应，因此要检查实际数据，不能只看 SOCKS 成功回复。

## 通用模型和扩展

- [Node<E>](src/outbound/model.rs) 包含节点名、握手/建连超时和路由。协议标识由 `Protocol::name()` 返回，不重复存一份可能与实际类型矛盾的字符串。Direct 不需要远端；Remote 共用主机、端口、可选 TLS（SNI、CA），以及协议自己的强类型扩展 E。具体协议负责额外校验。凭据用 `Secret` 包装，Debug 默认脱敏。
- CLI 可用 `--name` 和 `--timeout-ms`（默认 15000，范围 1–86400000）。`hysteria2` 与 `hy2` 等价；仅 HY2 接受 `--up-mbps` 和 `--down-mbps`（正整数，十进制 Mbit/s），不填则使用库默认策略。这是带宽协商参数，不是实测速率保证。
- Rust 调用方可用 `rill::build_outbound(node)` 构造内置驱动，或自行实现 `Protocol` 和 [Driver](src/forward/dispatch.rs)，把驱动传给 `dispatch::handle`。普通 TCP 流只实现 `open` 即可；有额外帧处理则覆写 `relay`。未实现 `associate` 的驱动拒绝 UDP。见[独立扩展示例](tests/extension.rs)。示例无需改内置枚举；要随官方 CLI 发布新模式，仍须注册命令行和工厂。

## Lumi 桌面运行日志

- 默认 `info`，可在「设置 → 日志详细程度」选择 `error` / `warn` / `info` / `debug` / `trace` 并保存。单独调整日志等级无需重连。日志页的等级按钮只是筛选，不能补录切换前未采集的事件。
- `info` 记录分流目标、出口、规则与连接编号，不代表已经成功建连；`debug` 增加连接过程、传输量、半关闭和 DNS 结果，`trace` 额外记录入站来源与分片。Tailscale 使用脱敏状态摘要和路由事件，不采集可能含登录链接的原始 tsnet 输出。
- 桌面页用 NSH 0.11.0 原生虚拟列表，打开时每秒增量读取。内存最多保留最近 2,000 条，每条消息最多 512 字节。暂停只暂停界面，旧记录仍会被覆盖。转发线程使用有界非阻塞队列，过载时可能丢事件。`GET /api/v1/logs?tail=1&limit=2000&after=0` 按 ID 升序返回最新窗口；普通分页应使用本页最后一条的 ID 作为 `after`，不要用全局 `lastId` 跳页。
- 默认不写文件。需要本机留档时可给 `lumi-core` 启动环境设置 `LUMI_LOG_FILE=1`，数据目录中仅保留 `lumi.log` 和 `lumi.previous.log` 两个 JSONL 文件，每个最多 2 MiB。开启后重启会轮转，页面清空仅影响内存。日志可能包含目标域名、IP、规则和节点名称，复制或分享前请检查。

## UDP 行为

客户端必须支持 SOCKS5 UDP ASSOCIATE，并在使用期间保持 TCP 控制连接。只接受控制连接对端的回环地址，按声明端口或首个合法报文锁定发送端口。丢弃 SOCKS 碎片，不支持 BIND。Direct 每目标一个 UDP socket；VLESS 使用标准命令 0x02，每目标一条带长度帧的 TCP 流，不是 XUDP；HY2 使用原生多目标 UDP 会话，要求上游启用 UDP。关联成功只表示本地中继就绪，上游失败不回退直连。

最多同时 128 个关联。Direct 和 VLESS 每关联最多 64 个目标，全局最多 512 条目标流，每流排队 8 包，超限丢包。目标流和 HY2 上游 UDP 会话空闲约 60 秒回收，控制连接关闭释放关联。

### Windows IPv4 数据面验收

在仓库根目录运行 `packaging/verify-windows-network.ps1`。该脚本构建真实 Rill 和临时双节点 tsnet 测试网络，使用内存设备代替 Wintun，验证 DNS、FakeIP、设备 IP、MagicDNS、TCP 和 UDP。可加 `-WindowsDnsClient`，临时在未占用的 `127.0.0.2:53/TCP` 上使用 Windows `Resolve-DnsName` 显式查询。路由检查只读；不安装服务、不改系统 DNS、路由或订阅。测试不覆盖系统自动选择 DNS、Wintun 驱动、实际公网出口或默认路由接管。

## 实现边界

- 宿主使用单线程 Tokio。Direct、VLESS、HY2、Shadowsocks 可使用 ABI v3 [签名动态模块](MODULES.md)（`native-direct` / `native-vless` / `native-hy2` / `native-ss --module-dir DIR`），HY2 动态会话另用一个工作线程。`--no-default-features` 去掉静态出站实现；未内置公钥和 Build ID 拒绝动态加载。
- `cargo test --locked` 使用本地合成请求与临时证书，无需真实节点。TCP 额外做过独立 Go 协议端的回环互通测试（非公网测试，临时对端不随包分发）。
- 桌面开发分支与 CI 已切换至 `lumi-core` + `rill`；完整跨平台吞吐、功耗与唤醒验收仍按 [Rill 计划](ROADMAP.md) 持续推进。

## 空闲连接内存复测（macOS ARM64）

Release 下运行 `cargo build --release --locked && python3 -B tools/idle_rss.py --count 500`。动态版需先构建已绑定测试公钥的 Release 宿主，脚本另加 `--module-dir DIR`。每条回环 SOCKS5 Direct TCP 连接先双向各传一字节，再保持空闲；以宿主 RSS 增量除以连接数，三次独立进程取中位数。不能外推为系统 socket 内存或 TLS、WSS、QUIC 的内存。

| KiB/连接 | 500 条 | 1000 条 |
| --- | ---: | ---: |
| 静态 Direct，改前 | 18.464 | 未测 |
| 静态 Direct，改后 | 2.720 | 2.528 |
| 签名动态 Direct，改后 | 2.528 | 2.448 |

上述内存数据是 `d061996` 的历史基线，不是自适应窗口下的内存保证。

## TCP 转发窗口与并发限制

```sh
# 从 16 KiB 开始，长流最多读 64 KiB，允许 512 个并发入站任务
cargo run --locked --release -- --buffer-kib 16 --buffer-max-kib 64 --max-connections 512 direct
```

- `--buffer-kib` 默认 16，`--buffer-max-kib` 默认等于初始值。两者是 KiB 整数，要求 `1 ≤ 初始 ≤ 上限 ≤ 256`。二者相等即固定窗口。参数在启动时读取，适用于命令行协议与 `--preset`，不改变预设 JSON。动态 HY2 的独立线程同样接收此设置。
- `--max-connections` 是并发入站任务数（1–65535，默认 4096），包括握手和 UDP 控制连接。满额暂停 accept；释放后恢复。操作系统的排队长度、文件描述符上限仍然生效，不是对成功连接数的承诺。
- TCP 单向收到 EOF 后才开始计时；另一方向连续 60 秒没有转发进展，才回收连接。持续收发会续期，双向仍打开的空闲连接不受影响。内置 Tailscale 的 SOCKS5 辅助进程也独立执行此策略，避免某一侧退出后另一侧仍占用套接字。
- [转发器](relay/src/lib.rs) 每线程按需分配一块堆工作区，每个 TCP 方向独立调节读取长度。连续两次读满且立即写完后翻倍至上限；连续两次短读或写端阻塞时恢复初始值。窗口缩小不主动释放线程工作区，便于复用。每次只处理一块，流量总量不会变成栈分配大小。
- 写不完的后缀单独持有，排空前该方向不再读。单级双向转发的待写有效数据保守上界为 `2 × 并发任务数 × 窗口上限`，上例是 64 MiB，默认值是 128 MiB。不是预留，也不是进程总内存限制。动态 HY2 额外有一层管道转发；TLS、WS、QUIC、内核缓冲、分配器开销和 UDP 队列另计。调大窗口时应同时检查并发上限。

## 可复现回环基准（POSIX）

在 `rill/` 运行，关闭其他高负载程序。不要给基准传发行签名密钥。

```sh
cargo build --release --locked -p rill
python3 -B tools/bench_relay.py --quick
# 使用临时测试签名，在同一个 Release 宿主比较内置与动态 Direct
uv run --no-project --with-requirements tools/signing-requirements.txt python -B tools/bench_signed.py --rounds 4
```

可追加 `--baseline PATH`，传入另行保留的旧版二进制（不传新参数）。含旧版共五组，建议 `--rounds 5` 或其倍数。每组每轮独立启动、轮换顺序；每轮共享同一组随机静默间隔。标准输出 JSON 含每轮数据、RTT 原始样本和各轮指标中位数。`--quick` 仅验通路，不做性能判断。

正常模式先双向各预热 2 MiB，再分别单流上传、下载 128 MiB，核对内容、字节数和 EOF。吞吐包括本机测试客户端与校验成本，不含握手。另暂停 8 条各 16 MiB 的接收端，等发送停滞后采样 RSS，再恢复接收并验证完整性；采样不是全程峰值。每轮同一条已连接隧道上静默 1–5 ms 后测 2000 次 32 字节应用回显，用最近秩计算 P50/P99/P99.9。它不是内核唤醒延迟。CPU 秒为宿主整轮进程用户态和内核态合计，不含 Python。共享 CI 只检验正确性，不设速度阈值。

### 首轮对照：macOS ARM64，Release，2026-12-18

旧版为 `6423e5a`；新宿主同一二进制交替选静态或签名 Direct。5 组 × 5 轮，按上面的正常模式，总计 9600 MiB 校验数据（不计预热与回显）和 50000 次回显。表内为轮次中位数，吞吐 MiB/s，应用 RTT μs，慢端恢复 ms，CPU 秒，阻塞采样 RSS KiB。

| 模式 | 上传 | 下载 | P50 | P99 | P99.9 | 恢复 | CPU | RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 旧版 16 | 2551 | 2862 | 220 | 295 | 389 | 32.50 | 0.274 | 3056 |
| 静态 16 | 2396 | 2840 | 220 | 301 | 398 | 33.00 | 0.267 | 2992 |
| 静态 16→64 | 2954 | 3103 | 215 | 300 | 382 | 32.69 | 0.242 | 3472 |
| 动态 16 | 2310 | 2809 | 220 | 298 | 364 | 32.43 | 0.274 | 4000 |
| 动态 16→64 | 2968 | 3149 | 220 | 305 | 420 | 32.37 | 0.252 | 4336 |

首轮新宿主各组 P99 为 833–1667 μs，明显高于其余轮次，未剔除。固定 16 动态上传相对静态低 3.58%，超过 3% 目标；新静态固定窗口相对旧版上传也低约 6.1%。自适应在这台机器上的中位吞吐更高，但背压 RSS 增加。不能据此断言动态装配无损、其他协议同样受益或内核唤醒已达标。
