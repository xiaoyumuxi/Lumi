# Rill · Lumi 的 Rust 网络内核

Rill 与 Lumi 同仓维护，可独立构建和测试。桌面开发启动器默认使用 [lumi-core](lumi/) 管理独立 Rill Worker；[core](core/) 只负责能力注册和生命周期。Android arm64 使用 [Rust 移动核心](mobile/)；桌面发行包暂未迁移。下文 Go Supervisor 专属功能仅适用于显式选择的旧后台。

## Rust 桌面后台（开发预览）

在仓库根目录执行 `./start.sh` 或 `./start.ps1`。默认编译 `lumi-core` 和 `rill`，不调用 Go。若已存在不同后台，先自行退出原进程。需要旧功能时显式指定 `LUMI_BACKEND=go ./start.sh`（PowerShell：`$env:LUMI_BACKEND='go'; ./start.ps1`）。无自动回退。建议设置 `NEXA_DATA_DIR` 为独立开发目录。无配置时为 stopped，不创建直连出口。

支持 global、回环 Mixed、VLESS/HY2 主节点及显式授权的备用出站。读取 settings.json、profiles.json；`LUMI_RILL_NODE` 可指定唯一节点，仅单项配置可以省略；多项配置未指定时拒绝启动，不按顺序改选。`LUMI_RILL_MODULE_DIR` 可指定签名模块目录。支持内联 base64 本地配置导入、激活和端口变更，变更会重启 Worker。尚不支持任意路径导入、远程订阅更新、系统代理、DNS 覆写、TUN、规则和嵌入式 Tailscale。桌面 Tailscale 页提供可选的官方系统客户端联动：每次后台启动默认关闭，开启后可查看本机与设备、复制地址、对已知设备发起单次连接测试。登录和路由由官方客户端负责，关闭联动不会断开系统网络。此适配器不承担 Rill 出站或备用节点功能。HTTP 控制只用于迁移期间兼容现有 UI，非完整旧 API。验证：在 rill/ 执行 `cargo build --locked -p lumi-core -p rill` 和 `python3 -B tools/check_lumi.py --rust --daemon target/debug/lumi-core`。

| 路径 | 负责内容 |
| --- | --- |
| [src/cli](src/cli/) · [presets](presets/) | 参数、预设和启动装配 |
| [src/inbound](src/inbound/) | SOCKS5 与 HTTP CONNECT |
| [src/forward](src/forward/) | 转发接口和 UDP 会话管理 |
| [src/outbound](src/outbound/) | 通用模型、协议驱动、工厂和动态模块适配 |
| [loader](loader/) · [modules](modules/) · [tools](tools/) | 验签加载、独立动态库和构建验证工具 |
| [tests](tests/) | 回环、协议互通与扩展测试 |

本机程序 → SOCKS5（TCP / UDP）或 HTTP CONNECT（TCP）→ Direct / VLESS / Hysteria 2。无需 sing-box、Lumi UI 或订阅文件。一次启动选择一个出站，默认监听 `127.0.0.1:1080`。入口无认证，仅允许回环地址；本机其他进程也可以使用它。

## Android arm64（Rust）

安装 Rust stable 和 aarch64-linux-android 目标、NDK 28.2.13676358、JDK、Android SDK、Kotlin、NSH。仓库根执行：

```sh
rustup target add aarch64-linux-android
cargo test --locked --manifest-path rill/mobile/Cargo.toml --lib
LUMI_ANDROID_OUT="$PWD/android/out/rust" bash android/package.sh
```

默认 release；传 debug 可使用未优化的调试核心。脚本使用临时调试签名，不可直接作为商店更新包。无需 gomobile 或 Go。Kotlin 申请 VPN 权限、保留主 FD 并排除应用自身以防出口回环，Rust 复制 FD，负责用户态 TCP/IP、UDP、DNS 和静态 Rill 协议。仅接管 IPv4；不提供全机 Kill Switch、ICMP 或动态换模块。停机后由用户显式重新选点，不自动切换或直连。

首次使用须重新导入 HTTPS 订阅、Clash / sing-box 配置或其标准 Base64 包装（最多 1 MiB）；仅支持兼容的 VLESS（含 WSS）及 Hysteria2，只保存选中节点，不读取或改写旧 Go 配置。订阅下载与节点域名引导使用系统网络；接管的 UDP/53 通过所选节点转发到 1.1.1.1:53 TCP，并非 DoH。上限为 128 条 TCP、64 条 UDP 流、32 个并发 DNS 查询。状态 API 仅供本机读取概况，不提供桌面 Mixed 监听、规则编辑、Tailscale 或后台订阅更新。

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

默认入站是 SOCKS5。可显式选 `--inbound http`，仅处理 HTTP/1.0、HTTP/1.1 CONNECT 隧道（最多 16 KiB 请求头），不支持普通 HTTP 转发。`--inbound mixed` 或 `inbound.mixed` 允许在同一本机端口使用 SOCKS5（含 UDP ASSOCIATE）和 HTTP CONNECT。也可以用本地预设替代入站和出站名称。在 `rill/` 下任选一行：

```sh
cargo run --locked -- --inbound http direct
cargo run --locked -- --preset presets/http-direct.json
cargo run --locked -- --preset presets/socks5-direct.json
# 下两行需要先设置对应环境变量，并换成自己的服务地址
cargo run --locked -- --preset presets/http-vless.json --server node.example:443
cargo run --locked -- --preset presets/socks5-hy2.json --server node.example:443
```

[预设示例](presets/http-direct.json) 只含 `name` 和 `modules`，限 64 KiB，必须恰好选择一个 `inbound.*` 和一个 `outbound.*`。不接受额外字段、凭据字段、模块路径或下载地址；不与 `--inbound`、出站模式名混用。仅装配已注册的模块，不下载或执行外部代码。

[独立核心](core/src/lib.rs) 只依赖标准库。`Registry::plan` 检查所选依赖，`start` 只运行所需工厂；使用 `Dependencies::get` 取得已声明的实例。失败时倒序回收已启动模块。入口捕获 Ctrl+C，停止监听、取消并回收连接任务后逆序关闭。独立验证：`cargo test --locked -p rill-core`。宿主通过 `rill::builtin::Registry::register` 注册出站名、别名和构造工厂，不需要修改公共转发逻辑。

## 使用已有节点

在启动进程的环境里设置对应变量，避免把认证值写进命令行、仓库或日志。下面的主机名和端口仅示意，需换成有权限使用的服务端地址。不要把含凭据的整条分享链接传给 `--server`。

| 出站 | 环境变量 | 范围 |
| --- | --- | --- |
| `vless` | `RILL_VLESS_UUID` | 原生 TCP（默认 TLS）或 WSS（仅 TCP），无 flow；不支持 REALITY、Vision、gRPC |
| `hy2` | `RILL_HY2_AUTH` | 标准 Hysteria 2，固定 UDP 端口，QUIC 上承载 TCP 流；不支持混淆和端口跳跃 |

```sh
# 在 rill/ 下，二选一
cargo run --locked -- vless --server node.example:443
cargo run --locked -- hy2 --server node.example:443
```

对 Clash 的 `network: ws` + `tls: true` 节点，使用 `vless --server node.example:443 --sni node.example --ws-host node.example --ws-path-env`，把 `ws-opts.path` 通过 `RILL_WS_PATH` 传入；`--ws-host` 对应 WebSocket Host，独立于 TLS 的 `servername`。公开路径也可用 `--ws-path /example`。WSS 不支持明文、UDP 或跳过证书校验。

两种模式默认按服务端主机名校验证书。若用 IP 连接，使用 `--sni` 指定证书对应的域名；私有 CA 可用 `--ca /path/to/ca.pem`。没有跳过证书验证的开关。VLESS 的 `--plain` 仅允许回环 IP 测试端，不可与 `--sni` 或 `--ca` 同用。

在另一个终端让应用走 SOCKS5，例如测试一个你控制的 HTTPS 服务：

```sh
curl --proxy socks5h://127.0.0.1:1080 --noproxy '' --max-time 20 https://service.example/
```

用实际可访问的测试地址替换 `service.example`。`socks5h` 把目标域名交给代理。VLESS 对端可能等待首段应用数据才返回协议响应，因此要检查实际数据，不能只看 SOCKS 成功回复。

## 通用模型和扩展

- [Node<E>](src/outbound/model.rs) 包含节点名、握手/建连超时和路由。协议标识由 `Protocol::name()` 返回，不重复存一份可能与实际类型矛盾的字符串。Direct 不需要远端；Remote 共用主机、端口、可选 TLS（SNI、CA），以及协议自己的强类型扩展 E。具体协议负责额外校验。凭据用 `Secret` 包装，Debug 默认脱敏。
- CLI 可用 `--name` 和 `--timeout-ms`（默认 15000，范围 1–86400000）。`hysteria2` 与 `hy2` 等价；仅 HY2 接受 `--up-mbps` 和 `--down-mbps`（正整数，十进制 Mbit/s），不填则使用库默认策略。这是带宽协商参数，不是实测速率保证。
- Rust 调用方可用 `rill::build_outbound(node)` 构造内置驱动，或自行实现 `Protocol` 和 [Driver](src/forward/dispatch.rs)，把驱动传给 `dispatch::handle`。普通 TCP 流只实现 `open` 即可；有额外帧处理则覆写 `relay`。未实现 `associate` 的驱动拒绝 UDP。见[独立扩展示例](tests/extension.rs)。示例无需改内置枚举；要随官方 CLI 发布新模式，仍须注册命令行和工厂。

## UDP 行为

客户端必须支持 SOCKS5 UDP ASSOCIATE，并在使用期间保持 TCP 控制连接。只接受控制连接对端的回环地址，按声明端口或首个合法报文锁定发送端口。丢弃 SOCKS 碎片，不支持 BIND。Direct 每目标一个 UDP socket；VLESS 使用标准命令 0x02，每目标一条带长度帧的 TCP 流，不是 XUDP；HY2 使用原生多目标 UDP 会话，要求上游启用 UDP。关联成功只表示本地中继就绪，上游失败不回退直连。

最多同时 128 个关联。Direct 和 VLESS 每关联最多 64 个目标，全局最多 512 条目标流，每流排队 8 包，超限丢包。目标流和 HY2 上游 UDP 会话空闲约 60 秒回收，控制连接关闭释放关联。

## 原型边界

- 宿主使用单线程 Tokio。Direct、VLESS、HY2 可使用[签名动态模块](MODULES.md)，HY2 动态会话另用一个工作线程。`--no-default-features` 去掉静态出站实现；未内置公钥和 Build ID 拒绝动态加载。
- `cargo test --locked` 使用本地合成请求与临时证书，无需真实节点。TCP 额外做过独立 Go 协议端的回环互通测试（非公网测试，临时对端不随包分发）。
- 桌面端可显式试接，默认发行路径未切换；没有完成内存、唤醒、吞吐和跨平台验收。后续目标见 [Rill 计划](ROADMAP.md)。

## Lumi 桌面试接（开发模式）

先在仓库根目录用合成配置验证，无需个人订阅或实际切换系统代理：

~~~sh
(cd rill && cargo build --locked -p rill)
(cd core && go build -mod=readonly -ldflags='-checklinkname=0' -o ../rill/target/lumi-test ./cmd/nexa-core)
(cd rill && python3 -B tools/check_lumi.py --daemon target/lumi-test)
# 同步验证签名模块和关闭静态出站的宿主（会重建调试宿主）
(cd rill && RILL_TEST_LUMI_DAEMON="$PWD/target/lumi-test" uv run --no-project --with-requirements tools/signing-requirements.txt python -B tools/check_native.py)
~~~

[黑盒测试](tools/check_lumi.py) 用独立临时目录、随机端口和一次性 UUID 启动真实 Go daemon 与 Rust worker。只在回环上使用明文测试对端，验证节点名、PID、设置拒绝、双向数据、重启与释放。不会打开 UI。

手动试用需单独的开发数据目录、当前配置里唯一的受支持节点和非特权用户。先在开发设置里选 global 方式、关闭系统代理、LAN、TUN、DNS 覆盖及 FakeIP；不允许注入 Tailscale。停止已有开发后台后，在仓库根目录构建并启动：

~~~sh
(cd rill && cargo build --release --locked -p rill)
LUMI_RILL_BIN="$PWD/rill/target/release/rill" LUMI_RILL_NODE='节点名' ./start.sh
~~~

仅对本次新启动的进程生效。静态开发版用内置驱动。需要动态模式时改用编入可信公钥与构建 ID 的宿主，另设 LUMI_RILL_MODULE_DIR 为同构建已签名的具体模块目录绝对路径。三个变量任一出现就启用严格检查，失败不回退；退出后清除这三个环境变量以返回原有开发路径。不要复用生产目录。用应用显式指向本机 Mixed 端口验证，global 只影响进入该端口的流量。

[节点适配器](../core/internal/supervisor/rill_node.go) 从 Clash YAML 或 sing-box JSON 中精确选点，并非完整订阅转换。支持基础 VLESS TLS/WSS、固定端口 HY2，明文 VLESS 只允许回环 IP。节点名、扩展字段、证书和 DNS 配置均有严格限制。控制面只支持健康、关闭、版本、global 配置和单节点展示；不支持普通 HTTP 代理、动态选点、测速、规则、遥测或移动端。以下网络服务由 Go Supervisor 管理，而非 Rust Core 内置依赖。

### 可选基础网络服务（Rill 桌面开发模式）

三项沿用设置页开关，初次测试保持关闭。配置切换会重启 Worker、关闭旧连接。Worker 通过 PID 健康检查后按 DNS → TUN → 系统代理顺序启动，停止或启动失败时逆序回收。没有开启时不分配相应服务。切忌用真实网络做 CI 测试。

- **DNS**：开启 dns.override，在本机 127.0.0.1:1053 同时提供 TCP 和 UDP；可用 LUMI_RILL_DNS_LISTEN 指定 127.0.0.1 的非特权端口。hosts 格式为 domain=ip。remoteServer 为 HTTPS DoH（空值默认 Google DoH）或数字 IP[:port] 的 DNS-over-TCP，经 Mixed 交给已选节点，失败不转直连。directServer 只在节点自身为域名时引导解析，支持数字 IP[:port]，空值沿用原有解析路径。保留 TLS 名称。只支持普通 DNS 查询，不做 FakeIP 或嗅探。不开 TUN 时应用需主动指定本地解析器，不修改系统 DNS。
- **macOS 系统代理**：须在启动开发后台前显式设置 LUMI_RILL_SYSTEM_PROXY=1，再在手动模式打开系统代理；只接管 SOCKS，不设置 HTTP、PAC 或守卫。先保存各网络服务的还原记录，拒绝冲突或认证代理。若原 SOCKS 地址为空或端口为零，networksetup 无法保证原样还原，也拒绝接管。外部变更不覆盖。异常退出后用同一数据目录启动 Rill 恢复。
- **macOS TUN**：需 with_gvisor 构建以及由外部平台进程传入的、已配置且仅供本服务读取的 utun FD（LUMI_RILL_TUN_FD 为继承的描述符号，不是网卡编号）。开启 tunMode 后复制该 FD；MTU 1280–65535。TCP 和 UDP 通过 Mixed SOCKS5 转发，启用解析器时将 53 端口的 DNS 转入本地服务。平台须自行处理路由、节点出口和引导 DNS 的绕行；不能自动创建网卡或安装旧 helper。当前只验证了模拟网卡，不是开箱即用的全机接管。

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
