# Rill · Lumi 的 Rust 网络内核

Rill 与 Lumi 同仓维护，可独立构建和测试。Lumi 的现有 Go 控制面在 [../core](../core/)，这里的 [core](core/) 只负责 Rust 能力注册和生命周期。

| 路径 | 负责内容 |
| --- | --- |
| [src/cli](src/cli/) · [presets](presets/) | 参数、预设和启动装配 |
| [src/inbound](src/inbound/) | SOCKS5 与 HTTP CONNECT |
| [src/forward](src/forward/) | 转发接口和 UDP 会话管理 |
| [src/outbound](src/outbound/) | 通用模型、协议驱动、工厂和动态模块适配 |
| [loader](loader/) · [modules](modules/) · [tools](tools/) | 验签加载、独立动态库和构建验证工具 |
| [tests](tests/) | 回环、协议互通与扩展测试 |

本机程序 → SOCKS5（TCP / UDP）或 HTTP CONNECT（TCP）→ Direct / VLESS / Hysteria 2。无需 sing-box、Lumi UI 或订阅文件。一次启动选择一个出站，默认监听 `127.0.0.1:1080`。入口无认证，仅允许回环地址；本机其他进程也可以使用它。

## 先跑起来

使用支持 Rust 2024 edition 的近期 stable 工具链，在 Lumi 根目录执行：

```sh
cd rill
cargo test --locked
cargo run --locked -- --listen 127.0.0.1:1080 direct
```

`direct` 仅用于对照，直接连接目标，不经过上游节点。按 Ctrl+C 停止后再换出站。`cargo run --locked -- --help` 可查看参数。程序前台运行，不修改系统代理、TUN 或 DNS。监听成功只表示本地端口已打开，上游在有请求时才连接。

## 启动时装配

默认入站是 SOCKS5。可显式选 `--inbound http`，仅处理 HTTP/1.0、HTTP/1.1 CONNECT 隧道（最多 16 KiB 请求头），不是 Mixed 端口或普通 HTTP 转发。也可以用本地预设替代入站和出站名称。在 `rill/` 下任选一行：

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
- 尚未接管 Lumi 的流量；没有完成内存、唤醒、吞吐和跨平台验收。后续目标见 [Rill 计划](ROADMAP.md)。

## 空闲连接内存复测（macOS ARM64）

Release 下运行 `cargo build --release --locked && python3 -B tools/idle_rss.py --count 500`。动态版需先构建已绑定测试公钥的 Release 宿主，脚本另加 `--module-dir DIR`。每条回环 SOCKS5 Direct TCP 连接先双向各传一字节，再保持空闲；以宿主 RSS 增量除以连接数，三次独立进程取中位数。不能外推为系统 socket 内存或 TLS、WSS、QUIC 的内存。

| KiB/连接 | 500 条 | 1000 条 |
| --- | ---: | ---: |
| 静态 Direct，改前 | 18.464 | 未测 |
| 静态 Direct，改后 | 2.720 | 2.528 |
| 签名动态 Direct，改后 | 2.528 | 2.448 |

[转发缓冲](relay/src/lib.rs) 每线程复用 16 KiB，读写同一轮完成时不持有私有副本；写端背压时只暂存未写完的部分。仍需单独测吞吐、慢端占用和延迟。
