# Lumi 桌面传输补丁

在 `core/` 运行，要求 Python 3.9+、项目指定的 Go 工具链和已缓存的依赖。示例使用桌面构建标签；不要单独启用能力标志或省略 `with_tailscale`。

```sh
python3 transportpatch/generate.py --output bin/overlay.json
go build -mod=readonly -trimpath -buildvcs=false -overlay bin/overlay.json -tags=with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,with_tailscale,badlinkname,tfogo_checklinkname0 -ldflags=-checklinkname=0 -o bin/nexa-core ./cmd/nexa-core
python3 -B -m unittest discover -s transportpatch -v
```

生成器离线调用 `go list -m`，拒绝版本、校验和、替换来源或补丁锚点漂移，并对缓存内容重算 Go h1。升级依赖须复核发送路径和锁顺序，更新版本和 h1 并重跑测试。不要使用额外的 workspace、`-modfile` 或其他 overlay。

Go 禁止替换模块缓存中的文件。JSON 因此覆盖 **主模块的虚拟 go.mod**，将这一版本指向旁边隐藏目录中的虚拟模块。未改文件直接映射回缓存，只写出五个打过补丁的上游文件、策略、worker 能力文件和 go.mod。空目录供 `go test` 和 vet 切换工作目录。无需符号链接、管理员权限或复制依赖。JSON 含绝对路径；同一目录、相同工具链及输入重复生成字节一致，移动目录、改变缓存位置或更换机器后请重新生成。构建完成前保留 JSON 及同级 `.overlay.json.lumi/`。不要打包生成目录。

## 边界

桌面单 worker 在创建内核前设置进程环境，`NewConn` 读取一次。切换配置须重建连接。原始 worker 文件不变，只有生成的 overlay 将 `transportPatched` 和 `customDERPPatched` 置为 `true`。未打补丁的构建和嵌入式运行时不启用这两项能力。传输策略只约束本机 `endpoint.send` 的 WireGuard 出站批次，不控制入站或其他进程。保留原来的 Disco、STUN、CallMeMaybe、Peer Relay 发现等控制流量；探测结果不是业务路径保证。

| `LUMI_TS_POLICY` | 行为 |
| --- | --- |
| 空或 `auto` | 上游选择；UDP 信任过期时可能与 DERP 双发。 |
| `direct-preferred` | 优先直连；信任刚过期时额外给一次探测间隔（当前 5 秒），写成功不双发。之后仍未确认则恢复双发。直连不可用或写失败可用中继。 |
| `direct-only` | 只允许非 VNI 的真实直连，禁止 DERP、反向 DERP 和 Peer Relay；没有直连或写失败返回错误。 |
| `relay-preferred` | 优先可用的 Peer Relay 或 DERP；有直连候选时，DERP 未连接、不可用或入队失败可走直连。 |
| `relay-only` | 仅 DERP（含反向路由）或 Peer Relay，禁止直连回退。没有中继路径则返回错误。 |

使用上游已选择的 UDP 候选，不额外枚举其他直连或 Peer Relay。UDP 本地写成功和 DERP 入队成功都不证明送达。DERP 就绪由 ServerInfo 和接收错误更新，异步断开、远端不在线、队列丢包等无法保证逐包回退。批次部分失败后重试可能重复。

## 东京出口 → 阿里云 Peer Relay（可选，单一绑定）

在桌面 Tailscale 页的「出口专用 Peer Relay」内选东京出口，再选阿里云节点。第二次选择才一起保存出口 IP、`pinnedExitId` 和 `exitRelayId` 并重启 worker；无需改全局策略或 DERP URL。UI 只列可见节点，不代表有授权。解除绑定会恢复全局策略，切换出口或控制面前先解除。

- 单 Tailscale 端点。worker 传入 `LUMI_TS_EXIT_ID` / `LUMI_TS_RELAY_ID`。启动时 sing-box 写出口偏好使用绑定的 StableNodeID 而不是按旧 IP 重新选人。仅该出口对端覆盖全局策略，包含发给这台机器本身的流量；不改分流规则，不能约束入站、回程或其他应用。
- 本机必须能从控制面获得该中继候选并完成分配，东京端须支持 Peer Relay，双方须能用 UDP。按候选稳定 ID 取当前授权节点密钥，只接受本机向该节点分配、握手及探测成功的路径。仅由对端建议的 CallMeMaybeVia 没有可验证的分配节点身份，不采用；不能仅靠对端授权。不是按公网 IP、VNI 或中继服务的 Disco 密钥猜测身份。
- 沿用上游优先直连、周期探测及路径信任期。仅发送到当前可信直连或上述已授权中继；没有候选、信任过期或写失败返回错误，不把业务复制到任何 DERP（含反向路由及自建区域）。单次写失败不保证当包重发；发现和切换期间可能丢包。Disco、STUN、分配信令及纯 WireGuard 握手批次仍可按上游路径工作，看到 DERP 探测不表示业务走了 DERP。

## 本机首选 home DERP

桌面 worker 将 `customDerpUrl` 传为 `LUMI_TS_DERP_URL`。留空沿用上游自动选择。格式为 `https://host[:port]`，例如 `https://relay.example:8443`，不带凭据、路径（包括末尾 `/`）、查询或片段。设置层仍拒绝非法值；若直接给 magicsock 传入非法环境值，则记录固定提示并按自动模式处理。

- 每次正常选择 home 时，只在当前控制面下发的 `DERPMap` 中匹配 `DERPNode.HostName` 和 `DERPPort`。DNS 名不区分大小写，IP 字面量按规范形式比较，URL 未指定端口和节点端口为 0 都表示 443。不解析 DNS，不按证书名或备用 IP 匹配，不增删区域、不重排节点、不直接拨这个 URL。要使用自建 DERP，须先由控制面向相关节点统一下发。
- 跳过 `STUNOnly` 节点、`Avoid` / `NoMeasureNoHome` 区域和不符合仅 TCP 443 等限制的区域。禁用 DERP、homeless、`direct-only` 等情况下不应用偏好；保留上游缓存强制恢复和失去控制面连接时保留已有 home 的行为。
- 区域有已就绪连接，或尚无连接但本轮 netcheck 有正延迟样本，才应用偏好。多个可用匹配取最小区域 ID。未匹配或不可用时记录不含地址的原因并回退自动选择；没有允许的区域时不指定 home。自动结果可能恰好是同一区域。后续网络检查会重新判断，不改写 netcheck 报告。
- 选择的是本机向对端公布的**区域**，不是强制使用某台服务器。区域内拨号顺序、对端 home 和出站策略不变；探测成功不保证 TLS 连接或业务可达。

测试用临时 overlay 将 `policy_test.go.in` 注入真实 magicsock 包，通过内存 UDP 接口和 DERP 队列检查实际出站包及错误，并用模拟报告和无私钥连接验证 home 设置、地图更新、回退与日志脱敏，不启动监听、拨号或真实网络探测。
