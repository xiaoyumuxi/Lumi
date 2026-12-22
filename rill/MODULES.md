# 官方动态模块 · Direct / VLESS / HY2 / Shadowsocks · ABI v3

> **已冻结。** 发行版的桌面端和 Android 都使用静态出站，不构建、不附带、不下载动态模块。目前没有按需下载的计划，所以：
>
> - 不再增加模块、协议或 ABI 版本；新协议只实现静态出站（[`NodeConfig`](src/outbound/model.rs)）。
> - 只修安全问题和编译问题，现有的签名校验、拒载规则和 CI 检查保持不变，不放宽。
> - 恢复开发的前提是先定下按需下载、安装、回滚和密钥轮换的完整方案；否则应整体移除 `loader`、`sdk`、`modules` 和相关工作流。

`rill-core` 不链接加载器。宿主只在启动装配阶段接受下列官方签名库，随后在监听前调用 `freeze()`，阻止所有后续加载。模块映射保留至进程退出。更换模块须停止宿主；这不等于阻止其他进程改写磁盘。每次仍只装配一个入站和一个出站，动态模式失败不会回退。各模块独立 Cargo workspace；宿主不需要模块源码目录就能构建。

| 模式 | 动态部分 | 宿主保留 |
| --- | --- | --- |
| native-direct | TCP、UDP socket 建立 | 解析、转发和回收 |
| native-vless | 请求头编码、响应头验证 | TLS、WS、UDP 帧、TCP 转发 |
| native-hy2 | QUIC、认证、会话复用及 TCP/UDP | 回环管道、SOCKS5 封装和调度 |
| native-ss | Shadowsocks AEAD 加密流状态机（TCP/UDP 帧、salt 与 nonce 维护） | 回环管道、SOCKS5/HTTP 封装、转发和调度 |

[SDK](sdk/src/lib.rs) 约束跨库参数和所有权，当前 ABI 版本为 **v3**。每个动态模块只导出一个标准入口 `rill_module_v3() -> *const ModuleDescriptor`：描述符声明 `abi = 3`、模块 ID（`outbound.<module>`）、类别 `kind`（`KIND_DIRECT=1`、`KIND_VLESS_CODEC=2`、`KIND_SESSION=3`、`KIND_STREAM_PROTOCOL=4`）以及对应 vtable 指针；每个 vtable 首字段同样是 `abi: u32`。加载器统一校验同名称合法标识、清单、`descriptor.abi`、ID、`kind` 和对应 vtable 的 `abi`，不再按固定三种模块硬编码分支；`load_direct`、`load_vless`、`load_hy2` 三个便捷封装与通用 `load_stream_protocol` 底层走同一个入口。HY2 是共享运行时的例外：每节点一个线程，单线程 Tokio，使用有界队列和临时本机 TCP 管道连接模块与宿主，结束时停止并等待线程。它额外占用 socket 和内存，不代表已达到吞吐目标。

Shadowsocks AEAD 是通用加密流协议 ABI 的第 4 个动态模块（`modules/ss`，crate `rill-ss`，库名 `ss`）。模块提供 `aes-256-gcm`、`aes-128-gcm`、`chacha20-poly1305`，密钥派生用 `EVP_BytesToKey`（纯 Rust RFC 1321 MD5，无额外 crate）加 `HKDF-SHA1(salt, master_key, b"ss-subkey")`，随机 salt 由 `ring::rand` 生成；TCP 首块为 `salt + AEAD(目标头 + 明文)`，后续每块 `[len_be16 + tag][payload + tag]` 且最大 `0x3FFF` 明文，收发各自维护独立 12 字节小端递增 nonce，`open` 支持任意拆包/粘包并在认证失败时返回负错误码；UDP 包为 `salt || AEAD(nonce=0, ATYP + 目标 + 载荷)`。CLI 模式为 `ss`/`shadowsocks`（默认 `static-ss` 直接链接 `rill-ss` rlib 的 `rill_module_v3()` 静态表，与动态库共用同一份实现）和 `native-ss`（`--module-dir` 加载签名动态库）；`--server HOST:PORT`、`--cipher ...`，密码只从环境变量 `RILL_SS_PASSWORD` 读取，绝不接受命令行参数。宿主与模块锁文件只增加本地 `rill-ss`，不新增外部 crate（`ring` 与 `serde_json` 已在 `rill/Cargo.lock` 中锁定同版本）。

## 运行与验证

开发构建默认有静态对照；发行候选用 `--no-default-features`。四个模块按各自目录分发。另三个示例（凭据同 [使用说明](README.md)）：

~~~sh
./rill native-vless --module-dir modules/vless --server node.example:443
./rill native-hy2 --module-dir modules/hy2 --server node.example:443
./rill native-ss --module-dir modules/ss --server node.example:443 --cipher aes-256-gcm
~~~

在同一轮官方构建的解包目录中运行 `./rill native-direct --module-dir modules/direct`（Windows 用 `rill.exe`）。默认回环 SOCKS5；也可加 `--inbound http`。这里的目录仅指向数据包，不是任意库路径。没有更换信任根的 CLI、预设字段或运行时环境开关。

本地在 `rill/` 使用干净的 Python 3.12 环境、Rust stable，**不要配置正式签名密钥**：

```sh
python -m pip install --only-binary=:all: --no-deps --require-hashes -r tools/signing-requirements.txt
cargo test --locked --workspace
for module in direct vless hy2 ss; do cargo test --locked --manifest-path modules/$module/Cargo.toml; done
python -B -m unittest discover -s tools -p test_sign_module.py
python -B tools/check_native.py
```

最后一步还会用签名 VLESS、HY2、SS 运行真实合成对端的 TLS、WSS、QUIC、UDP 用例，并进一次 `native-ss` 的签名加载启动检查。该脚本生成一次性测试签名对，构建无公钥和仅认可本次测试公钥的调试宿主。覆盖缺少签名、伪签、清单被改、合法签名但错误的 ID/ABI/构建/平台、库文件被改或缺失等情况。恢复正确包后启动同一宿主，移除输入库，再经 SOCKS5 双向传输。测试构建不得发布。

## 信任与 ABI 边界

以 Direct 为例（其他模块同步替换文件名和清单 ID 中的 direct），包为 `direct.manifest`、`direct.sig`、`libdirect.dylib` / `libdirect.so` / `direct.dll`。清单为严格 ASCII，以下每行以 LF 结尾，包括末行；签名为对原始清单字节的 64 字节 Ed25519 签名。

```text
rill-module-v1
id=outbound.direct
abi=3
build=<64 lowercase hex>
target=<rustc host triple>
sha256=<library SHA-256, 64 lowercase hex>
```

1. 宿主编译时固定 `RILL_MODULE_PUBLIC_KEY` 和 `RILL_BUILD_ID`，缺项或格式错误拒载。Build ID 是兼容性标识而非签名：CI 将提交、构建轮次、工具链与目标、宿主与四个模块的锁文件、配置及公钥等纳入摘要。
2. 限制普通文件类型和尺寸（清单 1 KiB，库 64 MiB），先验签再读库，重建整份预期清单逐字节比较；清单 `abi` 必须为 3。只把通过验证的内存字节写入新建的私有临时目录，从绝对路径映射；不再打开原始库。Windows 限制依赖搜索至 System32。拒载发生在调用系统动态链接器之前，而非只检查导出符号。
3. 模块只导出同构建 Rust ABI 的 `rill_module_v3()`，跨库不传接收缓冲、堆对象、trait、Future 或 Tokio 运行时；参数为地址族、地址、端口、JSON 配置字节，或返回转移唯一所有权的非阻塞 socket 句柄，以及配置/会话的标量不透明句柄。宿主校验描述符与 vtable 的 `abi` 和模块类别，每次调用后立即检查边界和返回值，句柄由 RAII 持有；库由驱动持有，连接建立后数据不再经过动态符号。流协议模块的 `seal`/`open`/`seal_udp`/`open_udp` 同样只通过带容量上限的字节缓冲和标量句柄交互，不跨库传递所有权。旧 ABI 1/2 模块需随宿主重新构建和签名。

Ed25519 只证明模块来自对应签名者，不是沙箱，也不保证 Rust ABI 稳定。必须信任宿主本身、运行账户、平台动态链接环境、编译与签名链；不能防同权限进程修改宿主。不要把清单当作宿主或整个压缩包的签名。macOS hardened runtime 的平台签名和公证需另行完成；若签名会修改库字节，必须在生成模块清单之前做。

## CI 与发行前配置

- [日常验证](../.github/workflows/rill.yml)：PR、push、手动入口，三个桌面系统，临时密钥。无发布权限，不上传测试密钥或测试签名包。
- [候选签名](../.github/workflows/rill-sign.yml)：限 `xiaoyumuxi/Lumi` 受保护的 `main` 手动运行。先完成三平台测试并构建；独立 Ubuntu 作业只取本轮候选和签名工具，不执行候选程序。签名用依赖锁定 wheel 哈希。只产出候选 artifact，不直接发布 Release。失败重试要重新运行全部作业，禁止复用上一轮候选。
- 启用前，在仓库设置变量 `RILL_MODULE_PUBLIC_KEY`（32 字节原始公钥，小写 hex）。在 GitHub Environment `rill-signing` 设置同一密钥对的 `RILL_MODULE_SIGNING_SEED`（32 字节原始种子，小写 hex），仅供签名步骤。不要把它设为普通仓库变量、提交到 Git 或发到聊天中。环境必须限制受保护的 main，要求独立审核并禁止自批；对工作流、构建链和签名脚本启用强制代码审查。不要复用应用更新或平台签名密钥。
- 只发布经独立可信渠道认证的宿主和配套模块。密钥轮换需重新构建并分发宿主，旧宿主不会自动撤销旧公钥。Build ID 防混装，不防整套旧版回滚；后续由可信更新器做最低版本限制、原子切换、撤销与回滚。生产应优先采用隔离签名服务或 HSM，而非长期在线 seed。
