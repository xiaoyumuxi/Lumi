# 官方动态模块 · Direct TCP/UDP ABI v2

`rill-core` 不链接加载器。宿主通过 `native-direct` 选择已注册的适配器，只接受固定名字的 Direct TCP/UDP 模块。模块独立 Cargo workspace、独立锁文件；移走 `modules/` 后，`cargo test --locked -p rill-core` 和 `cargo build --locked -p rill --no-default-features` 仍可运行。裸核心没有网络能力；这个网络宿主仍有静态入站、VLESS、HY2。默认开发构建保留静态 `direct` 作为 TCP/UDP 对照，官方候选构建关闭它。动态模式出错不会改走静态协议。

## 运行与验证

在同一轮官方构建的解包目录中运行 `./rill native-direct --module-dir modules/direct`（Windows 用 `rill.exe`）。默认回环 SOCKS5；也可加 `--inbound http`。这里的目录仅指向数据包，不是任意库路径。没有更换信任根的 CLI、预设字段或运行时环境开关。

本地在 `rill/` 使用干净的 Python 3.12 环境、Rust stable，**不要配置正式签名密钥**：

```sh
python -m pip install --only-binary=:all: --no-deps --require-hashes -r tools/signing-requirements.txt
cargo test --locked --workspace
cargo test --locked --manifest-path modules/direct/Cargo.toml
python -B -m unittest discover -s tools -p test_sign_module.py
python -B tools/check_native.py
```

最后一步生成一次性测试签名对，构建无公钥和仅认可本次测试公钥的调试宿主。覆盖缺少签名、伪签、清单被改、合法签名但错误的 ID/ABI/构建/平台、库文件被改或缺失等情况。恢复正确包后启动同一宿主，移除输入库，再经 SOCKS5 双向传输。测试构建不得发布。

## 信任与 ABI 边界

包为 `direct.manifest`、`direct.sig`、`libdirect.dylib` / `libdirect.so` / `direct.dll`。清单为严格 ASCII，以下每行以 LF 结尾，包括末行；签名为对原始清单字节的 64 字节 Ed25519 签名。

```text
rill-module-v1
id=outbound.direct
abi=2
build=<64 lowercase hex>
target=<rustc host triple>
sha256=<library SHA-256, 64 lowercase hex>
```

1. 宿主编译时固定 `RILL_MODULE_PUBLIC_KEY` 和 `RILL_BUILD_ID`，缺项或格式错误拒载。Build ID 是兼容性标识而非签名：CI 将提交、构建轮次、工具链与目标、两个锁文件、配置及公钥等纳入摘要。
2. 限制普通文件类型和尺寸（清单 1 KiB，库 64 MiB），先验签再读库，重建整份预期清单逐字节比较。只把通过验证的内存字节写入新建的私有临时目录，从绝对路径映射；不再打开原始库。Windows 限制依赖搜索至 System32。拒载发生在调用系统动态链接器之前，而非只检查导出符号。
3. 两个必需入口 `rill_direct_connect_v2` 和 `rill_direct_udp_v2` 用同构建 Rust ABI，参数为地址族、地址高低位、端口和 scope ID，返回负值或转移唯一所有权的非阻塞 socket。宿主等待可写并检查连接错误。跨库不传接收缓冲、堆对象、trait、Future 或 Tokio 运行时。库由驱动持有，连接建立后数据不再经过动态符号。UDP 每目标连接一个 socket，宿主负责收发和超时；不支持后台任务或运行中热卸载。旧 ABI 1 模块需随宿主重新构建和签名。

Ed25519 只证明模块来自对应签名者，不是沙箱，也不保证 Rust ABI 稳定。必须信任宿主本身、运行账户、平台动态链接环境、编译与签名链；不能防同权限进程修改宿主。不要把清单当作宿主或整个压缩包的签名。macOS hardened runtime 的平台签名和公证需另行完成；若签名会修改库字节，必须在生成模块清单之前做。

## CI 与发行前配置

- [日常验证](../.github/workflows/rill.yml)：PR、push、手动入口，三个桌面系统，临时密钥。无发布权限，不上传测试密钥或测试签名包。
- [候选签名](../.github/workflows/rill-sign.yml)：限 `xiaoyumuxi/Lumi` 受保护的 `main` 手动运行。先完成三平台测试并构建；独立 Ubuntu 作业只取本轮候选和签名工具，不执行候选程序。签名用依赖锁定 wheel 哈希。只产出候选 artifact，不直接发布 Release。失败重试要重新运行全部作业，禁止复用上一轮候选。
- 启用前，在仓库设置变量 `RILL_MODULE_PUBLIC_KEY`（32 字节原始公钥，小写 hex）。在 GitHub Environment `rill-signing` 设置同一密钥对的 `RILL_MODULE_SIGNING_SEED`（32 字节原始种子，小写 hex），仅供签名步骤。不要把它设为普通仓库变量、提交到 Git 或发到聊天中。环境必须限制受保护的 main，要求独立审核并禁止自批；对工作流、构建链和签名脚本启用强制代码审查。不要复用应用更新或平台签名密钥。
- 只发布经独立可信渠道认证的宿主和配套模块。密钥轮换需重新构建并分发宿主，旧宿主不会自动撤销旧公钥。Build ID 防混装，不防整套旧版回滚；后续由可信更新器做最低版本限制、原子切换、撤销与回滚。生产应优先采用隔离签名服务或 HSM，而非长期在线 seed。
