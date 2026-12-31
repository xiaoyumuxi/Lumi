# Lumi 正式版增量与公开镜像

## 桌面 CI（从仓库根目录运行）

macOS arm64 和 Windows x64 原生 runner 均安装 stable Rust（含 Cargo）、Python 3.12、校验过的 longbridge/nsh 0.11.0。macOS 需要 Xcode；Windows 需要 MSVC、Windows SDK 和 Inno Setup 6。根 `nsh.json` 应含 `"rust": "ui", "root": "App"`，入口在 `ui/src/lib.rs`。不要用预编译 TSX runner，也不要检查 `bundle.nshc`。

用以下步骤替换旧 UI/Go 构建与安装包步骤（每条失败即停止）：

```sh
nsh --version
cargo test --locked --manifest-path ui/Cargo.toml
cargo test --locked --manifest-path rill/Cargo.toml -p lumi-core -p rill
cargo test --locked --manifest-path packaging/launcher/Cargo.toml
python -B -m unittest discover -s packaging -p test_desktop.py
python -B packaging/test_installers.py
```

最后一条已调用完整桌面构建、解包校验、隔离的 daemon/worker 烟测。上传 `packaging/out/*.dmg` 或 `packaging/out/*.exe` 及 `packaging/out/*.update.zip`。仅测试不留产物时，最后一条换为 `python -B packaging/desktop.py --test`。正式签名 ZIP 在配置 `desktop.py --help` 列出的凭证后单独执行 `python -B packaging/desktop.py --release`。测试安装包不是签名发布包。保留独立的增量、签名和校验流程；Linux x64 Python 3.12 上运行 `python -m pip install --require-hashes -r packaging/delta-requirements.txt` 和 `python -B -m unittest discover -s packaging -p test_release.py`。

启动器仅使用同包 `lumi-core daemon` 和 `rill`。数据位于 `~/Library/Application Support/Lumi-Rill` 或 `%APPDATA%\Lumi-Rill`，不读取或迁移旧 `Lumi` 数据。旧版 Windows 自更新程序要求旧内核文件名，切换首版应使用完整安装包，不投放旧客户端自动更新。

## NSH 0.11.0 桌面清单（从 v0.1.0 起）

- `nsh.json` 保留 `id: io.github.xiaoyumuxi.lumi`，设置 `version: 0.1.0`、`updater.github: xiaoyumuxi/Lumi-release`、`updater.publicKey`（独立 `nsh keygen` 生成的 `.pub` 单行内容）。不要同时设 `url`。源仓只在清单签名步骤传入 Actions secret `NSH_UPDATER_KEY`（对应 `.secret` 文本），不复用 `LUMI_UPDATE_KEY`。镜像仓设置 Actions variable `NSH_UPDATER_PUBLIC_KEY` 为相同公钥，同步下述三个模板文件；不向镜像提供私钥。验签需 OpenSSL 3，macOS 测试时将其 bin 目录放在系统 LibreSSL 前。
- 唯一浮动入口 `https://github.com/xiaoyumuxi/Lumi-release/releases/latest/download/latest.json`，旁置 `latest.json.sig`。清单内容全部使用 `https://github.com/xiaoyumuxi/Lumi-release/releases/download/vX.Y.Z/`。不要改写签名后的 JSON。两个 `.update.zip` 保持原样，另从它们生成 `Lumi-X.Y.Z-macos-aarch64.tar.gz`（`Lumi.app/Contents/...`）和 `Lumi-X.Y.Z-windows-x86_64.zip`（`Lumi/...`）。禁止拿加 sidecar 前的 UI 包替代。发布前检查内置 `nsh/assets/nsh-updater.json`、完整应用结构、签名、目标版本和每个 URL、长度、摘要；草稿附件同本地逐一核对。三行安装包校验和、旧签名清单、Android BSDIFF 不变。
- Windows `.update.zip` 从安装根开始，不带外层目录；NSH ZIP 只加一层 `Lumi/`。该目录下直接放启动器 `Lumi.exe`、NSH runner `Lumi-ui.exe`、`nsh/app.json`、`nsh/assets/nsh-updater.json` 和 `lumi-core.exe`、`rill.exe`、`lumi-tailscale.exe`、`lumi-tun-helper.exe`。拒绝旧 `ui/` 子树、重复套层、混装或缺件，不在发布阶段重命名旧包。
- 历史安装包仍按原合约读取。v0.0.7 使用 `nexa-core` + TSX，无 NSH 基线；切换至 v0.1.0 时桌面仅发全量。此后取最高较低稳定版的已签名原生归档，验证签名、附件元数据和下载摘要后，仅对布局兼容的平台传 `--previous`。完整旧 `ui/` 布局不作为新 Windows 差分基线，其他平台独立处理。CLI 只保留不超过全量 90% 的 `.from-X.Y.Z.patch`；基线校验失败则停止。镜像验签后按原字节复制，不执行附件。
- Windows 从含本次修复的版本开始支持应用内更新；旧版仅检查清单，需退出后用完整安装包过渡一次。启动自动检查和自动下载授权分开保存，后者默认关闭。UI 仅用 `ui/src/updates/windows_package.rs` 列出的发行文件重建 NSH 基线，排除 Inno 卸载器和用户文件。无匹配补丁、基线不符或补丁失败时回退签名清单指定的全量 ZIP。应用退出前不会替换运行文件。
- 启动器等待 UI 和内核正常退出，再用编译时绑定的源和公钥重新验签、校验版本与摘要。NSH 0.11.0 的 Windows 原位安装会移除非安装器附加文件，默认重启目标又是 UI，因此仅在隔离目录执行 `stage/finish`，再按受管文件列表替换，重命名失败逆序回滚。新增或删除发行文件时必须同步核对布局，旧版无法识别的新布局需手动安装。仅「更新并重启」启动新的 `Lumi.exe`，退出时安装不自动拉起。断电或强制终止不是可回滚的文件操作失败，必要时使用完整安装包修复。
- Windows 托管 CI 先验证同版 NSH 全量替换和占用回滚，再用本分支代码构建低版本测试客户端（不是旧发行版）。仅在临时目录使用一次性密钥、离线文件传输和退出/重启操作驱动，目标为当前打包产物副本（仅替换更新配置的测试公钥）。检查 CLI 生成的签名补丁、关闭窗口驻留、托盘退出路径、重启后进程树及受管文件摘要。该测试不覆盖线上网络或人工点击托盘菜单。测试副本不得分发。
- 发布前仍须验证 Windows 真实跨版本升级、失败回滚、托盘退出与重启后的进程树，以及 macOS 重启经过 launcher。`release.yml` 目前使用 test 模式；清单签名不等于 Developer ID、公证或 Authenticode。未完成验证前不要触发发布。
- Windows 未签名构建（未在编译期设置 `LUMI_WIN_THUMBPRINT`）的 TUN 一键安装只跳过发布者签名校验，保留路径、SID、会话、目录 ACL 和文件 SHA-256 校验，并在界面标出「未签名构建」；配置发布证书并切回 `-Mode release` 后恢复签名校验。

## 启用（需两仓库维护者分别审核，本文不执行任何发布操作）

1. 把源仓的打包脚本、依赖锁、工作流一起合入 `xiaoyumuxi/Lumi` 的受保护 `main`。保护 `v*` 标签；只让受信维护者发布，限制工作流改动。两仓启用 Actions，允许指定发布 job 的 `contents: write`，不要给构建或 PR 写权限。发布后追加附件要求 release 可变；若组织强制 immutable，不要绕过，保持全量，改为另行审核的 draft 阶段生成方案。桌面 Cargo 缓存仅用于源仓 main push，按系统、架构、工具链和各 crate 的 Cargo.lock 分隔，不向发布 job 传缓存。
2. **镜像要在目标仓运行**：将本目录 `mirror.yml` 复制到 `xiaoyumuxi/Lumi-release` 的 `.github/workflows/mirror.yml`，将本目录 `mirror.py`、`release_assets.py` 复制到该仓 `packaging/`，审查后一起合入受保护的 `main`。后续更新也需审核同步，不从源 release、tag 或 main 动态加载代码。源仓必须对镜像可读（当前公开）；附件和正文只由镜像仓自己的 `GITHUB_TOKEN` 写入。可选即时同步：在源仓 Actions secrets 配置 `LUMI_MIRROR_DISPATCH`，使用仅选中 `xiaoyumuxi/Lumi-release` 的 fine-grained token，授予 Actions: Read and write，不授予 Contents 写权限。此权限可管理目标仓 Actions，不限于单个工作流，请限制源仓发布权限并定期轮换。正式版发布后立即按 tag 触发目标仓 `main` 上的 `mirror.yml`，增量完成后再触发一次。触发成功不代表镜像完成，需检查目标仓运行结果。未配置时仅保留定时和手动同步。部署模板会启用每小时第 17 分钟的同步，公开仓长期无活动时需检查 GitHub 是否暂停定时任务。
3. 首次安装用目标仓 **Pull verified Lumi releases** 在 `main` 按 tag 从旧到新补齐历史，先 `v0.0.1`；客户端也会查询旧版公开附件的 digest。定时任务反复核对最高正式版（包括晚到补丁），如有补丁会先同步对应的直接基线，再同步最新版本；手动入口只操作指定 tag。其他跳过的版本、历史补丁用该入口按 tag 补跑。旧版回填不会抢占已发布的更高版本。原有 `python3 packaging/mirror.py vX.Y.Z` 入口保留，运行即会写镜像，正常使用目标仓工作流即可。不要在源仓配置镜像仓 Contents 写凭据。
4. 确保未来的正式版包含三端最终安装包和仅列出它们的 `SHA256SUMS`，先上传到 draft，校验后再发布。`release.yml` 会在版本 tag 推送或受信 main 手动触发时发版，勿用它做试跑。普通 `release.published` 自动触发 **Stable installer deltas**；补跑在源仓该工作流选择 `main` 并填 `vX.Y.Z`。`GITHUB_TOKEN` 创建的 release 不会可靠触发另一个 release 工作流；与历史入口一样，在受信 main 的发版 workflow 里显式依赖发布成功的 job（不要用 PR、任意 run ID 或执行 tag 代码）：

```yaml
  deltas:
    needs: publish
    permissions:
      contents: write
    uses: ./.github/workflows/delta.yml
    with:
      tag: ${{ needs.publish.outputs.tag }}
```

## 合约与故障处理

- 只认已发布、非预发布的规范 `vX.Y.Z`。分页枚举，逐平台找数值上严格小于目标的最高正式版，文件后缀只认 `macOS-arm64.dmg`、`Windows-x64.exe`、`Android-arm64.apk`。补丁针对安装包原始字节，例如 `Lumi-0.0.2-macOS-arm64.dmg.from-0.0.1.bsdiff`。无基线、任一输入超过 192 MiB 或补丁不小于全量的 90% 时该平台仅发全量。按平台串行，Linux 子进程限制 5 GiB 地址空间和 20 分钟；标准 BSDIFF40 生成后回放，比对 SHA-256 和每个字节。校验、时间或资源错误使本次任务失败，全量不动。
- 首发 `v0.0.1` 固定公开原始 SHA256SUMS 的 SHA-256，只作全量和基线。后续继续保留三行 `SHA256SUMS`；有补丁时另附 `SHA256SUMS.bsdiff`，两者都是 `sha256sum` 的小写十六进制、两个空格、精确文件名、LF。旧读取器无需识别新清单。校验 GitHub digest、大小、URL、附件状态及清单完整集合；只通过固定仓库数字资产 ID 下载，绝不执行安装包或远程补丁。校验和防传输错误，不替代平台签名或源仓信任。
- 先传补丁，最后传补丁清单。中断后重跑同一 tag；源仓重新生成并核对，镜像拒绝缺清单补丁。新镜像先 draft，读回核对后发布；已发布镜像只补缺，不删除、不覆盖。同名不同哈希、意外附件、非本工具草稿、缺 digest 等停止，人工核查来源，不能用 `--clobber` 强行通过。不要回填改变既有补丁基线的中间版本。检查镜像 tag 下完整安装器及补丁 digest 与源仓一致，分别运行 `sha256sum -c SHA256SUMS`、有补丁时 `sha256sum -c SHA256SUMS.bsdiff`。

## 本地检查（不会发版）

在 Linux x86_64 或 macOS arm64 的 Python 3.12 虚拟环境，从源仓根目录运行：

```sh
python -m pip install --only-binary=:all: --no-deps --require-hashes -r packaging/delta-requirements.txt
python -B -m unittest discover -s packaging -p 'test_release*.py'
actionlint .github/workflows/*.yml packaging/mirror.yml
```
