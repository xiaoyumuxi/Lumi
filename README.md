<img src="assets/lumi.png" width="92" alt="Lumi icon" />

# Lumi

穿过雨幕，遇见晨光。

[Rill 自研内核计划](rill/ROADMAP.md) 记录了用 Rust 内核替换 sing-box 的路线和性能验收标准。Rill 尚未发布。

Lumi 由 NSH/TSX 界面和 Go 编写的 `nexa-core` 组成。以下命令以本目录为仓库根目录。**Release 只分发核心程序，不是可直接安装的桌面应用。**

## 本地开发

安装 Go（`core/go.mod` 要求 1.26.0 或更高）和 [longbridge/nsh v0.9.0](https://github.com/longbridge/nsh/releases/tag/v0.9.0)。这里的 `nsh` 是原生 UI 工具链，不是同名 shell。CI 使用下列官方预编译包：

| 平台 | 下载 | 校验命令（在下载目录执行） |
| --- | --- | --- |
| macOS Apple Silicon | [nsh-macos-arm64.tar.gz](https://github.com/longbridge/nsh/releases/download/v0.9.0/nsh-macos-arm64.tar.gz) | `shasum -a 256 nsh-macos-arm64.tar.gz` |
| Windows x64 | [nsh-windows-x86_64.zip](https://github.com/longbridge/nsh/releases/download/v0.9.0/nsh-windows-x86_64.zip) | `Get-FileHash .\nsh-windows-x86_64.zip -Algorithm SHA256` |

对照上游同名 `.sha256` 或 [工作流](.github/workflows/ci.yml) 中的平台摘要。校验一致后，在空目录用 `tar -xzf nsh-macos-arm64.tar.gz` 或 PowerShell 的 `Expand-Archive .\nsh-windows-x86_64.zip -DestinationPath .` 解压。保留整个 `nsh` 目录，把其中的 `bin` 加到 PATH，不要单独移动可执行文件。用 `nsh --version` 确认版本。

在项目根目录运行 `nsh check .`、`nsh test .`、`nsh build . --release`，分别检查类型、运行无头界面测试和编译 UI。首次检查可能下载 TypeScript 工具。Go 测试和编译参数见工作流的 `Test and build core`，须从 `core` 目录执行。

开发启动入口：macOS `./start.sh`，Windows PowerShell ` .\start.ps1`。脚本在缺少核心时尝试编译，否则复用已有二进制；修改 Go 代码后需重新构建。默认 API 为 `127.0.0.1:9091`，IPC 为 `127.0.0.1:9092`，开发数据保存在 `.nexa-dev/`。启动前请确认本机端口未被其他服务占用。

## GitHub Actions 与发布范围

- 分支 push、PR、手动运行：在 macOS ARM64 和 Windows x64 上分别检查、测试和构建 UI 与 Go 核心，不上传构建产物。无头测试不等同于真实桌面交互、网络功能或系统权限验证。
- 仅推送 `v主版本.次版本.修订号` 形式的数字标签（如 `v0.1.0`）触发发布。手动选择标签不会发布。两个平台均成功后，独立任务使用 `GITHUB_TOKEN` 创建正式 Release；仅此任务请求 `contents: write`。仓库策略须允许此权限。请限制发布标签的创建权限，且只为已审核的提交打标签。
- 自定义附件为 `nexa-core-macos-arm64.tar.gz`、`nexa-core-windows-x64.tar.gz` 和 `SHA256SUMS`。每个归档只有对应的 `nexa-core` 或 `nexa-core.exe`。下载后先比对 SHA-256，再解压。UI 编译结果不分发；尚未验证原生打包与核心随应用启动的集成，不提供 `.app`、DMG、MSI、代码签名或公证。
- 可在根目录执行 `actionlint .github/workflows/ci.yml` 静态检查。实际双平台运行结果以 Actions 为准。

## 提交前的隐私检查

`.gitignore` 默认忽略未列出的文件，仅放行项目源码、必要的构建元数据、脚本和文档。新增源码时检查是否需要更新规则。不要提交用户配置、订阅、状态、日志、密钥、Taildrop 文件或本地构建目录。测试只使用合成数据，不要把私有内容写进源码或测试输出。

忽略规则不影响已跟踪文件，也不能阻止强制添加。首次推送和打标签前检查 `git ls-files`、`git diff --cached` 以及待推送历史。GitHub 会自动提供标签对应的源码归档，附件白名单不能保护已提交的私有内容。
