<p align="center">
  <img src="assets/lumi.png" width="96" alt="Lumi" />
</p>
<h1 align="center">Lumi</h1>
<p align="center"><em>穿过雨幕，遇见晨光。</em></p>
<p align="center">
  <strong>简体中文</strong> · <a href="README.en.md">English</a>
</p>

**Lumi 是一款基于 sing-box 的跨平台代理客户端**，支持 macOS、Windows 和 Android。你可以导入 Clash 订阅或 sing-box 配置，比较节点延迟，切换代理，并查看每条连接的去向。

> 以下为历史发行版说明。开发版已迁移至 [Rust 内核](rill/README.md)，暂不包含旧版全部功能。

## 下载安装

前往 [GitHub Releases](https://github.com/xiaoyumuxi/Lumi/releases/latest)，按设备选择安装包：

| 平台 | 架构 | 安装包 |
| --- | --- | --- |
| macOS | Apple Silicon (arm64) | `.dmg` |
| Windows | x64 | `.exe` |
| Android | arm64 | `.apk` |

首次安装请选择上表中的文件，`.update.zip` 仅用于桌面端更新。下载后可对照同一版本的 `SHA256SUMS` 校验安装包。

## 第一次使用

1. **导入配置**：准备好自己的订阅链接、节点 URI 或配置文件。在配置页粘贴链接，或导入 Clash YAML、sing-box JSON 或 `.bpf` 文件。
2. **选择节点**：启用配置后，在代理页点击「全部测速」，按延迟排序并选择节点。
3. **开启代理**：桌面端可在仪表盘开启系统代理或 TUN；Android 首次连接时按系统提示授权 VPN。

想确认流量走了哪条线路？打开「连接」查看实时请求和代理链。如果网站打不开，可以先用连通性测试检查目标地址，再结合规则和日志排查。

## 版本发布

发版前更新[更新日志](CHANGELOG.md)，将「未发布」改为发布日期，注明新功能、修复和升级注意事项。只为审核过的提交打标签。通过 Release Lumi 工作流传入中文说明或使用附注标签，不要用自动生成的提交对比链接代替更新日志。

增量任务和镜像同步完成后，核对源仓库与公开下载页的版本、正文、安装包和校验文件。单独补写镜像的中文说明，保留校验指引，不要复制内部链接或未发布内容。

## 桌面端开发

当前开发分支使用 [Rill Rust 核心](rill/README.md) 和 [Rust 原生界面](ui/)，不同于下方介绍的已发布旧版本。

安装 Rust stable、Python 3 和 [longbridge/nsh v0.10.0](https://github.com/longbridge/nsh/releases/tag/v0.10.0)。这里的 NSH 是原生 UI 工具链，不是同名 Shell。对照上游校验值验证下载包，解压后保留完整目录，将 `nsh/bin` 加入 `PATH`，用 `nsh --version` 确认版本。

**启动**：macOS 运行 `./start.sh`，Windows PowerShell 运行 `.\start.ps1`。开发数据默认保存在 `.lumi-rust-dev/`，API 和 IPC 分别使用 `127.0.0.1:9091` 和 `127.0.0.1:9092`。

**检查与构建**（Windows 上可将 `python3` 换成 `py -3`）：

```sh
nsh check .
cargo test --locked --manifest-path ui/Cargo.toml
nsh build . --release
cargo test --locked --manifest-path rill/Cargo.toml --workspace
```

界面无头测试不覆盖系统权限和实际网络行为。打包与发布细节见 [CI](.github/workflows/ci.yml)、[发布工作流](.github/workflows/release.yml) 和 [发布说明](packaging/RELEASES.md)。

## 提交前检查

测试请使用合成数据。不要提交真实订阅、用户配置、密钥、日志、运行状态、Taildrop 文件或构建产物。仓库默认忽略未列入白名单的文件，新增源码时请检查 [忽略规则](.gitignore)。忽略规则对已跟踪的文件无效，推送前请检查 `git ls-files`、`git diff --cached` 和待推送的提交历史。
