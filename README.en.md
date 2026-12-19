<p align="center">
  <img src="assets/lumi.png" width="96" alt="Lumi" />
</p>
<h1 align="center">Lumi</h1>
<p align="center"><em>Through the rain, into the morning light.</em></p>
<p align="center">
<a href="README.md">简体中文</a> · <strong>English</strong>
</p>

**Lumi is a cross-platform proxy client powered by the [Rill Rust core](rill/README.md) and a native Rust UI ([NSH](https://github.com/longbridge/nsh))** for macOS, Windows, and Android. Import a Clash subscription, sing-box configuration, or server URI, route traffic by rules or modes, compare latency across servers, and inspect every connection in real time.

> The current `main` branch has migrated to the Rust core (Rill) and native UI without sing-box. Public installers in GitHub Releases up to v0.0.7 are legacy builds.

## Key features

- **Protocols:** VLESS (TLS / WebSocket(WSS) / REALITY), Hysteria 2 (with Salamander obfuscation), Shadowsocks (AEAD), Trojan, VMess (AEAD), plus Direct and loopback SOCKS5 outbounds. Desktop supports HTTP CONNECT, SOCKS5, and Mixed local inbounds and signed dynamic modules (ABI v3).
- **Routing & networking:** Compiled rule engine with `.rrs` rule-set management, zero-restart mode switching, ordered first-match split routing (`exitRoute`), built-in DNS / FakeIP, `allow-lan`, macOS/Windows system proxy, and a privileged TUN helper (`lumi-tun-helper`, with one-click service install/uninstall on macOS).
- **Tailscale integration:** Embedded userspace Tailscale helper (`lumi-tailscale`), Tailscale-only mode without requiring a subscription (routing through the exit node per mode and rules), VPN coexistence routing, and optional official client interop.
- **Observability & management:** Live connections and traffic speeds, batch delay testing and hot node switching, connectivity checks, logs and metrics, and profile backup/restore.
- **Native cross-platform apps:** Desktop UI built with `nsh` (tray, Dock/shortcut reopen, and optional web target). Android arm64 uses the [Rill mobile core](rill/mobile/) without Go or gomobile.

## Download

Choose the installer for your device from the [latest release](https://github.com/xiaoyumuxi/Lumi/releases/latest).

| Platform | Architecture | Installer |
| --- | --- | --- |
| macOS | Apple Silicon (arm64) | `.dmg` |
| Windows | x64 | `.exe` |
| Android | arm64 | `.apk` |

For a fresh install, use one of the files above. The `.update.zip` archives are for desktop updates only. You can verify your installer against `SHA256SUMS` from the same release.

## Getting started

1. **Import a profile.** Paste your subscription URL or server URI on the Profiles page, or import a Clash YAML, sing-box JSON, or `.bpf` file. You can also start in Tailscale-only mode without a subscription.
2. **Choose a server.** Activate the profile, batch-test servers on the Proxies page, then sort by latency and select a server.
3. **Connect.** On desktop, enable the system proxy or TUN (on macOS, `lumi-tun-helper` can be installed in one click from the app). On Android, approve the VPN permission prompt when you first connect.

To check which route a request took, open Connections and inspect its proxy chain. If a site fails to load, test the destination under Connectivity, then check the routing rules and logs.

## Repository layout

| Path | Purpose |
| --- | --- |
| [ui/](ui/) | Native Rust UI and desktop shell built on `longbridge/nsh` (supports `--target web`) |
| [rill/](rill/) | Rill Rust proxy core, protocols, rule engine, DNS/FakeIP, and connection tracking |
| [rill/lumi/](rill/lumi/) | Desktop daemon (`lumi-core`) managing profiles, subscriptions, workers, API, and OS integration |
| [rill/tun-helper/](rill/tun-helper/) | Privileged desktop TUN helper (`lumi-tun-helper`, including macOS `utun` data plane) |
| [rill/modules/](rill/modules/) | Signed dynamic outbound modules (`direct` / `vless` / `hy2` / `ss`) |
| [rill/mobile/](rill/mobile/) | Android arm64 static Rust VPN core |
| [tailscale-helper/](tailscale-helper/) | Embedded userspace Tailscale helper (`lumi-tailscale`, Go `tsnet`) |
| [android/](android/) | Android app shell and packaging scripts |
| [packaging/](packaging/) | Native desktop packaging scripts, launcher, delta, and mirror tooling |

## Development and build

### Prerequisites

- Stable Rust toolchain
- [longbridge/nsh v0.10.0](https://github.com/longbridge/nsh/releases/tag/v0.10.0) (the native UI toolkit, not the shell; verify the archive against the upstream checksum, add `nsh/bin` to `PATH`, and confirm with `nsh --version`)
- Go (for building `tailscale-helper`, version pinned in [tailscale-helper/go.mod](tailscale-helper/go.mod))
- Python 3 (for release/delta test scripts)

### Run desktop dev

Run `./start.sh` on macOS (pass `--web` for web preview) or `.\start.ps1` in Windows PowerShell (pass `-Web` for web preview). The launcher builds and runs `lumi-core` and `rill`. Development data defaults to `.lumi-rust-dev/`, with API on `127.0.0.1:9091` and IPC on `127.0.0.1:9092`.

### Check, test, and package

```sh
# Checks and unit tests
nsh check .
cargo test --locked --manifest-path ui/Cargo.toml --lib
cargo test --locked --manifest-path rill/Cargo.toml -p lumi-core
cargo test --locked --manifest-path rill/Cargo.toml --workspace

# Release UI build
nsh build . --release

# Desktop test installers
bash packaging/build-macos.sh --mode test        # macOS arm64 (.dmg)
./packaging/build-windows.ps1 -Mode test         # Windows x64 (.exe)
```

For Android arm64 builds, see [rill/README.md](rill/README.md) and [android/build-rust.sh](android/build-rust.sh). Headless UI tests do not cover OS permissions or live network behavior.

## Publishing a release

Update the [changelog](CHANGELOG.md) with the release date, features, fixes, and upgrade notes. Tag only reviewed commits. Supply Chinese release notes to the Release Lumi workflow or use an annotated tag instead of an automatically generated comparison link.

After delta generation and mirroring, verify the version, notes, installers, and checksums on both the source and public download pages. The mirror appends notes from the verified latest.json to the default instructions, preserving custom descriptions. Exclude internal links and unreleased material from the changelog. See [CI](.github/workflows/ci.yml), [desktop release](.github/workflows/release.yml), [Android build](.github/workflows/android.yml), [delta workflow](.github/workflows/delta.yml), and the [release guide](packaging/RELEASES.md) for details.

## Before contributing

Use synthetic test data. Keep real subscriptions, user profiles, keys, logs, runtime state, Taildrop files, and build artifacts out of Git. This repository ignores files by default, so check the [allowlist](.gitignore) when adding source files. Ignore rules do not protect tracked files. Review `git ls-files`, `git diff --cached`, and outgoing commits before pushing.
