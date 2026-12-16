<p align="center">
  <img src="assets/lumi.png" width="96" alt="Lumi" />
</p>
<h1 align="center">Lumi</h1>
<p align="center"><em>Through the rain, into the morning light.</em></p>
<p align="center">
<a href="README.md">简体中文</a> · <strong>English</strong>
</p>

**Lumi is a cross-platform proxy client built on sing-box** for macOS, Windows, and Android. Import a Clash subscription or a sing-box configuration, compare latency across servers, switch proxies, and see where each connection goes.

## Download

Choose the installer for your device from the [latest release](https://github.com/xiaoyumuxi/Lumi/releases/latest).

| Platform | Architecture | Installer |
| --- | --- | --- |
| macOS | Apple Silicon (arm64) | `.dmg` |
| Windows | x64 | `.exe` |
| Android | arm64 | `.apk` |

For a fresh install, use one of the files above. The `.update.zip` archives are for desktop updates only. You can verify your installer against `SHA256SUMS` from the same release.

## Getting started

1. **Import a profile.** Paste your subscription URL or server URI on the Profiles page, or import a Clash YAML, sing-box JSON, or `.bpf` file.
2. **Choose a server.** Activate the profile, test all servers on the Proxies page, then sort by latency and select a server.
3. **Connect.** On desktop, enable the system proxy or TUN from the dashboard. On Android, approve the VPN permission prompt when you first connect.

To check which route a request took, open Connections and inspect its proxy chain. If a site fails to load, test the destination under Connectivity, then check the routing rules and logs.

## Publishing a release

Update the [changelog](CHANGELOG.md) with the release date, features, fixes, and upgrade notes. Tag only reviewed commits. Supply Chinese release notes to the Release Lumi workflow or use an annotated tag instead of an automatically generated comparison link.

After delta generation and mirroring, verify the version, notes, installers, and checksums on both the source and public download pages. Add Chinese notes to the mirror separately, retaining verification instructions and excluding internal links and unreleased material.

## Desktop development

Lumi uses NSH and TSX for the interface and Go for its networking core, [`nexa-core`](core/). Run the following commands from the repository root.

Install Go 1.26.0 or later, Python 3, and [longbridge/nsh v0.9.0](https://github.com/longbridge/nsh/releases/tag/v0.9.0). NSH here is the native UI toolkit, not the shell. Verify the archive against the upstream checksum, keep the extracted directory intact, add `nsh/bin` to your `PATH`, and run `nsh --version` to confirm.

**Run** `./start.sh` on macOS or `.\start.ps1` in Windows PowerShell. Development data defaults to `.nexa-dev/`. The API and IPC listen on `127.0.0.1:9091` and `127.0.0.1:9092`, respectively.

**Check, test, and build** (on Windows, replace `python3` with `py -3` if needed):

```sh
nsh check .
nsh test .
nsh build . --release
python3 -B packaging/build_core.py --test
```

The last command tests the core before compiling it. Headless UI tests do not cover OS permissions or live network behavior. See [CI](.github/workflows/ci.yml), the [release workflow](.github/workflows/release.yml), and the [release guide](packaging/RELEASES.md) for packaging details.

## Before contributing

Use synthetic test data. Keep real subscriptions, user profiles, keys, logs, runtime state, Taildrop files, and build artifacts out of Git. This repository ignores files by default, so check the [allowlist](.gitignore) when adding source files. Ignore rules do not protect tracked files. Review `git ls-files`, `git diff --cached`, and outgoing commits before pushing.
