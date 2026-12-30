<p align="center">
  <img src="assets/lumi.png" width="96" alt="Lumi" />
</p>
<h1 align="center">Lumi</h1>
<p align="center"><em>Through the rain, into the morning light.</em></p>
<p align="center">
<a href="README.md">简体中文</a> · <strong>English</strong>
</p>

**Lumi is a cross-platform proxy client powered by the [Rill Rust core](rill/README.md) and a native Rust UI ([NSH](https://github.com/longbridge/nsh))** for macOS, Windows, and Android. Import a Clash subscription, sing-box configuration, or WireGuard profile, route traffic by rules or modes, compare latency across servers, and inspect every connection in real time.

> The current `main` branch has migrated to the Rust core (Rill) and native UI without sing-box. Public installers in GitHub Releases up to v0.0.7 are legacy builds.

## Key features

- **Protocols:** VLESS (TLS / WebSocket(WSS) / REALITY), Hysteria 2 (with Salamander obfuscation), Shadowsocks (AEAD), Trojan, VMess (AEAD), WireGuard (experimental), plus Direct and loopback SOCKS5 outbounds. Desktop supports HTTP (plain forwarding & CONNECT), SOCKS5, and Mixed local inbounds and signed dynamic modules (ABI v3).
- **Routing & networking:** Compiled rule engine with `.rrs` rule-set management, zero-restart mode switching, ordered first-match split routing (`exitRoute`), built-in DNS / FakeIP, `allow-lan`, macOS/Windows system proxy, and a privileged TUN helper (`lumi-tun-helper`, with one-click service install/uninstall on macOS).
- **Tailscale integration:** Embedded userspace Tailscale helper (`lumi-tailscale`), Tailscale-only mode without requiring a subscription (routing through the exit node per mode and rules), VPN coexistence routing, and optional official client interop.
- **Observability & management:** Live connections and traffic speeds, batch delay testing and hot node switching, connectivity checks, logs and metrics, and profile backup/restore.
- **Native cross-platform apps:** Desktop UI built with `nsh` (tray, Dock/shortcut reopen, and optional web target). Android arm64 uses the [Rill mobile core](rill/mobile/) without Go or gomobile.

## Per-protocol routing

On desktop and Android, open **Rules → Per-protocol routing**. In rule mode, all protocols use the active policy by default. Switching one to proxy-only skips all policy rules (including REJECT) for new connections using that protocol, across subscriptions. Traffic still uses the selected proxy, not a direct connection. Global/direct modes and existing connections are unchanged.

`lumi-shared` handles JSON storage, routing updates and plan compilation. Rill compiles predicates to in-memory `.rrs` before publishing a plan, without creating files per rule. Actions and first-match order belong to the plan, not the protocol drivers. Readers accept v1/v2; ordinary sets still use v2 and NETWORK/MATCH use v3. On Android, paste text, an HTTPS URL or a `base64:`-prefixed `.rrs` under Rules. Tap a set to add a RULE-SET reference before MATCH. Refresh remote sets manually. Copy a policy to set a default or bind it to the active subscription (bindings take precedence). Mobile backups include custom sets as local copies without their download URLs.

**Windows TUN installation:** Launch Lumi as a normal desktop process with the matching x64 helper and official Wintun library. One-click installation still requires Windows consent. If UAC is off or administrator elevation is set to proceed without prompting, Lumi refuses installation and does not change system policy. A running service does not by itself indicate an active tunnel. At activation the updated helper checks that a random `.test` name resolves through this tunnel using the Windows default resolver. If retries fail, it rolls back this adapter without overwriting DNS on other interfaces. Check competing tunnels and DNS policies. This does not test applications with their own encrypted DNS.

**Flow management:** Android TUN and desktop SOCKS5 rule mode share routing, tracking and UDP session management in Rill. Each ingress reuses sessions by source and original destination and supports multiple replies. Rule or node changes invalidate UDP sessions, while established TCP connections keep their original outbound. Unsupported or failed UDP proxy flows never fall back to direct. Desktop global mode still uses driver-managed UDP associations.

## Protocols and import formats

These are Rill outbounds. Desktop HTTP (plain forwarding & CONNECT), SOCKS5 and Mixed are **local inbounds**, not remote node formats.

| Outbound | TCP | UDP | Support and limits |
| --- | :---: | :---: | --- |
| VLESS | ✓ | Native transport | TLS, REALITY, WebSocket, gRPC; no UDP over WS or gRPC |
| Hysteria 2 | ✓ | ✓ | QUIC with optional Salamander obfuscation |
| Shadowsocks | ✓ | ✓ | AEAD: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305; no plugins or SS2022 |
| Trojan | ✓ | Plain TLS transport | TLS, WSS, gRPC; no UDP over WSS or gRPC |
| VMess | ✓ | Native transport | AEAD (alterId = 0), TLS, WS, gRPC; no UDP over WS or gRPC |
| WireGuard (experimental) | ✓ | ✓ | Single peer, IPv4 / IPv6, PSK, AllowedIPs, MTU (1280–9000), keepalive, in-tunnel DNS |
| Direct | ✓ | ✓ | Built-in route, not an imported node |
| SOCKS5 | ✓ | IPv4 | Loopback only. UDP requires the updated Tailscale helper, one destination per association; no fragmentation |

| Format | Entry point | Supported content |
| --- | --- | --- |
| Clash YAML (.yaml / .yml) | `proxies` | First six protocols above. Imports nodes, not groups, rules or global DNS |
| sing-box JSON (.json) | `outbounds` | VLESS, Hysteria 2, Shadowsocks, Trojan, VMess; no WireGuard endpoints |
| wg-quick (.conf) | One `[Interface]` and one `[Peer]` | Address, PrivateKey, PublicKey, Endpoint, AllowedIPs required; optional PresharedKey, DNS, MTU and PersistentKeepalive. No scripts |
| HTTPS subscription | Paste a URL in Profiles | The formats above, optionally wrapped in one layer of Base64; 1 MiB limit |

**WireGuard DNS:** Clash accepts `pre-shared-key` for PSK. Supplying `dns` enables in-tunnel destination lookups unless `remote-dns-resolve: false` is set. Explicitly enabling remote resolution requires DNS servers. wg-quick `DNS` also enables it. Use IP addresses within AllowedIPs (UDP 53). Failed queries never fall back to direct DNS. Endpoint bootstrap and non-tunneled lookups use the direct resolver. Keep profiles and backups private: they contain keys.

## Download

Choose the installer for your device from the [latest release](https://github.com/xiaoyumuxi/Lumi/releases/latest).

| Platform | Architecture | Installer |
| --- | --- | --- |
| macOS | Apple Silicon (arm64) | `.dmg` |
| Windows | x64 | `.exe` |
| Android | arm64 | `.apk` |

For a fresh install, use one of the files above. The `.update.zip` archives are for desktop updates only. You can verify your installer against `SHA256SUMS` from the same release.

## Getting started

1. **Import a profile.** Paste your subscription URL on the Profiles page, or import a Clash YAML, sing-box JSON, or WireGuard `.conf` file. You can also start in Tailscale-only mode without a subscription.
2. **Choose a server.** Activate the profile, batch-test servers on the Proxies page, then sort by latency and select a server.
3. **Connect.** On desktop, enable the system proxy or TUN (on macOS, `lumi-tun-helper` can be installed in one click from the app). On Android, approve the VPN permission prompt when you first connect.

To check which route a request took, open Connections and inspect its proxy chain. If a site fails to load, test the destination under Connectivity, then check the routing rules and logs.

**Automatic network diagnostics.** The macOS, Windows and Android home screens distinguish a slow local network from a slow or unavailable VPN route. Android also updates the existing VPN notification. First-response times include connection setup and TLS, unlike the warmed-up latency in the server list. If both paths fail without a definite offline signal, Lumi does not assign blame.

Sustained TCP problems trigger paired HTTPS HEAD checks to fixed Apple and Cloudflare endpoints, directly and through the selected server. Direct checks expose the local public IP to those services. Lumi never replays browsing destinations, switches servers or reroutes user traffic for diagnostics. Checks stop when idle and are skipped in direct-only mode, on a Tailscale-only route or without a direct driver.

## Repository layout

| Path | Purpose |
| --- | --- |
| [ui/](ui/) | Native Rust UI and desktop shell built on `longbridge/nsh` (supports `--target web`) |
| [rill/](rill/) | Rill Rust proxy core, protocols, rule engine, DNS/FakeIP, and connection tracking |
| [rill/src/flow.rs](rill/src/flow.rs) | `FlowManager`: TCP/UDP routing, connection tracking, traffic accounting and UDP session reuse and cleanup |
| [rill/shared/](rill/shared/) | `lumi-shared`: configuration validation, subscriptions, node conversion and routing configuration for desktop and Android |
| [rill/lumi/](rill/lumi/) | Desktop adapter (`lumi-core`): workers, HTTP API, persistence and OS integration |
| [rill/tun-helper/](rill/tun-helper/) | Privileged desktop TUN helper (`lumi-tun-helper`): macOS `utun` and Windows Wintun (IPv4 FakeIP and embedded Tailscale device routes) |
| [rill/modules/](rill/modules/) | Signed dynamic outbound modules (`direct` / `vless` / `hy2` / `ss`) |
| [rill/mobile/](rill/mobile/) | Android arm64 Rust VPN adapter: connects the `VpnService` TUN file descriptor to Rill’s Flow layer |
| [tailscale-helper/](tailscale-helper/) | Embedded userspace Tailscale helper (`lumi-tailscale`, Go `tsnet`) |
| [android/](android/) | Android app shell and packaging scripts |
| [packaging/](packaging/) | Native desktop packaging scripts, launcher, delta, and mirror tooling |

## Development and build

### Prerequisites

- Stable Rust toolchain
- [longbridge/nsh v0.11.0](https://github.com/longbridge/nsh/releases/tag/v0.11.0) (the native UI toolkit, not the shell; verify the archive against the upstream checksum, add `nsh/bin` to `PATH`, and confirm with `nsh --version`)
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
