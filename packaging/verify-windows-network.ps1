# Isolated Windows IPv4 dataplane acceptance; no SCM, UAC or system network edits.
[CmdletBinding()]
param([switch]$WindowsDnsClient)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$oldRill = $env:LUMI_RILL_BIN
$oldFixture = $env:LUMI_UDP_FIXTURE_BIN
$oldTarget = $env:CARGO_TARGET_DIR
Push-Location $root
try {
    $env:CARGO_TARGET_DIR = Join-Path $root 'rill/target'
    $env:LUMI_RILL_BIN = Join-Path $env:CARGO_TARGET_DIR 'debug/rill.exe'
    $env:LUMI_UDP_FIXTURE_BIN = Join-Path $env:CARGO_TARGET_DIR 'debug/ts-udp-pair.exe'
    $manifest = 'rill/Cargo.toml'
    cargo build --manifest-path $manifest --locked -p rill --bin rill
    if ($LASTEXITCODE) { throw 'Rill build failed' }
    go -C tailscale-helper test -mod=readonly -tags=integration -c -o $env:LUMI_UDP_FIXTURE_BIN ./internal/server
    if ($LASTEXITCODE) { throw 'Local tsnet fixture build failed' }
    $filter = 'e2e::real_worker_'
    if ($WindowsDnsClient) {
        if ((Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses -contains '127.0.0.2') {
            throw '127.0.0.2 is already configured for DNS; omit -WindowsDnsClient'
        }
        if (Get-NetTCPConnection -State Listen -LocalPort 53 -ErrorAction SilentlyContinue | Where-Object LocalAddress -in @('127.0.0.2','0.0.0.0','::')) {
            throw 'TCP test endpoint is occupied; omit -WindowsDnsClient'
        }
        $filter = 'e2e::'
    }
    cargo test --manifest-path $manifest --locked -p lumi-tun-helper --bin lumi-tun-helper $filter -- --ignored --test-threads=1
    if ($LASTEXITCODE) { throw 'Windows dataplane acceptance failed' }
    cargo test --manifest-path $manifest --locked -p lumi-tun-helper --lib local_inventory -- --ignored --nocapture
    if ($LASTEXITCODE) { throw 'Read-only route inventory failed' }
} finally {
    $env:LUMI_RILL_BIN = $oldRill
    $env:LUMI_UDP_FIXTURE_BIN = $oldFixture
    $env:CARGO_TARGET_DIR = $oldTarget
    Pop-Location
}
