param(
    [ValidateSet('test', 'release')]
    [string]$Mode = 'test',
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $IsWindows -and $env:OS -ne 'Windows_NT') {
    throw 'build-windows.ps1 must run on Windows x64'
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = Split-Path -Parent $scriptDir
if (-not $OutDir) {
    $OutDir = Join-Path $scriptDir 'out'
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function Invoke-Checked {
    param([scriptblock]$Script, [string]$ErrorMessage)
    & $Script
    if ($LASTEXITCODE -ne 0) {
        throw $ErrorMessage
    }
}

# Official Wintun 0.14.1, Prebuilt Binaries License section 3(d). Keep the DLL byte-for-byte.
$wintunUrl = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
$wintunZipHash = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$wintunDll = 'wintun/amd64/wintun.dll'
$wintunSigner = 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45' # WireGuard LLC
$wintunHashes = @{
    $wintunDll = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
    'wintun/LICENSE.txt' = '183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2'
}

function Assert-Wintun([string]$Root) {
    foreach ($rel in $wintunHashes.Keys) {
        $path = Join-Path $Root $rel
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $wintunHashes[$rel]) {
            throw "Wintun SHA256 mismatch: $rel"
        }
    }
}

function Add-Wintun([string]$Root, [string]$Archive) {
    Invoke-WebRequest -Uri $wintunUrl -OutFile $Archive -TimeoutSec 60 -MaximumRedirection 0
    if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne $wintunZipHash) {
        throw 'Wintun ZIP SHA256 mismatch'
    }
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        New-Item -ItemType Directory -Path (Join-Path $Root 'wintun/amd64') | Out-Null
        foreach ($rel in $wintunHashes.Keys) {
            $member = if ($rel -ceq $wintunDll) { 'wintun/bin/amd64/wintun.dll' } else { $rel }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry($member), (Join-Path $Root $rel))
        }
    } finally {
        $zip.Dispose()
    }
    Assert-Wintun $Root
}

$nshVersion = (& nsh --version).Trim()
if ($LASTEXITCODE -ne 0 -or $nshVersion -notmatch '^nsh 0\.10\.\d+(\s|$)') {
    throw "Expected longbridge/nsh 0.10.x, got: $nshVersion"
}

$nshConfig = Get-Content -Raw (Join-Path $rootDir 'nsh.json') | ConvertFrom-Json
$version = $nshConfig.version.Trim()
if ($version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Invalid nsh.json version: $version"
}

$thumb = ''
$timestampUrl = ''
if ($Mode -eq 'release') {
    $thumb = ($env:LUMI_WIN_THUMBPRINT ?? '').Trim().ToUpperInvariant()
    $timestampUrl = ($env:LUMI_TIMESTAMP_URL ?? '').Trim()
    if ($thumb -notmatch '^[0-9A-F]{40}$') {
        throw 'Release requires 40-digit LUMI_WIN_THUMBPRINT'
    }
    if ($timestampUrl -notmatch '^https?://\S+$') {
        throw 'Release requires valid LUMI_TIMESTAMP_URL'
    }
    if (-not (Get-Command signtool.exe -ErrorAction SilentlyContinue)) {
        throw 'Windows SDK signtool.exe required on PATH'
    }
    if (-not (Test-Path "Cert:\CurrentUser\My\$thumb")) {
        throw "Signing certificate not found in Cert:\CurrentUser\My\$thumb"
    }
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("lumi-win-" + [System.Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null

try {
    Write-Host '==> Staging UI sources'
    $srcDir = Join-Path $work 'source'
    $fixedInputs = @(
        'nsh.json', 'theme.json',
        'assets/mark.png', 'assets/lumi.png', 'assets/lumi-mac.png', 'assets/lumi.svg',
        'ui/Cargo.toml', 'ui/Cargo.lock', 'ui/src/lib.rs',
        'rill/types/Cargo.toml', 'rill/types/src/lib.rs'
    )
    $rsFiles = Get-ChildItem -Path (Join-Path $rootDir 'ui/src') -Recurse -File -Filter '*.rs' |
        ForEach-Object { [System.IO.Path]::GetRelativePath($rootDir, $_.FullName).Replace('\', '/') }
    $allInputs = ($fixedInputs + $rsFiles) | Sort-Object -Unique
    foreach ($rel in $allInputs) {
        $source = Join-Path $rootDir $rel
        if (-not (Test-Path -PathType Leaf $source)) {
            throw "Invalid UI input: $rel"
        }
        $dest = Join-Path $srcDir $rel
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
        Copy-Item -Force $source $dest
    }
    if ($nshConfig.rust -notin @('ui', './ui', 'ui/', './ui/') -or -not ($nshConfig.root -and $nshConfig.root.Trim())) {
        throw 'Expected NSH Rust root in nsh.json with rust: ui'
    }

    Write-Host "==> Packaging UI with $nshVersion"
    $nshOut = Join-Path $work 'nsh-out'
    $prevNshRuntime = $env:NSH_RUNTIME
    Remove-Item Env:NSH_RUNTIME -ErrorAction SilentlyContinue
    Push-Location $srcDir
    try {
        Invoke-Checked { nsh package . --target windows --out $nshOut } 'nsh package failed'
    } finally {
        Pop-Location
        if ($null -ne $prevNshRuntime) {
            $env:NSH_RUNTIME = $prevNshRuntime
        }
    }

    $entries = @(Get-ChildItem -LiteralPath $nshOut -Force -Recurse)
    if ($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }) {
        throw 'Unexpected NSH reparse point'
    }
    $runners = @($entries | Where-Object { -not $_.PSIsContainer -and $_.Name -eq 'Lumi.exe' })
    if ($runners.Count -ne 1 -or $runners[0].DirectoryName -eq $nshOut) {
        throw 'Unexpected Windows NSH layout'
    }
    $appDir = Join-Path $work 'Lumi'
    $native = $runners[0].DirectoryName
    $required = @('Lumi.exe', 'Lumi-ui.exe', 'lumi-core.exe', 'rill.exe', 'lumi-tailscale.exe', 'lumi-tun-helper.exe')
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in Get-ChildItem -LiteralPath $native -Force -Recurse) {
        $rel = [IO.Path]::GetRelativePath($native, $item.FullName)
        if (-not $seen.Add($rel) -or $item.Name -match '[. ]$' -or
            $item.Name -eq 'wintun.dll' -or $rel -eq 'wintun' -or
            ($rel -in ($required + 'ui') -and $rel -ne 'Lumi.exe') -or
            $rel -match '^unins[0-9]{3}\.(exe|dat|msg)$') {
            throw "Windows payload collision: $rel"
        }
    }
    # Keep every sidecar in place; only the native runner changes name.
    [IO.File]::Move($runners[0].FullName, (Join-Path $native 'Lumi-ui.exe'))
    [IO.Directory]::Move($native, $appDir)

    Write-Host '==> Building Rust core, worker, TUN helper, and launcher (reusing target/)'
    $triple = 'x86_64-pc-windows-msvc'
    $rillTarget = if ($env:LUMI_RILL_TARGET_DIR) { $env:LUMI_RILL_TARGET_DIR } else { Join-Path $rootDir 'rill/target' }
    $launcherTarget = if ($env:LUMI_LAUNCHER_TARGET_DIR) { $env:LUMI_LAUNCHER_TARGET_DIR } else { Join-Path $scriptDir 'launcher/target' }

    Push-Location (Join-Path $rootDir 'rill')
    try {
        Invoke-Checked {
            cargo build --locked --release --target $triple --target-dir $rillTarget -p lumi-core -p rill -p lumi-tun-helper --bins
        } 'Rust core build failed'
    } finally {
        Pop-Location
    }

    # Reuse the ICO generated by NSH for the UI runner, before signing.
    $icon = Join-Path $appDir 'nsh/icon.ico'
    if (-not (Test-Path -LiteralPath $icon -PathType Leaf)) { throw 'Missing NSH icon.ico' }
    $prevIcon = $env:LUMI_WINDOWS_ICON
    Push-Location (Join-Path $scriptDir 'launcher')
    try {
        $env:LUMI_WINDOWS_ICON = $icon
        Invoke-Checked {
            cargo build --locked --release --target $triple --target-dir $launcherTarget --bin lumi-launcher
        } 'Rust launcher build failed'
    } finally {
        $env:LUMI_WINDOWS_ICON = $prevIcon
        Pop-Location
    }

    [IO.File]::Copy((Join-Path $launcherTarget "$triple/release/lumi-launcher.exe"), (Join-Path $appDir 'Lumi.exe'))
    foreach ($name in @('lumi-core.exe', 'rill.exe', 'lumi-tun-helper.exe')) {
        [IO.File]::Copy((Join-Path $rillTarget "$triple/release/$name"), (Join-Path $appDir $name))
    }

    Write-Host '==> Building Go Tailscale helper'
    $goOutDir = Join-Path $work 'go'
    New-Item -ItemType Directory -Force -Path $goOutDir | Out-Null
    $goOut = Join-Path $goOutDir 'lumi-tailscale.exe'
    $prevCgo = $env:CGO_ENABLED
    $prevGoos = $env:GOOS
    $prevGoarch = $env:GOARCH
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    Push-Location (Join-Path $rootDir 'tailscale-helper')
    try {
        Invoke-Checked { go build -trimpath -ldflags '-s -w' -o $goOut ./cmd/lumi-tailscale } 'Go tailscale-helper build failed'
    } finally {
        Pop-Location
        $env:CGO_ENABLED = $prevCgo
        $env:GOOS = $prevGoos
        $env:GOARCH = $prevGoarch
    }
    [IO.File]::Copy($goOut, (Join-Path $appDir 'lumi-tailscale.exe'))

    function Get-WindowsCodeFiles {
        param([string]$Root)
        $files = @(Get-ChildItem -LiteralPath $Root -Force -Recurse -File | Where-Object { $_.Extension -in @('.exe', '.dll') })
        foreach ($req in $required) {
            $reqPath = Join-Path $Root $req
            if (-not (Test-Path -PathType Leaf $reqPath)) {
                throw "Missing $req"
            }
        }
        foreach ($file in $files) {
            $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
            if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
                throw "Not a PE: $($file.Name)"
            }
            $peOffset = [System.BitConverter]::ToInt32($bytes, 60)
            if ($peOffset -lt 64 -or $peOffset + 6 -gt $bytes.Length -or
                $bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or
                $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0 -or
                $bytes[$peOffset + 4] -ne 0x64 -or $bytes[$peOffset + 5] -ne 0x86) {
                throw "Not x64: $($file.Name)"
            }
        }
        return $files
    }

    if ($Mode -eq 'release') {
        Write-Host '==> Signing Windows binaries'
        foreach ($file in (Get-WindowsCodeFiles -Root $appDir)) {
            Invoke-Checked {
                signtool.exe sign /s My /sha1 $thumb /fd SHA256 /tr $timestampUrl /td SHA256 $file.FullName
            } "signtool sign failed for $($file.Name)"
        }
    }

    # Stage only after signing, never send the vendor DLL to signtool sign.
    Write-Host '==> Fetching official Wintun 0.14.1 (amd64)'
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    Add-Wintun $appDir (Join-Path $work 'wintun.zip')

    Write-Host '==> Verifying packaged archive'
    $archive = Join-Path $work 'desktop.zip'
    $verifyRoot = Join-Path $work 'verify'
    [System.IO.Compression.ZipFile]::CreateFromDirectory($appDir, $archive, [System.IO.Compression.CompressionLevel]::Optimal, $true)
    [System.IO.Compression.ZipFile]::ExtractToDirectory($archive, $verifyRoot)
    $verifiedApp = Join-Path $verifyRoot 'Lumi'

    Assert-Wintun $verifiedApp
    $verifiedFiles = Get-WindowsCodeFiles -Root $verifiedApp
    foreach ($file in $verifiedFiles) {
        $rel = [IO.Path]::GetRelativePath($verifiedApp, $file.FullName).Replace('\', '/')
        $vendor = $rel -ceq $wintunDll
        if ($file.Name -eq 'wintun.dll' -and -not $vendor) { throw "Unexpected Wintun path: $rel" }
        if ($Mode -eq 'release') {
            Invoke-Checked { signtool.exe verify /pa /all /v /tw $file.FullName } "signtool verify failed for $($file.Name)"
        }
        if ($Mode -eq 'release' -or $vendor) {
            $expectedSigner = if ($vendor) { $wintunSigner } else { $thumb }
            $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
            if ($sig.Status -ne 'Valid' -or -not $sig.TimeStamperCertificate -or $sig.SignerCertificate.Thumbprint -ne $expectedSigner) {
                throw "Invalid Authenticode signature for $($file.Name)"
            }
        }
    }

    $resources = Join-Path $verifiedApp 'nsh'
    if (Test-Path (Join-Path $resources 'bundle.nshc')) {
        throw 'Unexpected TSX bundle in Rust app'
    }
    $appJsonPath = Join-Path $resources 'app.json'
    if (-not (Test-Path -PathType Leaf $appJsonPath)) {
        throw 'Missing NSH app.json'
    }
    $appMeta = Get-Content -Raw $appJsonPath | ConvertFrom-Json
    foreach ($key in @('id', 'name', 'version')) {
        if ($appMeta.$key -ne $nshConfig.$key) {
            throw "app.json mismatch for ${key}: $($appMeta.$key) != $($nshConfig.$key)"
        }
    }
    if ($nshConfig.PSObject.Properties['updater']) {
        $feed = Get-Content -Raw -LiteralPath (Join-Path $resources 'assets/nsh-updater.json') | ConvertFrom-Json
        if ($feed.id -cne $nshConfig.id -or $feed.version -cne $version -or
            $feed.github -cne $nshConfig.updater.github -or $feed.publicKey -cne $nshConfig.updater.publicKey) {
            throw 'Wrong packaged NSH updater configuration'
        }
    }
    $hashes = @{}
    foreach ($file in Get-ChildItem -LiteralPath $appDir -Force -Recurse -File) {
        $rel = [IO.Path]::GetRelativePath($appDir, $file.FullName)
        $hashes[$rel] = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash
    }
    function Assert-Payload([string]$Root) {
        Assert-Wintun $Root
        $files = @(Get-ChildItem -LiteralPath $Root -Force -Recurse -File)
        if ($files.Count -ne $hashes.Count) { throw 'Archive file count mismatch' }
        foreach ($file in $files) {
            $rel = [IO.Path]::GetRelativePath($Root, $file.FullName)
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash -ne $hashes[$rel]) {
                throw "Archive SHA256 mismatch: $rel"
            }
        }
    }
    Assert-Payload $verifiedApp

    Write-Host '==> Smoke-testing bundled lumi-core.exe daemon'
    $smokeDir = Join-Path $work 'smoke'
    New-Item -ItemType Directory -Path $smokeDir | Out-Null
    function Get-FreePort {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $listener.Stop()
        return $port
    }
    $listenPort = Get-FreePort
    $ipcPort = Get-FreePort
    $mixedPort = Get-FreePort
    $apiPort = Get-FreePort

    $settings = @{ mode = 'global'; engine = 'rill'; mixedPort = $mixedPort; apiPort = $apiPort; activeProfileId = 'test' }
    $profiles = @(@{
        id = 'test'
        format = 'Clash'
        rawConfig = 'proxies: [{name: test, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}]'
    })
    $settings | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $smokeDir 'settings.json')
    (ConvertTo-Json -InputObject $profiles -Depth 4) | Set-Content -Encoding UTF8 (Join-Path $smokeDir 'profiles.json')

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = Join-Path $verifiedApp 'lumi-core.exe'
    $psi.WorkingDirectory = $smokeDir
    $psi.ArgumentList.Add('daemon')
    $psi.ArgumentList.Add('--listen')
    $psi.ArgumentList.Add("127.0.0.1:$listenPort")
    $psi.ArgumentList.Add('--ipc')
    $psi.ArgumentList.Add("127.0.0.1:$ipcPort")
    $psi.ArgumentList.Add('--data-dir')
    $psi.ArgumentList.Add($smokeDir)
    $psi.UseShellExecute = $false
    foreach ($key in @($psi.Environment.Keys)) {
        if ($key.ToUpperInvariant().StartsWith('LUMI_RILL_')) {
            [void]$psi.Environment.Remove($key)
        }
    }
    $daemon = [System.Diagnostics.Process]::Start($psi)
    $smokeOk = $false
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds(25)
        while ([DateTime]::UtcNow -lt $deadline -and -not $daemon.HasExited) {
            try {
                $status = Invoke-RestMethod -Uri "http://127.0.0.1:$listenPort/api/v1/status" -TimeoutSec 1
                if ($status.supervisor -eq 'lumi-rust' -and
                    $status.engine -eq 'rill' -and
                    $status.coreState -eq 'running' -and
                    $status.workerPid -gt 0) {
                    $smokeOk = $true
                    break
                }
            } catch {
                Start-Sleep -Milliseconds 200
            }
        }
        if (-not $smokeOk) {
            throw 'Bundled lumi-core.exe smoke test failed'
        }
    } finally {
        if (-not $daemon.HasExited) {
            & taskkill.exe /T /F /PID $daemon.Id | Out-Null
            $daemon.WaitForExit(15000) | Out-Null
        }
        $daemon.Dispose()
    }

    Write-Host '==> Smoke-testing bundled helpers'
    & (Join-Path $scriptDir 'smoke-windows-helpers.ps1') -BinDir $verifiedApp -WorkDir $smokeDir

    Write-Host '==> Writing deterministic update archive and Inno Setup installer'
    $updateZipName = "Lumi-$version-Windows-x64.update.zip"
    $installerName = if ($Mode -eq 'release') { "Lumi-$version-Windows-x64.exe" } else { "Lumi-$version-Windows-x64-test.exe" }
    $updateZipTemp = Join-Path $work $updateZipName
    $fixedTime = [DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero)

    $zipStream = [System.IO.File]::Create($updateZipTemp)
    try {
        $zip = [System.IO.Compression.ZipArchive]::new($zipStream, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            $allFiles = Get-ChildItem -LiteralPath $verifiedApp -Force -Recurse -File | Sort-Object FullName
            foreach ($file in $allFiles) {
                $rel = [System.IO.Path]::GetRelativePath($verifiedApp, $file.FullName).Replace('\', '/')
                $entry = $zip.CreateEntry($rel, [System.IO.Compression.CompressionLevel]::SmallestSize)
                $entry.LastWriteTime = $fixedTime
                $modeBits = if ($rel.ToLowerInvariant().EndsWith('.exe')) { 493 } else { 420 } # 0755 / 0644
                $entry.ExternalAttributes = ((0x8000 -bor $modeBits) -shl 16)
                $es = $entry.Open()
                $fs = [System.IO.File]::OpenRead($file.FullName)
                try {
                    $fs.CopyTo($es)
                } finally {
                    $fs.Dispose()
                    $es.Dispose()
                }
            }
        } finally {
            $zip.Dispose()
        }
    } finally {
        $zipStream.Dispose()
    }
    $updateCheck = Join-Path $work 'verify-update'
    [IO.Compression.ZipFile]::ExtractToDirectory($updateZipTemp, $updateCheck)
    Assert-Payload $updateCheck
    Assert-Payload $verifiedApp

    $iscc = (Get-Command iscc -ErrorAction SilentlyContinue)?.Source
    if (-not $iscc) {
        $iscc = 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
    }
    if (-not (Test-Path -PathType Leaf $iscc)) {
        throw "Inno Setup compiler (ISCC.exe) not found: $iscc"
    }
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($installerName)
    Invoke-Checked {
        & $iscc "/DSourceDir=$verifiedApp" "/DVersion=$version" "/O$work" "/F$stem" (Join-Path $scriptDir 'setup.iss')
    } 'ISCC installer build failed'
    $installer = Join-Path $work $installerName
    if ($Mode -eq 'release') {
        Invoke-Checked {
            signtool.exe sign /s My /sha1 $thumb /fd SHA256 /tr $timestampUrl /td SHA256 $installer
        } 'Installer signing failed'
        Invoke-Checked { signtool.exe verify /pa /all /v /tw $installer } 'Installer verification failed'
        $sig = Get-AuthenticodeSignature -LiteralPath $installer
        if ($sig.Status -ne 'Valid' -or -not $sig.TimeStamperCertificate -or $sig.SignerCertificate.Thumbprint -ne $thumb) {
            throw 'Invalid installer signature'
        }
    }
    # Read the first shell icon from the final PE, not a fallback file association.
    function Get-IconPixels([string]$Path, [int]$Size) {
        $resource = [System.Drawing.Icon]::ExtractIcon($Path, 0, $Size)
        if (-not $resource) { throw "Missing embedded icon: $Path" }
        try {
            $bitmap = $resource.ToBitmap()
            $buffer = [IO.MemoryStream]::new()
            try {
                $bitmap.Save($buffer, [Drawing.Imaging.ImageFormat]::Png)
                return [Convert]::ToBase64String($buffer.ToArray())
            } finally {
                $bitmap.Dispose()
                $buffer.Dispose()
            }
        } finally {
            $resource.Dispose()
        }
    }
    foreach ($size in @(16, 32, 256)) {
        $expected = Get-IconPixels $icon $size
        foreach ($exe in @((Join-Path $updateCheck 'Lumi.exe'), $installer)) {
            if ((Get-IconPixels $exe $size) -cne $expected) {
                throw "Embedded icon mismatch at ${size}px: $exe"
            }
        }
    }
    Move-Item -Force $updateZipTemp (Join-Path $OutDir $updateZipName)
    Move-Item -Force $installer (Join-Path $OutDir $installerName)

    $exeSize = (Get-Item (Join-Path $OutDir $installerName)).Length
    $zipSize = (Get-Item (Join-Path $OutDir $updateZipName)).Length
    $pct = (1.0 - ($exeSize / 52869155.0)) * 100.0
    Write-Host ("{0}: {1} bytes ({2:F2}% smaller than v0.0.1)" -f $installerName, $exeSize, $pct)
    Write-Host ("Update archive: {0}: {1} bytes" -f $updateZipName, $zipSize)
} finally {
    if (Test-Path $work) {
        Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
    }
}
