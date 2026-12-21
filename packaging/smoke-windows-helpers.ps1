# Run only the extracted helpers, never a system service or an existing node.
param(
    [Parameter(Mandatory)][string]$BinDir,
    [Parameter(Mandatory)][string]$WorkDir
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$help = & (Join-Path $BinDir 'lumi-tun-helper.exe') --help
if ($LASTEXITCODE -ne 0 -or $help -notcontains 'lumi-tun-helper') {
    throw 'Bundled TUN helper failed --help'
}

$psi = [Diagnostics.ProcessStartInfo]::new()
$psi.FileName = Join-Path $BinDir 'lumi-tailscale.exe'
$psi.WorkingDirectory = $WorkDir
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$state = Join-Path $WorkDir 'tsnet'
New-Item -ItemType Directory -Path $state | Out-Null
foreach ($arg in @('--state-dir', $state, '--control', '127.0.0.1:0', '--socks', '127.0.0.1:0',
                   '--control-url', 'http://127.0.0.1:0', '--accept-routes=false')) {
    $psi.ArgumentList.Add($arg)
}
# tsnet can auto-authenticate from the environment, even without a login request.
foreach ($key in @($psi.Environment.Keys)) {
    if ($key -match '^(TS_|TSNET_|LUMI_)') { [void]$psi.Environment.Remove($key) }
}
$token = [Guid]::NewGuid().ToString('N')
$psi.Environment['LUMI_TSNET_TOKEN'] = $token
$psi.Environment['TS_NO_LOGS_NO_SUPPORT'] = 'true'
$helper = [Diagnostics.Process]::Start($psi)
try {
    $line = $helper.StandardOutput.ReadLineAsync()
    if (-not $line.Wait(25000) -or -not $line.Result -or $helper.HasExited) {
        throw 'Bundled Tailscale helper did not report ready'
    }
    $ready = $line.Result | ConvertFrom-Json
    if ($ready.ready -isnot [bool] -or -not $ready.ready -or $ready.controlAddr -eq $ready.socksAddr) {
        throw 'Invalid Tailscale ready message'
    }
    foreach ($addr in @($ready.controlAddr, $ready.socksAddr)) {
        if ($addr -isnot [string] -or $addr -notmatch '^127\.0\.0\.1:([1-9][0-9]{0,4})\z' -or [int]$Matches[1] -gt 65535) {
            throw 'Invalid Tailscale loopback address'
        }
    }
    $control = "http://$($ready.controlAddr)"
    $request = @{ Headers = @{ Authorization = "Bearer $token" }; NoProxy = $true; MaximumRedirection = 0; TimeoutSec = 5 }
    $status = Invoke-RestMethod @request -Uri "$control/status"
    if ($status.loggedIn -isnot [bool] -or $status.loggedIn -or $status.socksAddr -cne $ready.socksAddr) {
        throw 'Expected an unauthenticated Tailscale node matching the ready message'
    }
    $client = [Net.Sockets.TcpClient]::new()
    try {
        if (-not $client.ConnectAsync('127.0.0.1', [int]$ready.socksAddr.Split(':')[1]).Wait(5000)) {
            throw 'Tailscale SOCKS listener timed out'
        }
        $stream = $client.GetStream()
        $stream.ReadTimeout = 5000
        $stream.Write([byte[]](5, 1, 0), 0, 3)
        if ($stream.ReadByte() -ne 5 -or $stream.ReadByte() -ne 0) { throw 'Invalid SOCKS5 greeting' }
    } finally {
        $client.Dispose()
    }
    Invoke-RestMethod @request -Method Post -Uri "$control/stop" | Out-Null
    if (-not $helper.WaitForExit(10000) -or $helper.ExitCode -ne 0) { throw 'Tailscale helper shutdown failed' }
    Write-Host 'Bundled helpers: TUN --help, Tailscale ready, logged out, SOCKS5 and stop verified'
} finally {
    if (-not $helper.HasExited) {
        $helper.Kill($true)
        $helper.WaitForExit(5000) | Out-Null
    }
    $helper.Dispose()
}
