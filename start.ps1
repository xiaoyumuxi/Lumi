param([switch]$Web)

$ErrorActionPreference = 'Stop'
$Dir = $PSScriptRoot
$CoreBin = Join-Path $Dir 'core\bin\nexa-core.exe'
$DataDir = if ($env:NEXA_DATA_DIR) { $env:NEXA_DATA_DIR } else { Join-Path $Dir '.nexa-dev' }
$Listen = if ($env:NEXA_LISTEN) { $env:NEXA_LISTEN } else { '127.0.0.1:9091' }
$Ipc = if ($env:NEXA_IPC) { $env:NEXA_IPC } else { '127.0.0.1:9092' }
$Port = if ($env:NEXA_WEB_PORT) { $env:NEXA_WEB_PORT } else { '8790' }
if ($Listen -notmatch '^(127\.0\.0\.1|localhost):[0-9]+$') { throw 'NEXA_LISTEN must be loopback:port' }
$DaemonProc = $null
$UiProc = $null

function Test-DaemonReady {
  $request = [Net.HttpWebRequest]::Create("http://$Listen/api/v1/status")
  $request.Proxy = $null
  $request.AllowAutoRedirect = $false
  $request.Timeout = 1000
  $request.ReadWriteTimeout = 1000
  $response = $null
  try {
    $response = $request.GetResponse()
    $reader = [IO.StreamReader]::new($response.GetResponseStream())
    $status = $reader.ReadToEnd() | ConvertFrom-Json
    if ($response.StatusCode -ne 200 -or $status.coreState -notin @('running','stopped','restarting','error')) {
      throw "Unexpected service at $Listen"
    }
    return $true
  } catch [Net.WebException] {
    if ($_.Exception.Status -eq [Net.WebExceptionStatus]::ConnectFailure) { return $false }
    throw
  } finally {
    if ($response) { $response.Dispose() }
  }
}

function Ensure-Daemon {
  if (Test-DaemonReady) {
    Write-Host "[nexa] Reusing daemon at $Listen"
    return
  }
  if (-not (Test-Path -LiteralPath $CoreBin -PathType Leaf)) {
    Push-Location (Join-Path $Dir 'core')
    try {
      go build -ldflags="-checklinkname=0 -X 'github.com/sagernet/sing-box/constant.Version=1.14.9'" `
        -tags 'with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,with_tailscale,badlinkname,tfogo_checklinkname0' `
        -o 'bin\nexa-core.exe' '.\cmd\nexa-core'
      if ($LASTEXITCODE -ne 0) { throw 'Go build failed' }
    } finally { Pop-Location }
    if (Test-DaemonReady) { return }
  }
  $arguments = "daemon --listen $Listen --ipc `"$Ipc`" --data-dir `"$($DataDir.TrimEnd('\'))`""
  $script:DaemonProc = Start-Process -FilePath $CoreBin -ArgumentList $arguments -NoNewWindow -PassThru
  for ($i = 0; $i -lt 60; $i++) {
    if ($DaemonProc.HasExited) { break }
    if (Test-DaemonReady) { return }
    Start-Sleep -Milliseconds 250
  }
  throw "[nexa] Daemon not ready. Check logs, permissions and port $Listen."
}

function Stop-OwnedProcess($Child) {
  if ($Child -and -not $Child.HasExited) {
    Stop-Process -InputObject $Child -ErrorAction SilentlyContinue
    $null = $Child.WaitForExit(5000)
  }
}

$mutex = [Threading.Mutex]::new($false, "Local\NexaLauncher-$($Listen.Split(':')[-1])")
$locked = $false
try {
  try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
  if (-not $locked) { throw '[nexa] Launcher already running.' }
  Ensure-Daemon
  $uiArgs = if ($Web) { "run . --target web --port $Port" } else { 'run .' }
  $UiProc = Start-Process -FilePath 'nsh' -WorkingDirectory $Dir -ArgumentList $uiArgs -NoNewWindow -PassThru
  if ($DaemonProc) {
    while (-not $UiProc.WaitForExit(1000)) {
      if ($DaemonProc.HasExited) {
        $DaemonProc = $null
        if (-not $UiProc.WaitForExit(1000)) {
          Write-Warning '[nexa] Daemon exited; attempting one recovery.'
          try { Ensure-Daemon } catch {
            Stop-OwnedProcess $DaemonProc
            Write-Warning $_.Exception.Message
          }
        }
        break
      }
    }
  }
  $UiProc.WaitForExit()
  if ($UiProc.ExitCode -ne 0) { throw "NSH exited with code $($UiProc.ExitCode)" }
} finally {
  Stop-OwnedProcess $UiProc
  Stop-OwnedProcess $DaemonProc
  if ($locked) { $mutex.ReleaseMutex() }
  $mutex.Dispose()
}
