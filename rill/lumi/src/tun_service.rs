//! Unprivileged client for the independent privileged TUN helper service.
//!
//! On macOS the helper listens on `/var/run/lumi-tun.sock`; on Windows it is
//! the `LumiTunService` service exposing a SID-restricted local named pipe control
//! channel. `LUMI_TUN_DRY_RUN=1` simulates an installed, startable service and
//! records the accepted parameters without touching host networking.

use lumi_types::{TunService, read};
use serde_json::{Value, json};
use std::sync::Mutex;

#[cfg(any(windows, test))]
#[path = "windows_tun_install.rs"]
mod windows_install;

const DEFAULT_FAKEIP_RANGE: &str = "198.18.0.0/15";
const MAC_SOCKET: &str = "/var/run/lumi-tun.sock";
#[cfg(target_os = "macos")]
const MAC_PLIST: &str = "/Library/LaunchDaemons/com.lumi.tun.plist";
#[cfg(target_os = "macos")]
const MAC_HELPER_BIN: &str = "/usr/local/libexec/lumi-tun-helper";
#[cfg(not(windows))]
const MAC_HELPER_NAME: &str = "lumi-tun-helper";
const WINDOWS_SERVICE: &str = "LumiTunService";

const UNINSTALLED_MESSAGE: &str = "独立提权 TUN 服务未安装或未运行，请先在设置页按指引安装服务";
#[cfg(any(not(any(target_os = "macos", windows)), test))]
const NON_MACOS_INSTALL_MESSAGE: &str = "当前平台暂不支持弹窗一键安装，请参考安装命令手动安装";
#[cfg(target_os = "macos")]
const MISSING_HELPER_MESSAGE: &str = "未找到内置 lumi-tun-helper 程序，请使用完整桌面安装包";
#[cfg(target_os = "macos")]
const INSTALL_TIMEOUT_MESSAGE: &str =
    "提权服务已安装但尚未启动，请查看 /var/log/lumi-tun-helper.log";

/// POSIX single-quote escaping for safe interpolation inside a shell script.
#[cfg(any(target_os = "macos", test))]
pub fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// AppleScript string-literal escaping for `do shell script "..."`.
#[cfg(any(target_os = "macos", test))]
pub fn applescript_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunParams {
    pub mixed_port: u16,
    pub dns_port: u16,
    pub fake_ip_range: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StartState {
    Active,
    #[cfg(any(windows, test))]
    Pending,
}

#[cfg(any(windows, test))]
fn prepared(reply: &Value) -> Result<StartState, String> {
    if reply["ok"] == true && reply["pending"] == true && reply["active"] == false {
        Ok(StartState::Pending)
    } else {
        Err("Windows TUN 服务未接受准备请求".into())
    }
}

#[derive(Default)]
struct State {
    active: bool,
    params: Option<TunParams>,
}

pub struct TunServiceClient {
    state: Mutex<State>,
    dry_run: bool,
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

/// Validate an IPv4 CIDR for the FakeIP pool. Requires a usable allocatable
/// range (network + gateway + broadcast reserved).
pub fn validate_fakeip_range(raw: &str) -> Result<(), String> {
    let (addr, prefix) = raw
        .trim()
        .split_once('/')
        .ok_or_else(|| "FakeIP 网段必须为 IPv4 CIDR".to_string())?;
    let addr: std::net::Ipv4Addr = addr
        .parse()
        .map_err(|_| "FakeIP 网段必须为 IPv4 CIDR".to_string())?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| "FakeIP 网段前缀无效".to_string())?;
    if !(8..=32).contains(&prefix) {
        return Err("FakeIP 网段前缀必须在 /8 到 /32 之间".into());
    }
    let mask = u32::MAX << (32 - prefix);
    let network = u32::from(addr) & mask;
    let broadcast = network | !mask;
    if (network as u64 + 3) > (broadcast as u64).saturating_sub(1) {
        return Err("FakeIP 网段过小，没有可分配地址".into());
    }
    Ok(())
}

pub fn platform_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "android") {
        "android"
    } else {
        "other"
    }
}

pub fn install_plan() -> Value {
    if cfg!(target_os = "macos") {
        json!({
            "title": "安装 Lumi 独立提权 TUN 服务",
            "commands": [
                "sudo mkdir -p /usr/local/libexec",
                "sudo install -m 0755 lumi-tun-helper /usr/local/libexec/lumi-tun-helper",
                "sudo /usr/local/libexec/lumi-tun-helper --write-plist",
                "sudo launchctl bootstrap system /Library/LaunchDaemons/com.lumi.tun.plist",
            ],
            "uninstallCommands": [
                "sudo launchctl bootout system /Library/LaunchDaemons/com.lumi.tun.plist",
                "sudo rm -f /Library/LaunchDaemons/com.lumi.tun.plist /usr/local/libexec/lumi-tun-helper",
                "sudo rm -f /var/run/lumi-tun.sock",
            ],
        })
    } else {
        #[cfg(windows)]
        {
            lumi_tun_helper::windows_install_plan()
        }
        #[cfg(not(windows))]
        json!({
            "title": "当前平台不支持独立提权 TUN 服务",
            "commands": [],
            "uninstallCommands": [],
        })
    }
}

/// Locate the `lumi-tun-helper` binary shipped alongside the desktop app.
/// Only non-Windows callers may override the sibling location with
/// `LUMI_TUN_HELPER_BIN` (including cargo and macOS development builds).
pub fn find_bundled_helper() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        windows_install::helper_path()
    }
    #[cfg(not(windows))]
    {
        if let Some(raw) = std::env::var_os("LUMI_TUN_HELPER_BIN")
            && !raw.is_empty()
        {
            let path = std::path::PathBuf::from(raw);
            if path.is_file() {
                return Some(path);
            }
        }
        let exe = std::env::current_exe().ok()?;
        let candidate = exe.parent()?.join(MAC_HELPER_NAME);
        candidate.is_file().then_some(candidate)
    }
}

#[cfg(any(target_os = "macos", test))]
fn macos_install_script(helper_src: &str) -> String {
    format!(
        "/bin/launchctl bootout system/com.lumi.tun 2>/dev/null || /bin/launchctl bootout system /Library/LaunchDaemons/com.lumi.tun.plist 2>/dev/null || true\n\
/bin/mkdir -p /usr/local/libexec\n\
/usr/bin/install -m 0755 -o root -g wheel {} /usr/local/libexec/lumi-tun-helper\n\
/usr/local/libexec/lumi-tun-helper --write-plist\n\
/usr/sbin/chown root:wheel /Library/LaunchDaemons/com.lumi.tun.plist\n\
/bin/chmod 0644 /Library/LaunchDaemons/com.lumi.tun.plist\n\
/bin/launchctl bootstrap system /Library/LaunchDaemons/com.lumi.tun.plist\n\
/bin/launchctl kickstart -k system/com.lumi.tun 2>/dev/null || true",
        shell_single_quote(helper_src)
    )
}

#[cfg(target_os = "macos")]
fn macos_uninstall_script() -> String {
    "/bin/launchctl bootout system/com.lumi.tun 2>/dev/null || /bin/launchctl bootout system /Library/LaunchDaemons/com.lumi.tun.plist 2>/dev/null || true\n\
/bin/rm -f /Library/LaunchDaemons/com.lumi.tun.plist /usr/local/libexec/lumi-tun-helper /var/run/lumi-tun.sock"
        .to_string()
}

#[cfg(target_os = "macos")]
fn run_privileged(script: &str) -> Result<(), String> {
    let apple = format!(
        "do shell script {} with administrator privileges",
        applescript_quote(script)
    );
    let output = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &apple])
        .output()
        .map_err(|e| format!("无法启动管理员授权弹窗: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("User canceled") || stderr.contains("-128") {
        return Err("已取消管理员授权".into());
    }
    let detail = stderr.trim();
    Err(if detail.is_empty() {
        "管理员授权执行失败".into()
    } else {
        format!("管理员授权执行失败: {detail}")
    })
}

#[cfg(target_os = "macos")]
fn health_running() -> bool {
    std::path::Path::new(MAC_SOCKET).exists()
        && platform_request("GET", "/health", None).is_ok_and(|reply| reply["ok"] == true)
}

impl TunServiceClient {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
            dry_run: env_flag("LUMI_TUN_DRY_RUN"),
        }
    }

    #[allow(dead_code)]
    pub fn with_dry_run(dry_run: bool) -> Self {
        Self {
            state: Mutex::new(State::default()),
            dry_run,
        }
    }

    pub fn is_supported(&self) -> bool {
        cfg!(any(target_os = "macos", target_os = "windows"))
    }

    pub fn is_dry_run(&self) -> bool {
        self.dry_run
    }

    pub fn is_active(&self) -> bool {
        #[cfg(windows)]
        if !self.dry_run {
            return windows_health().is_ok_and(|reply| reply["active"] == true);
        }
        self.state.lock().map(|s| s.active).unwrap_or(false)
    }

    #[allow(dead_code)]
    pub fn active_params(&self) -> Option<TunParams> {
        self.state.lock().ok().and_then(|s| s.params.clone())
    }

    /// Clear cached active/params state after the helper is removed.
    pub fn clear_state(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.active = false;
            state.params = None;
        }
    }

    pub fn socket_path(&self) -> &'static str {
        if cfg!(target_os = "macos") {
            MAC_SOCKET
        } else if cfg!(target_os = "windows") {
            WINDOWS_SERVICE
        } else {
            ""
        }
    }

    pub fn can_one_click_install(&self) -> bool {
        if !self.is_supported() {
            return false;
        }
        if self.dry_run {
            return true;
        }
        #[cfg(target_os = "macos")]
        {
            find_bundled_helper().is_some()
        }
        #[cfg(windows)]
        {
            windows_install::available().is_ok()
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            false
        }
    }

    /// One-click privileged install via the native administrator prompt.
    #[allow(dead_code)]
    pub fn install(&self) -> Result<TunService, String> {
        if self.dry_run {
            return Ok(self.status());
        }
        Self::install_blocking(self.dry_run)?;
        Ok(self.status())
    }

    /// One-click privileged uninstall. Stops any active tunnel first so the
    /// system route/DNS state is restored before the helper disappears.
    #[allow(dead_code)]
    pub fn uninstall(&self) -> Result<TunService, String> {
        if self.dry_run {
            self.clear_state();
            return Ok(self.status());
        }
        // On Windows only SCM may stop the service, after UAC and ownership checks.
        #[cfg(not(windows))]
        let _ = self.stop();
        Self::uninstall_blocking(self.dry_run)?;
        self.clear_state();
        Ok(self.status())
    }

    /// Blocking install body (never holds the daemon mutex; call from a
    /// blocking worker so API handlers stay responsive while the password
    /// prompt is open).
    pub fn install_blocking(dry_run: bool) -> Result<(), String> {
        if dry_run {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        {
            let helper_src =
                find_bundled_helper().ok_or_else(|| MISSING_HELPER_MESSAGE.to_string())?;
            let script = macos_install_script(&helper_src.to_string_lossy());
            run_privileged(&script)?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                if health_running() {
                    return Ok(());
                }
                if std::time::Instant::now() >= deadline {
                    return Err(INSTALL_TIMEOUT_MESSAGE.into());
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        #[cfg(windows)]
        {
            windows_install::run(true)?;
            windows_health().map(|_| ())
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            Err(NON_MACOS_INSTALL_MESSAGE.into())
        }
    }

    /// Blocking uninstall body (never holds the daemon mutex).
    pub fn uninstall_blocking(dry_run: bool) -> Result<(), String> {
        if dry_run {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        {
            run_privileged(&macos_uninstall_script())
        }
        #[cfg(windows)]
        {
            windows_install::run(false)
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            Err(NON_MACOS_INSTALL_MESSAGE.into())
        }
    }

    #[cfg(target_os = "macos")]
    fn probe(&self) -> (bool, bool, bool) {
        use std::os::unix::fs::MetadataExt;
        let socket = std::path::Path::new(MAC_SOCKET);
        let installed = std::path::Path::new(MAC_PLIST).exists()
            || std::path::Path::new(MAC_HELPER_BIN).exists()
            || socket.exists();
        let running = health_running();
        let privileged = running
            && std::fs::metadata(socket)
                .map(|m| m.uid() == 0)
                .unwrap_or(false);
        (installed, running, privileged)
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    fn probe(&self) -> (bool, bool, bool) {
        (false, false, false)
    }

    pub fn status(&self) -> TunService {
        let supported = self.is_supported();
        #[cfg(windows)]
        if !self.dry_run {
            let installed = service_pid().is_some();
            let health = windows_health();
            let (active, pending) = health
                .as_ref()
                .map(|v| (v["active"] == true, v["pending"] == true))
                .unwrap_or_default();
            let running = health.is_ok();
            let error = match &health {
                Ok(v) => v["error"].as_str(),
                Err(e) if installed => Some(e.as_str()),
                Err(_) => Some(UNINSTALLED_MESSAGE),
            };
            let message = error.unwrap_or(if pending {
                "等待 Rill 与 Wintun 转发探测"
            } else if active {
                "Windows TUN 已激活（IPv4 FakeIP）"
            } else {
                "Windows TUN 服务运行中，隧道未启用"
            });
            let mut message = message.to_owned();
            if active && let Ok(reply) = &health {
                let managed = reply["managedPeers"].as_u64().unwrap_or(0);
                let skipped = reply["skippedPeers"].as_u64().unwrap_or(0);
                if managed + skipped > 0 {
                    message.push_str(&format!(
                        " · 组网 IPv4 路由：已接管 {managed} 台，系统已有路由或未接管 {skipped} 台"
                    ));
                } else if reply.get("managedPeers").is_none() {
                    message.push_str(" · 旧版服务不支持设备路由，请更新 TUN 服务");
                }
            }
            let preflight = windows_install::available();
            let available = preflight.is_ok();
            let unsigned = windows_install::unsigned();
            let hint = match &preflight {
                Err(reason) => reason.as_str(),
                Ok(()) if !running && unsigned => {
                    "未签名构建：安装 TUN 服务只校验文件哈希，不校验发布者签名"
                }
                Ok(()) if !running => "请授权 Windows 安装或启动当前用户的 Lumi TUN 服务",
                Ok(()) => "",
            };
            return read(
                json!({"supported":supported,"platform":platform_name(),"installed":installed,"running":running,
                "privileged":running,"active":active,"pending":pending,"canOneClickInstall":available,"helperBinary":find_bundled_helper(),
                "socketPath":WINDOWS_SERVICE,"message":message,"error":error.filter(|_| installed),"installHint":hint,"installPlan":install_plan()}),
            );
        }
        #[cfg(windows)]
        let (installed, running, privileged) = (true, true, true);
        #[cfg(not(windows))]
        let (installed, running, privileged) = if self.dry_run && supported {
            (true, true, true)
        } else {
            self.probe()
        };
        let (message, hint) = if !supported {
            (
                "当前平台不支持独立提权 TUN 服务",
                "请使用系统原生 TUN/VPN 接入方式",
            )
        } else if self.dry_run {
            (
                "独立提权 TUN 服务已就绪（dry-run 测试模式）",
                "dry-run 模式不会修改系统路由、DNS 或创建真实 TUN 接口",
            )
        } else if running {
            ("独立提权 TUN 服务运行中", "")
        } else if installed {
            (
                "独立提权 TUN 服务已安装但未运行",
                "请检查系统服务状态或按安装方案重新加载服务",
            )
        } else {
            (
                "独立提权 TUN 服务未安装",
                "请按安装方案安装 Lumi TUN 系统服务后重启核心",
            )
        };
        let active = self.is_active();
        let helper = find_bundled_helper().map(|p| p.to_string_lossy().into_owned());
        read(json!({
            "supported": supported,
            "platform": platform_name(),
            "installed": installed,
            "running": running,
            "privileged": privileged,
            "active": active,
            "canOneClickInstall": self.can_one_click_install(),
            "helperBinary": helper,
            "socketPath": self.socket_path(),
            "message": message,
            "installHint": hint,
            "installPlan": install_plan(),
        }))
    }

    #[cfg(windows)]
    pub(crate) fn set_peers(peers: &[std::net::Ipv4Addr]) -> Result<(), String> {
        platform_request("POST", "/peers", Some(&json!({"peers": peers}))).map(drop)
    }

    #[cfg(test)]
    pub fn start(&self, mixed: u16, dns: u16, range: &str) -> Result<StartState, String> {
        self.start_with_routes(false, mixed, dns, range)
    }

    pub fn start_with_routes(
        &self,
        tailnet: bool,
        mixed_port: u16,
        dns_port: u16,
        fake_ip_range: &str,
    ) -> Result<StartState, String> {
        if mixed_port == 0 || dns_port == 0 || mixed_port == dns_port {
            return Err("无效的 TUN 端口参数".into());
        }
        validate_fakeip_range(fake_ip_range)?;
        if !self.is_supported() {
            return Err("当前平台不支持独立提权 TUN 服务".into());
        }
        let params = TunParams {
            mixed_port,
            dns_port,
            fake_ip_range: fake_ip_range.to_string(),
        };
        if self.dry_run {
            let mut state = self
                .state
                .lock()
                .map_err(|_| "无法锁定 TUN 服务状态".to_string())?;
            state.active = true;
            state.params = Some(params);
            return Ok(StartState::Active);
        }
        #[cfg(not(windows))]
        if !self.probe().1 {
            return Err(UNINSTALLED_MESSAGE.into());
        }
        let body = json!({
            "mixedPort": params.mixed_port,
            "dnsPort": params.dns_port,
            "fakeIpRange": params.fake_ip_range,
            "tailnet": tailnet,
        });
        // Engine launches Rill only after this call. Preparing must not be
        // mistaken for a working tunnel; /health owns the active transition.
        #[cfg(windows)]
        let result = {
            let _guard = windows_install::reserve()?;
            prepared(&platform_request("POST", "/prepare", Some(&body))?)?
        };
        #[cfg(not(windows))]
        let result = {
            let reply = platform_request("POST", "/start", Some(&body))?;
            if reply["ok"] != true || reply["active"] != true {
                return Err("独立提权 TUN 服务拒绝启动".into());
            }
            StartState::Active
        };
        let mut state = self
            .state
            .lock()
            .map_err(|_| "无法锁定 TUN 服务状态".to_string())?;
        state.active = result == StartState::Active;
        state.params = Some(params);
        Ok(result)
    }

    pub fn stop(&self) -> Result<(), String> {
        if !self.is_supported() {
            return Ok(());
        }
        if self.dry_run {
            let mut state = self
                .state
                .lock()
                .map_err(|_| "无法锁定 TUN 服务状态".to_string())?;
            state.active = false;
            state.params = None;
            return Ok(());
        }
        #[cfg(windows)]
        let active = self.active_params().is_some(); // pending jobs need cancellation too
        #[cfg(not(windows))]
        let active = self.is_active();
        if !active {
            return Ok(());
        }
        let reply = platform_request("POST", "/stop", None)?;
        if reply["ok"] != true
            || reply["active"] != false
            || (cfg!(windows) && reply["pending"] != false)
        {
            return Err("独立提权 TUN 服务拒绝停止".into());
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| "无法锁定 TUN 服务状态".to_string())?;
        state.active = false;
        state.params = None;
        Ok(())
    }
}

impl Default for TunServiceClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "macos")]
fn platform_request(method: &str, route: &str, body: Option<&Value>) -> Result<Value, String> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let mut stream =
        UnixStream::connect(MAC_SOCKET).map_err(|_| UNINSTALLED_MESSAGE.to_string())?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(3)));
    let payload = match body {
        Some(value) => serde_json::to_vec(value).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let head = format!(
        "{method} {route} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(&payload).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    stream
        .take(256 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    parse_reply(&bytes)
}

#[cfg(windows)]
fn service_pid() -> Option<u32> {
    use windows_sys::{Win32::System::Services::*, core::w};
    // Query SCM directly; neither PATH nor localized sc.exe output is trusted.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let service = OpenServiceW(scm, w!("LumiTunService"), SERVICE_QUERY_STATUS);
        CloseServiceHandle(scm);
        if service.is_null() {
            return None;
        }
        let mut row = SERVICE_STATUS_PROCESS::default();
        let mut required = 0;
        let ok = QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            (&raw mut row).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut required,
        );
        CloseServiceHandle(service);
        if ok != 0
            && row.dwCurrentState == SERVICE_RUNNING
            && row.dwServiceType == SERVICE_WIN32_OWN_PROCESS
        {
            Some(row.dwProcessId)
        } else {
            Some(0)
        }
    }
}

#[cfg(windows)]
fn windows_health() -> Result<Value, String> {
    let reply = platform_request("GET", "/health", None)?;
    if reply["service"] != WINDOWS_SERVICE
        || reply["version"] != lumi_tun_helper::HELPER_VERSION
        || !reply["active"].is_boolean()
        || !reply["pending"].is_boolean()
        || (reply["active"] == true && reply["pending"] == true)
    {
        return Err("Windows TUN 服务响应不兼容".into());
    }
    Ok(reply)
}

#[cfg(windows)]
fn platform_request(_method: &str, route: &str, body: Option<&Value>) -> Result<Value, String> {
    use std::{
        fs::OpenOptions,
        os::windows::{
            fs::OpenOptionsExt,
            io::{AsRawHandle, IntoRawHandle},
        },
        time::Duration,
    };
    use tokio::{io::AsyncWriteExt, net::windows::named_pipe::NamedPipeClient};
    use windows_sys::Win32::{Storage::FileSystem::*, System::Pipes::GetNamedPipeServerProcessId};
    let expected = service_pid()
        .filter(|pid| *pid != 0)
        .ok_or(UNINSTALLED_MESSAGE)?;
    let request = json!({"op":route,"params":body});
    // This synchronous API is also called from a current-thread Tokio runtime.
    // Use an isolated bounded async exchange, never block_on inside that runtime.
    std::thread::Builder::new()
        .spawn(move || -> Result<Value, String> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                let file = OpenOptions::new()
                    .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE)
                    .custom_flags(FILE_FLAG_OVERLAPPED)
                    .security_qos_flags(SECURITY_IDENTIFICATION)
                    .open(lumi_tun_helper::WINDOWS_PIPE)
                    .map_err(|e| format!("无法连接 TUN 管道: {e}"))?;
                let mut pid = 0;
                if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0
                    || pid != expected
                    || service_pid() != Some(pid)
                {
                    return Err("TUN 管道身份不匹配".into());
                }
                // SAFETY: file owns an overlapped local pipe handle, transferred once.
                let mut pipe = unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
                    .map_err(|e| e.to_string())?;
                let reply = tokio::time::timeout(Duration::from_secs(4), async {
                    lumi_tun_helper::write_control_frame(&mut pipe, &request).await?;
                    let reply = lumi_tun_helper::read_control_frame(&mut pipe).await?;
                    pipe.write_u8(1).await?;
                    pipe.flush().await?;
                    // Wait for the server to consume the acknowledgement before
                    // dropping the overlapped handle (flush alone is not a fence).
                    let mut eof = [0u8; 1];
                    match tokio::io::AsyncReadExt::read(&mut pipe, &mut eof).await {
                        Ok(0) => (),
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => (),
                        Err(e) => return Err(e),
                        Ok(_) => return Err(std::io::ErrorKind::InvalidData.into()),
                    }
                    Ok::<_, std::io::Error>(reply)
                })
                .await
                .map_err(|_| "TUN 管道超时")?
                .map_err(|e| e.to_string())?;
                if reply["ok"] != true {
                    return Err(reply["error"].as_str().unwrap_or("无效的 TUN 响应").into());
                }
                Ok(reply)
            })
        })
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|_| "TUN 请求线程异常".to_string())?
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn platform_request(_method: &str, _route: &str, _body: Option<&Value>) -> Result<Value, String> {
    Err("当前平台不支持独立提权 TUN 服务".into())
}

#[allow(dead_code)]
fn parse_reply(bytes: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "TUN 服务响应不是 UTF-8".to_string())?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "TUN 服务响应格式无效".to_string())?;
    let status = head.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        if let Ok(value) = serde_json::from_str::<Value>(body)
            && let Some(message) = value["error"].as_str().filter(|m| !m.trim().is_empty())
        {
            return Err(message.to_string());
        }
        return Err(format!("TUN 服务返回错误: {status}"));
    }
    serde_json::from_str(body).map_err(|_| "TUN 服务响应 JSON 无效".to_string())
}

#[allow(dead_code)]
const _DEFAULT_RANGE: &str = DEFAULT_FAKEIP_RANGE;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preparation_is_never_active() {
        assert_eq!(
            prepared(&json!({"ok":true,"active":false,"pending":true})).unwrap(),
            StartState::Pending
        );
        for reply in [
            json!({"ok":true}),
            json!({"ok":true,"active":true,"pending":true}),
            json!({"ok":false,"active":false,"pending":true}),
        ] {
            assert!(prepared(&reply).is_err());
        }
    }

    #[test]
    fn dry_run_status_and_plan() {
        let client = TunServiceClient::with_dry_run(true);
        let status = json!(client.status());
        assert_eq!(
            status["supported"],
            json!(cfg!(any(target_os = "macos", target_os = "windows")))
        );
        assert_eq!(status["platform"], json!(platform_name()));
        assert_eq!(status["dryRun"], Value::Null); // not exposed; schema stays stable
        assert!(status["installPlan"]["title"].is_string());
        assert!(status["installPlan"]["commands"].is_array());
        assert!(status["installPlan"]["uninstallCommands"].is_array());
        if cfg!(target_os = "macos") {
            assert_eq!(status["socketPath"], json!(MAC_SOCKET));
            assert_eq!(status["installed"], json!(true));
            assert_eq!(status["running"], json!(true));
            assert_eq!(status["privileged"], json!(true));
            assert!(
                !status["installPlan"]["commands"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn dry_run_start_stop_records_params() {
        let client = TunServiceClient::with_dry_run(true);
        assert!(!client.is_active());
        assert!(client.start(0, 5353, DEFAULT_FAKEIP_RANGE).is_err());
        assert!(client.start(7890, 7890, DEFAULT_FAKEIP_RANGE).is_err());
        assert!(client.start(7890, 5353, "bad-cidr").is_err());
        assert!(client.start(7890, 5353, "10.0.0.0/31").is_err());
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            client.start(7890, 5353, DEFAULT_FAKEIP_RANGE).unwrap();
            assert!(client.is_active());
            assert_eq!(
                client.active_params(),
                Some(TunParams {
                    mixed_port: 7890,
                    dns_port: 5353,
                    fake_ip_range: DEFAULT_FAKEIP_RANGE.into()
                })
            );
            assert_eq!(json!(client.status())["active"], json!(true));
            client.stop().unwrap();
            assert!(!client.is_active());
            assert_eq!(json!(client.status())["active"], json!(false));
            client.stop().unwrap();
        }
    }

    #[test]
    fn non_dry_run_reports_missing_service() {
        if !cfg!(any(target_os = "macos", target_os = "windows")) {
            let client = TunServiceClient::with_dry_run(false);
            assert!(client.start(7890, 5353, DEFAULT_FAKEIP_RANGE).is_err());
        }
        #[cfg(target_os = "macos")]
        {
            if !std::path::Path::new(MAC_SOCKET).exists() {
                let client = TunServiceClient::with_dry_run(false);
                let err = client.start(7890, 5353, DEFAULT_FAKEIP_RANGE).unwrap_err();
                assert_eq!(err, UNINSTALLED_MESSAGE);
            }
        }
    }

    #[test]
    fn parse_reply_checks_status_and_json() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        assert_eq!(parse_reply(ok).unwrap()["ok"], json!(true));
        let err = b"HTTP/1.1 500 Internal Server Error\r\n\r\n{}";
        assert!(parse_reply(err).is_err());
        assert!(parse_reply(b"garbage").is_err());
    }

    #[test]
    fn parse_reply_surfaces_json_error_message() {
        let body = r#"{"ok":false,"error":"绑定本机 DNS 转发端口 127.0.0.1:53 失败，可能被其他 DNS 服务占用"}"#;
        let raw = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let err = parse_reply(raw.as_bytes()).unwrap_err();
        assert_eq!(
            err,
            "绑定本机 DNS 转发端口 127.0.0.1:53 失败，可能被其他 DNS 服务占用"
        );
        // Non-JSON / empty error bodies keep the readable status fallback.
        let plain = b"HTTP/1.1 502 Bad Gateway\r\n\r\nupstream down";
        assert!(parse_reply(plain).unwrap_err().contains("502 Bad Gateway"));
    }

    #[test]
    fn shell_and_applescript_quoting_escapes_edge_cases() {
        assert_eq!(shell_single_quote(""), "''");
        assert_eq!(shell_single_quote("plain"), "'plain'");
        assert_eq!(
            shell_single_quote("/Applications/Lumi App/lumi-tun-helper"),
            "'/Applications/Lumi App/lumi-tun-helper'"
        );
        assert_eq!(shell_single_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_single_quote("a'b'c"), "'a'\\''b'\\''c'");
        // Metacharacters stay inert inside single quotes.
        assert_eq!(
            shell_single_quote("$(rm -rf /) `id` $HOME \"x\" \\"),
            "'$(rm -rf /) `id` $HOME \"x\" \\'"
        );
        assert_eq!(applescript_quote(""), "\"\"");
        assert_eq!(applescript_quote("plain"), "\"plain\"");
        assert_eq!(applescript_quote("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(
            applescript_quote("C:\\path\\to\\file"),
            "\"C:\\\\path\\\\to\\\\file\""
        );
        assert_eq!(applescript_quote("a \"b\" \\ c"), "\"a \\\"b\\\" \\\\ c\"");
        // A path containing a single quote is quoted safely in the install script.
        let script = macos_install_script("/Applications/Lumi's App/lumi-tun-helper");
        assert!(script.contains("'/Applications/Lumi'\\''s App/lumi-tun-helper'"));
        assert!(!script.contains("Lumi's App/lumi-tun-helper "));
    }

    #[test]
    fn dry_run_install_uninstall_and_status_fields() {
        let client = TunServiceClient::with_dry_run(true);
        let status = json!(client.status());
        assert_eq!(
            status["canOneClickInstall"],
            json!(cfg!(any(target_os = "macos", target_os = "windows")))
        );
        let installed = json!(client.install().unwrap());
        assert_eq!(
            installed["canOneClickInstall"],
            status["canOneClickInstall"]
        );
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            client.start(7890, 5353, DEFAULT_FAKEIP_RANGE).unwrap();
            assert!(client.is_active());
            let after = json!(client.uninstall().unwrap());
            assert_eq!(after["active"], json!(false));
            assert!(!client.is_active());
        } else {
            assert!(client.uninstall().is_ok());
        }
        assert!(TunServiceClient::install_blocking(true).is_ok());
        assert!(TunServiceClient::uninstall_blocking(true).is_ok());
    }

    #[test]
    fn non_macos_dry_run_off_returns_clear_error() {
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            return;
        }
        let client = TunServiceClient::with_dry_run(false);
        let status = json!(client.status());
        assert_eq!(status["canOneClickInstall"], json!(false));
        assert_eq!(status["helperBinary"], Value::Null);
        assert_eq!(client.install().unwrap_err(), NON_MACOS_INSTALL_MESSAGE);
        assert_eq!(client.uninstall().unwrap_err(), NON_MACOS_INSTALL_MESSAGE);
    }
}
