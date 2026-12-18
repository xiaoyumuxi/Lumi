//! Unprivileged client for the independent privileged TUN helper service.
//!
//! On macOS the helper listens on `/var/run/lumi-tun.sock`; on Windows it is
//! the `LumiTunService` service exposing a token-protected loopback control
//! channel. `LUMI_TUN_DRY_RUN=1` simulates an installed, startable service and
//! records the accepted parameters without touching host networking.

use serde_json::{Value, json};
use std::sync::Mutex;

const DEFAULT_FAKEIP_RANGE: &str = "198.18.0.0/15";
const MAC_SOCKET: &str = "/var/run/lumi-tun.sock";
const WINDOWS_SERVICE: &str = "LumiTunService";
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const WINDOWS_CONTROL_PORT: u16 = 47891;
const UNINSTALLED_MESSAGE: &str =
    "独立提权 TUN 服务未安装或未运行，请先在设置页按指引安装服务";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunParams {
    pub mixed_port: u16,
    pub dns_port: u16,
    pub fake_ip_range: String,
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
    } else if cfg!(target_os = "windows") {
        json!({
            "title": "安装 Lumi TUN Windows 服务",
            "commands": [
                format!("sc.exe create {WINDOWS_SERVICE} binPath= \"C:\\\\Program Files\\\\Lumi\\\\lumi-tun-helper.exe --service\" start= auto"),
                format!("sc.exe start {WINDOWS_SERVICE}"),
            ],
            "uninstallCommands": [
                format!("sc.exe stop {WINDOWS_SERVICE}"),
                format!("sc.exe delete {WINDOWS_SERVICE}"),
            ],
        })
    } else {
        json!({
            "title": "当前平台不支持独立提权 TUN 服务",
            "commands": [],
            "uninstallCommands": [],
        })
    }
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

    pub fn is_active(&self) -> bool {
        self.state.lock().map(|s| s.active).unwrap_or(false)
    }

    #[allow(dead_code)]
    pub fn active_params(&self) -> Option<TunParams> {
        self.state.lock().ok().and_then(|s| s.params.clone())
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

    #[cfg(target_os = "macos")]
    fn probe(&self) -> (bool, bool, bool) {
        let path = std::path::Path::new(MAC_SOCKET);
        let installed = path.exists();
        let running = installed && std::os::unix::net::UnixStream::connect(MAC_SOCKET).is_ok();
        let privileged = running
            && std::fs::metadata(path)
                .map(|m| {
                    use std::os::unix::fs::MetadataExt;
                    m.uid() == 0
                })
                .unwrap_or(false);
        (installed, running, privileged || running)
    }

    #[cfg(target_os = "windows")]
    fn probe(&self) -> (bool, bool, bool) {
        let output = std::process::Command::new("sc.exe")
            .args(["query", WINDOWS_SERVICE])
            .output();
        match output {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                let running = text.contains("RUNNING");
                (true, running, running)
            }
            _ => (false, false, false),
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    fn probe(&self) -> (bool, bool, bool) {
        (false, false, false)
    }

    pub fn status(&self) -> Value {
        let supported = self.is_supported();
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
        json!({
            "supported": supported,
            "platform": platform_name(),
            "installed": installed,
            "running": running,
            "privileged": privileged,
            "active": active,
            "socketPath": self.socket_path(),
            "message": message,
            "installHint": hint,
            "installPlan": install_plan(),
        })
    }

    pub fn start(
        &self,
        mixed_port: u16,
        dns_port: u16,
        fake_ip_range: &str,
    ) -> Result<(), String> {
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
            return Ok(());
        }
        let (_, running, _) = self.probe();
        if !running {
            return Err(UNINSTALLED_MESSAGE.into());
        }
        let body = json!({
            "mixedPort": params.mixed_port,
            "dnsPort": params.dns_port,
            "fakeIpRange": params.fake_ip_range,
        });
        let reply = platform_request("POST", "/start", Some(&body))?;
        if reply["ok"] != true {
            return Err("独立提权 TUN 服务拒绝启动".into());
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| "无法锁定 TUN 服务状态".to_string())?;
        state.active = true;
        state.params = Some(params);
        Ok(())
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
        let active = self.is_active();
        if !active {
            return Ok(());
        }
        let reply = platform_request("POST", "/stop", None)?;
        if reply["ok"] != true {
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
    let mut stream = UnixStream::connect(MAC_SOCKET)
        .map_err(|_| UNINSTALLED_MESSAGE.to_string())?;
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
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(&payload).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    stream
        .take(256 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    parse_reply(&bytes)
}

#[cfg(target_os = "windows")]
fn platform_request(method: &str, route: &str, body: Option<&Value>) -> Result<Value, String> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let token = std::env::var("LUMI_TUN_TOKEN").or_else(|_| {
        std::fs::read_to_string(r"C:\ProgramData\Lumi\tun.token").map(|s| s.trim().to_string())
    });
    let token = token.map_err(|_| UNINSTALLED_MESSAGE.to_string())?;
    let mut stream = TcpStream::connect(("127.0.0.1", WINDOWS_CONTROL_PORT))
        .map_err(|_| UNINSTALLED_MESSAGE.to_string())?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let payload = match body {
        Some(value) => serde_json::to_vec(value).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let head = format!(
        "{method} {route} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumi-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(&payload).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    stream
        .take(256 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    parse_reply(&bytes)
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
    fn dry_run_status_and_plan() {
        let client = TunServiceClient::with_dry_run(true);
        let status = client.status();
        assert_eq!(status["supported"], json!(cfg!(any(target_os = "macos", target_os = "windows"))));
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
            assert!(!status["installPlan"]["commands"].as_array().unwrap().is_empty());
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
            assert_eq!(client.status()["active"], json!(true));
            client.stop().unwrap();
            assert!(!client.is_active());
            assert_eq!(client.status()["active"], json!(false));
            client.stop().unwrap();
        }
    }

    #[test]
    fn non_dry_run_reports_missing_service() {
        if !cfg!(any(target_os = "macos", target_os = "windows")) {
            let client = TunServiceClient::with_dry_run(false);
            assert!(client.start(7890, 5353, DEFAULT_FAKEIP_RANGE).is_err());
            return;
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
}
