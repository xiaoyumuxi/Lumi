//! Privileged TUN helper for Lumi.
//!
//! Runs as an independent system service (LaunchDaemon on macOS, Windows
//! Service on Windows). The unprivileged Lumi core talks to it over a protected
//! local control channel and never performs privileged network operations.
#![forbid(unsafe_op_in_unsafe_fn)]

use serde_json::{Value, json};
use std::net::Ipv4Addr;

pub const SERVICE_LABEL: &str = "com.lumi.tun";
pub const PLIST_PATH: &str = "/Library/LaunchDaemons/com.lumi.tun.plist";
pub const DEFAULT_SOCKET: &str = "/var/run/lumi-tun.sock";
pub const DEFAULT_FAKEIP_RANGE: &str = "198.18.0.0/15";
pub const WINDOWS_SERVICE: &str = "LumiTunService";
pub const WINDOWS_CONTROL_PORT: u16 = 47891;
pub const HELPER_VERSION: &str = concat!("lumi-tun-helper/", env!("CARGO_PKG_VERSION"));

/// Parse an IPv4 CIDR (`a.b.c.d/prefix`) used by the FakeIP pool.
/// Mirrors `rill::dns::FakeIpPool` requirements: network + gateway + broadcast
/// addresses must leave at least one usable FakeIP address.
pub fn validate_fakeip_range(raw: &str) -> Result<(Ipv4Addr, u8), String> {
    let (addr, prefix) = raw
        .trim()
        .split_once('/')
        .ok_or_else(|| "FakeIP 网段必须为 IPv4 CIDR".to_string())?;
    let addr: Ipv4Addr = addr
        .parse()
        .map_err(|_| "FakeIP 网段必须为 IPv4 CIDR".to_string())?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| "FakeIP 网段前缀无效".to_string())?;
    if prefix > 32 || prefix < 8 {
        return Err("FakeIP 网段前缀必须在 /8 到 /32 之间".into());
    }
    // The allocator skips .0 network, .1 gateway(.2 reserved) and broadcast.
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let network = u32::from(addr) & mask;
    let broadcast = network | !mask;
    if (network as u64 + 3) > (broadcast as u64).saturating_sub(1) {
        return Err("FakeIP 网段过小，没有可分配地址".into());
    }
    // Validate against the real rill FakeIP allocator so helper and data plane
    // accept exactly the same ranges.
    rill::dns::FakeIpPool::from_cidrs(
        raw.trim(),
        rill::dns::fakeip::DEFAULT_V6_CIDR,
        1,
    )
    .map_err(|e| format!("FakeIP 网段无效: {e}"))?;
    Ok((Ipv4Addr::from(network), prefix))
}

pub fn fakeip_network(raw: &str) -> Result<String, String> {
    let (network, prefix) = validate_fakeip_range(raw)?;
    Ok(format!("{network}/{prefix}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartParams {
    pub mixed_port: u16,
    pub dns_port: u16,
    pub fake_ip_range: String,
    pub mtu: u16,
}

impl StartParams {
    pub fn from_json(body: &str) -> Result<Self, String> {
        let value: Value = if body.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(body).map_err(|_| "控制请求不是合法 JSON".to_string())?
        };
        let mixed_port = value
            .get("mixedPort")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .filter(|p| *p != 0)
            .ok_or("无效的 mixedPort")?;
        let dns_port = value
            .get("dnsPort")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .filter(|p| *p != 0)
            .ok_or("无效的 dnsPort")?;
        if mixed_port == dns_port {
            return Err("mixedPort 与 dnsPort 不能相同".into());
        }
        let range = value
            .get("fakeIpRange")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| DEFAULT_FAKEIP_RANGE.to_string());
        validate_fakeip_range(&range)?;
        let mtu = value
            .get("mtu")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(1500);
        if !(1280..=9000).contains(&mtu) {
            return Err("无效的 MTU".into());
        }
        Ok(Self {
            mixed_port,
            dns_port,
            fake_ip_range: range,
            mtu,
        })
    }
}

/// Minimal HTTP/1.1 request parser for the local control channel.
/// Returns `(method, path, body)`.
pub fn parse_http_request(raw: &[u8]) -> Result<(String, String, String), String> {
    const MAX: usize = 64 * 1024;
    if raw.len() > MAX {
        return Err("控制请求过大".into());
    }
    let text = std::str::from_utf8(raw).map_err(|_| "控制请求不是 UTF-8".to_string())?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "控制请求缺少 HTTP 头".to_string())?;
    let mut lines = head.split("\r\n");
    let request = lines.next().ok_or("缺少请求行")?;
    let mut parts = request.split_whitespace();
    let method = parts.next().ok_or("缺少请求方法")?.to_string();
    let path = parts.next().ok_or("缺少请求路径")?.to_string();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err("不支持的 HTTP 版本".into());
    }
    let mut length = 0usize;
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("content-length") {
            length = value
                .trim()
                .parse()
                .map_err(|_| "无效的 Content-Length".to_string())?;
        }
    }
    if body.len() < length {
        return Err("请求体不完整".into());
    }
    if length > MAX {
        return Err("控制请求过大".into());
    }
    Ok((method, path, body[..length].to_string()))
}

pub fn json_response(status: &str, body: &Value) -> Vec<u8> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(&payload);
    out
}

/// Commands that configure the utun interface, FakeIP route and split default
/// routes. The original default gateway stays untouched (`0.0.0.0/1` and
/// `128.0.0.0/1` take precedence over the default route).
pub fn route_plan(utun: &str, fake_ip_range: &str, mtu: u16) -> Result<Vec<Vec<String>>, String> {
    let network = fakeip_network(fake_ip_range)?;
    Ok(vec![
        vec![
            "ifconfig".into(),
            utun.into(),
            "inet".into(),
            "198.18.0.1".into(),
            "198.18.0.2".into(),
            "mtu".into(),
            mtu.to_string(),
            "up".into(),
        ],
        vec![
            "route".into(),
            "-n".into(),
            "add".into(),
            "-net".into(),
            network,
            "-interface".into(),
            utun.into(),
        ],
        vec![
            "route".into(),
            "-n".into(),
            "add".into(),
            "-net".into(),
            "0.0.0.0/1".into(),
            "-interface".into(),
            utun.into(),
        ],
        vec![
            "route".into(),
            "-n".into(),
            "add".into(),
            "-net".into(),
            "128.0.0.0/1".into(),
            "-interface".into(),
            utun.into(),
        ],
    ])
}

pub fn route_cleanup_plan(utun: &str, fake_ip_range: &str) -> Result<Vec<Vec<String>>, String> {
    let network = fakeip_network(fake_ip_range)?;
    Ok(vec![
        vec![
            "route".into(),
            "-n".into(),
            "delete".into(),
            "-net".into(),
            "128.0.0.0/1".into(),
        ],
        vec![
            "route".into(),
            "-n".into(),
            "delete".into(),
            "-net".into(),
            "0.0.0.0/1".into(),
        ],
        vec![
            "route".into(),
            "-n".into(),
            "delete".into(),
            "-net".into(),
            network,
        ],
        vec!["ifconfig".into(), utun.into(), "down".into()],
    ])
}

/// Plan for setting and restoring DNS servers on each active service.
pub fn dns_apply_command(service: &str, server: &str) -> Vec<String> {
    vec![
        "networksetup".into(),
        "-setdnsservers".into(),
        service.into(),
        server.into(),
    ]
}

pub fn dns_restore_command(service: &str, original: &[String]) -> Vec<String> {
    let mut cmd = vec![
        "networksetup".into(),
        "-setdnsservers".into(),
        service.into(),
    ];
    if original.is_empty() {
        cmd.push("Empty".into());
    } else {
        cmd.extend(original.iter().cloned());
    }
    cmd
}

/// Read the default route (`route -n get default` output) and return
/// `(gateway, interface)`.
pub fn parse_default_route(output: &str) -> (Option<String>, Option<String>) {
    let mut gateway = None;
    let mut interface = None;
    for line in output.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("gateway:") {
            gateway = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("interface:") {
            interface = Some(rest.trim().to_string());
        }
    }
    (gateway, interface)
}

pub fn launchd_plist(binary: &str, listen: Option<&str>) -> String {
    let mut args = format!("    <string>{}</string>\n", xml_escape(binary));
    if let Some(path) = listen {
        args.push_str("    <string>--listen</string>\n");
        args.push_str(&format!("    <string>{}</string>\n", xml_escape(path)));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{SERVICE_LABEL}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n{args}  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <true/>\n\
  <key>StandardOutPath</key>\n\
  <string>/var/log/lumi-tun-helper.log</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>/var/log/lumi-tun-helper.log</string>\n\
</dict>\n\
</plist>\n"
    )
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn macos_install_plan() -> Value {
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
}

pub fn windows_install_plan() -> Value {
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
}

pub fn other_install_plan() -> Value {
    json!({
        "title": "当前平台不支持独立提权 TUN 服务",
        "commands": [],
        "uninstallCommands": [],
    })
}

pub fn print_install_plan(binary: &str, listen: Option<&str>) -> String {
    let mut out = String::new();
    #[cfg(target_os = "macos")]
    {
        out.push_str(&launchd_plist(binary, listen));
        out.push_str("\n# 安装命令:\n#   sudo install -m 0755 lumi-tun-helper /usr/local/libexec/lumi-tun-helper\n");
        out.push_str("#   sudo /usr/local/libexec/lumi-tun-helper --write-plist\n");
        out.push_str(&format!(
            "#   sudo launchctl bootstrap system {PLIST_PATH}\n\n# 卸载命令:\n"
        ));
        out.push_str(&format!(
            "#   sudo launchctl bootout system {PLIST_PATH}\n#   sudo rm -f {PLIST_PATH} /usr/local/libexec/lumi-tun-helper {DEFAULT_SOCKET}\n"
        ));
    }
    #[cfg(target_os = "windows")]
    {
        let _ = (binary, listen);
        let plan = windows_install_plan();
        out.push_str(&format!(
            "Windows Service ({WINDOWS_SERVICE}):\n  {}\n  {}\n\n卸载:\n  {}\n  {}\n",
            plan["commands"][0].as_str().unwrap_or(""),
            plan["commands"][1].as_str().unwrap_or(""),
            plan["uninstallCommands"][0].as_str().unwrap_or(""),
            plan["uninstallCommands"][1].as_str().unwrap_or(""),
        ));
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (binary, listen);
        out.push_str("当前平台不支持独立提权 TUN 服务\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fakeip_range_validation() {
        assert_eq!(
            validate_fakeip_range("198.18.0.0/15").unwrap(),
            (Ipv4Addr::new(198, 18, 0, 0), 15)
        );
        for bad in ["not-a-cidr", "198.18.0.0", "198.18.0.0/33", "198.18.0.0/7", "2001:db8::/32", "10.0.0.0/31", "10.0.0.0/29x"] {
            assert!(validate_fakeip_range(bad).is_err(), "{bad}");
        }
        assert!(validate_fakeip_range("10.77.0.0/29").is_ok());
        assert_eq!(
            fakeip_network("198.18.1.7/15").unwrap(),
            "198.18.0.0/15"
        );
    }

    #[test]
    fn http_request_parsing() {
        let raw = b"POST /start HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
        let (method, path, body) = parse_http_request(raw).unwrap();
        assert_eq!((method.as_str(), path.as_str(), body.as_str()), ("POST", "/start", "{}"));

        let get = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let (method, path, body) = parse_http_request(get).unwrap();
        assert_eq!((method.as_str(), path.as_str(), body.as_str()), ("GET", "/health", ""));

        assert!(parse_http_request(b"POST /start HTTP/1.1\r\nContent-Length: 10\r\n\r\n{}").is_err());
        assert!(parse_http_request(b"broken").is_err());
    }

    #[test]
    fn start_params_validation() {
        let ok = StartParams::from_json(
            r#"{"mixedPort":7890,"dnsPort":5353,"fakeIpRange":"198.18.0.0/15","mtu":1400}"#,
        )
        .unwrap();
        assert_eq!(ok.mixed_port, 7890);
        assert_eq!(ok.dns_port, 5353);
        assert_eq!(ok.fake_ip_range, "198.18.0.0/15");
        assert_eq!(ok.mtu, 1400);
        let defaults = StartParams::from_json(r#"{"mixedPort":7890,"dnsPort":5353}"#).unwrap();
        assert_eq!(defaults.fake_ip_range, DEFAULT_FAKEIP_RANGE);
        for bad in [
            r#"{"mixedPort":0,"dnsPort":5353}"#,
            r#"{"mixedPort":7890,"dnsPort":7890}"#,
            r#"{"mixedPort":7890,"dnsPort":5353,"fakeIpRange":"nope"}"#,
            r#"{"mixedPort":7890,"dnsPort":5353,"mtu":10}"#,
            r#"not-json"#,
        ] {
            assert!(StartParams::from_json(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn route_and_cleanup_plan_cover_fakeip_and_split_default() {
        let plan = route_plan("utun7", "198.18.0.0/15", 1500).unwrap();
        assert_eq!(
            plan[0],
            vec!["ifconfig", "utun7", "inet", "198.18.0.1", "198.18.0.2", "mtu", "1500", "up"]
        );
        let rendered: Vec<String> = plan.iter().map(|c| c.join(" ")).collect();
        assert!(rendered.iter().any(|c| c.contains("198.18.0.0/15") && c.contains("utun7")));
        assert!(rendered.iter().any(|c| c.contains("0.0.0.0/1") && c.contains("utun7")));
        assert!(rendered.iter().any(|c| c.contains("128.0.0.0/1") && c.contains("utun7")));
        let cleanup = route_cleanup_plan("utun7", "198.18.0.0/15").unwrap();
        let rendered_cleanup: Vec<String> = cleanup.iter().map(|c| c.join(" ")).collect();
        assert!(rendered_cleanup.iter().all(|c| c.contains("delete") || c.contains("down")));
        assert_eq!(rendered_cleanup.len(), 4);
        assert!(route_plan("utun7", "bad", 1500).is_err());
    }

    #[test]
    fn dns_plan_and_default_route_parsing() {
        assert_eq!(
            dns_apply_command("Wi-Fi", "127.0.0.1").join(" "),
            "networksetup -setdnsservers Wi-Fi 127.0.0.1"
        );
        assert_eq!(
            dns_restore_command("Wi-Fi", &[]).join(" "),
            "networksetup -setdnsservers Wi-Fi Empty"
        );
        assert_eq!(
            dns_restore_command("Wi-Fi", &["1.1.1.1".into(), "8.8.8.8".into()]).join(" "),
            "networksetup -setdnsservers Wi-Fi 1.1.1.1 8.8.8.8"
        );
        let (gw, iface) = parse_default_route(
            "   route to: default\n        gateway: 192.168.1.1\n    interface: en0\n",
        );
        assert_eq!(gw.as_deref(), Some("192.168.1.1"));
        assert_eq!(iface.as_deref(), Some("en0"));
    }

    #[test]
    fn launchd_plist_and_service_templates() {
        let plist = launchd_plist("/usr/local/libexec/lumi-tun-helper", None);
        assert!(plist.contains("<key>Label</key>"));
        assert!(plist.contains("<string>com.lumi.tun</string>"));
        assert!(plist.contains("/usr/local/libexec/lumi-tun-helper"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
        assert!(PLIST_PATH.ends_with("/Library/LaunchDaemons/com.lumi.tun.plist"));
        let custom = launchd_plist("/bin/helper", Some("/tmp/x.sock"));
        assert!(custom.contains("--listen") && custom.contains("/tmp/x.sock"));

        let mac = macos_install_plan();
        let commands: Vec<&str> = mac["commands"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(commands.iter().any(|c| c.contains("launchctl bootstrap")));
        let uninstall: Vec<&str> = mac["uninstallCommands"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(uninstall.iter().any(|c| c.contains("launchctl bootout")));
        assert!(uninstall.iter().any(|c| c.contains("rm -f")));

        let win = windows_install_plan();
        let wcmd = win["commands"][0].as_str().unwrap();
        assert!(wcmd.contains("sc.exe create LumiTunService"));
        assert!(win["uninstallCommands"][1]
            .as_str()
            .unwrap()
            .contains("sc.exe delete LumiTunService"));
    }

    #[test]
    fn json_response_layout() {
        let out = json_response("200 OK", &json!({"ok": true}));
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Length: 11\r\n"));
        assert!(text.ends_with("\r\n\r\n{\"ok\":true}"));
    }
}
