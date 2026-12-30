//! Privileged TUN helper for Lumi.
//!
//! Runs as an independent system service (LaunchDaemon on macOS, Windows
//! Service on Windows). The unprivileged Lumi core talks to it over a protected
//! local control channel and never performs privileged network operations.
#![forbid(unsafe_op_in_unsafe_fn)]

use serde_json::{Value, json};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

#[cfg(windows)]
pub mod windows_routes;

pub const SERVICE_LABEL: &str = "com.lumi.tun";
pub const PLIST_PATH: &str = "/Library/LaunchDaemons/com.lumi.tun.plist";
pub const DEFAULT_SOCKET: &str = "/var/run/lumi-tun.sock";
pub const DEFAULT_FAKEIP_RANGE: &str = "198.18.0.0/15";
pub const WINDOWS_SERVICE: &str = "LumiTunService";
pub const WINDOWS_PIPE: &str = r"\\.\pipe\LumiTunService-v1";
pub const HELPER_VERSION: &str = concat!("lumi-tun-helper/", env!("CARGO_PKG_VERSION"));

/// Tailscale's CGNAT range. Routing it into the utun sends tailnet device
/// traffic into Rill's built-in `TAILSCALE` outbound instead of leaking to the
/// physical default route.
pub const TAILSCALE_CGNAT_CIDR: &str = "100.64.0.0/10";

/// macOS `utun` prepends a 4-byte big-endian address-family header to every
/// packet (`AF_INET` = 2, `AF_INET6` = 30).
pub const UTUN_AF_INET: u32 = 2;
pub const UTUN_AF_INET6: u32 = 30;

const DNS_FORWARD_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_TCP_IDLE: Duration = Duration::from_secs(10);
const DNS_FORWARD_CONCURRENCY: usize = 64;
const SOCKS_TIMEOUT: Duration = Duration::from_secs(10);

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
    if !(8..=32).contains(&prefix) {
        return Err("FakeIP 网段前缀必须在 /8 到 /32 之间".into());
    }
    // The allocator skips .0 network, .1 gateway(.2 reserved) and broadcast.
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = u32::from(addr) & mask;
    let broadcast = network | !mask;
    if (network as u64 + 3) > (broadcast as u64).saturating_sub(1) {
        return Err("FakeIP 网段过小，没有可分配地址".into());
    }
    // Validate against the real rill FakeIP allocator so helper and data plane
    // accept exactly the same ranges.
    rill::dns::FakeIpPool::from_cidrs(raw.trim(), rill::dns::fakeip::DEFAULT_V6_CIDR, 1)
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
    pub tailnet: bool,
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
        let range = match value.get("fakeIpRange") {
            None => DEFAULT_FAKEIP_RANGE,
            Some(v) => v.as_str().ok_or("无效的 FakeIP 网段")?,
        }
        .to_string();
        validate_fakeip_range(&range)?;
        let mtu = match value.get("mtu") {
            None => 1500,
            Some(v) => v
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or("无效的 MTU")?,
        };
        if !(1280..=9000).contains(&mtu) {
            return Err("无效的 MTU".into());
        }
        Ok(Self {
            mixed_port,
            dns_port,
            fake_ip_range: range,
            tailnet: match value.get("tailnet") {
                Some(v) => v.as_bool().ok_or("无效的 Tailscale 路由开关")?,
                None => true, // legacy macOS core always requests the CGNAT route
            },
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
    Ok((
        method,
        path,
        body.get(..length)
            .ok_or("无效的 UTF-8 请求体长度")?
            .to_string(),
    ))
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

fn fakeip_gateway_pair(network: Ipv4Addr) -> (Ipv4Addr, Ipv4Addr) {
    let base = u32::from(network);
    (
        Ipv4Addr::from(base.wrapping_add(1)),
        Ipv4Addr::from(base.wrapping_add(2)),
    )
}

/// Commands that configure the utun interface and the FakeIP + Tailscale CGNAT
/// routes. The physical default route is never replaced: proxy servers,
/// Hysteria2 QUIC, tailscale control/DERP and `lumi-tailscale` stay on the real
/// interface, so there is no routing loop and switching Wi-Fi/wired cannot leak
/// into the tunnel. Only destinations that Rill can restore/route are captured:
/// the configured FakeIP network and `100.64.0.0/10` (CGNAT -> TAILSCALE).
pub fn route_plan(utun: &str, fake_ip_range: &str, mtu: u16) -> Result<Vec<Vec<String>>, String> {
    let (network_addr, _) = validate_fakeip_range(fake_ip_range)?;
    let network = fakeip_network(fake_ip_range)?;
    let (gateway, peer) = fakeip_gateway_pair(network_addr);
    Ok(vec![
        vec![
            "ifconfig".into(),
            utun.into(),
            "inet".into(),
            gateway.to_string(),
            peer.to_string(),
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
            TAILSCALE_CGNAT_CIDR.into(),
            "-interface".into(),
            utun.into(),
        ],
    ])
}

/// Apply the same ownership decision to setup and cleanup on macOS.
pub fn restrict_tailnet(plan: &mut Vec<Vec<String>>, enabled: bool) {
    if !enabled {
        plan.retain(|cmd| !cmd.iter().any(|v| v == TAILSCALE_CGNAT_CIDR));
    }
}

pub fn route_cleanup_plan(utun: &str, fake_ip_range: &str) -> Result<Vec<Vec<String>>, String> {
    let network = fakeip_network(fake_ip_range)?;
    Ok(vec![
        vec![
            "route".into(),
            "-n".into(),
            "delete".into(),
            "-net".into(),
            TAILSCALE_CGNAT_CIDR.into(),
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

/// Strip the 4-byte BSD address-family header macOS prepends to every utun
/// packet before feeding the IP packet to the user-space stack.
pub fn utun_strip_header(packet: &[u8]) -> Option<&[u8]> {
    let family = u32::from_be_bytes(packet.get(..4)?.try_into().ok()?);
    let ip = packet.get(4..)?;
    let version = ip.first()? >> 4;
    match (family, version) {
        (UTUN_AF_INET, 4) | (UTUN_AF_INET6, 6) => Some(ip),
        _ => None,
    }
}

/// Prepend the 4-byte address-family header required by macOS utun to an IP
/// packet produced by the user-space stack.
pub fn utun_frame(packet: &[u8]) -> Option<Vec<u8>> {
    let header = match packet.first()? >> 4 {
        4 => UTUN_AF_INET.to_be_bytes(),
        6 => UTUN_AF_INET6.to_be_bytes(),
        _ => return None,
    };
    let mut frame = Vec::with_capacity(packet.len() + 4);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(packet);
    Some(frame)
}

/// Send one DNS message to `upstream` over a throwaway UDP socket and return
/// the reply. Never touches the system resolver, so it cannot loop back into
/// the local TUN DNS listener.
pub async fn forward_dns_packet(
    upstream: SocketAddr,
    query: &[u8],
    wait: Duration,
) -> io::Result<Vec<u8>> {
    let bind = if upstream.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(upstream).await?;
    socket.send(query).await?;
    let mut buf = vec![0u8; 65535];
    let n = timeout(wait, socket.recv(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS 上游响应超时"))??;
    Ok(buf[..n].to_vec())
}

/// Serve the loopback DNS listener over UDP, forwarding every query to Rill's
/// built-in DNS upstream (`127.0.0.1:<dns_port>`).
pub async fn serve_dns_udp(socket: UdpSocket, upstream: SocketAddr) -> io::Result<()> {
    let socket = Arc::new(socket);
    let permits = Arc::new(Semaphore::new(DNS_FORWARD_CONCURRENCY));
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
            received = socket.recv_from(&mut buf) => {
                let (n, from) = received?;
                let Ok(permit) = permits.clone().try_acquire_owned() else { continue };
                let query = buf[..n].to_vec();
                let socket = socket.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Ok(answer) =
                        forward_dns_packet(upstream, &query, DNS_FORWARD_TIMEOUT).await
                    {
                        let _ = socket.send_to(&answer, from).await;
                    }
                });
            }
        }
    }
}

/// Serve the loopback DNS listener over TCP (RFC 1035 length-prefixed). The
/// query payload is forwarded over UDP to Rill's built-in DNS upstream.
pub async fn serve_dns_tcp(listener: TcpListener, upstream: SocketAddr) -> io::Result<()> {
    let permits = Arc::new(Semaphore::new(DNS_FORWARD_CONCURRENCY));
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let Ok(permit) = permits.clone().try_acquire_owned() else { continue };
                tasks.spawn(async move {
                    let _permit = permit;
                    let _ = serve_dns_tcp_conn(stream, upstream, |_, answer|answer).await;
                });
            }
        }
    }
}

pub async fn serve_dns_tcp_conn(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    upstream: SocketAddr,
    filter: impl Fn(&[u8], Vec<u8>) -> Vec<u8>,
) -> io::Result<()> {
    serve_dns_tcp_with_local(stream, upstream, |_| None, filter).await
}

/// Answer the current Windows resolver challenge locally, before any upstream I/O.
pub async fn serve_dns_tcp_with_local(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    upstream: SocketAddr,
    local: impl Fn(&[u8]) -> Option<Vec<u8>>,
    filter: impl Fn(&[u8], Vec<u8>) -> Vec<u8>,
) -> io::Result<()> {
    loop {
        let mut len = [0u8; 2];
        match timeout(DNS_TCP_IDLE, stream.read_exact(&mut len)).await {
            Ok(Ok(_)) => {}
            _ => return Ok(()),
        }
        let len = u16::from_be_bytes(len) as usize;
        if !(12..=4096).contains(&len) {
            return Ok(());
        }
        let mut query = vec![0u8; len];
        timeout(DNS_TCP_IDLE, stream.read_exact(&mut query)).await??;
        let answer = match local(&query) {
            Some(answer) => answer,
            None => filter(
                &query,
                forward_dns_packet(upstream, &query, DNS_FORWARD_TIMEOUT).await?,
            ),
        };
        let size = u16::try_from(answer.len()).map_err(|_| io::ErrorKind::InvalidData)?;
        stream.write_all(&size.to_be_bytes()).await?;
        stream.write_all(&answer).await?;
        stream.flush().await?;
    }
}

/// No-auth SOCKS5 CONNECT (RFC 1928) to `target` on an established stream.
pub async fn socks5_connect(stream: &mut TcpStream, target: SocketAddr) -> io::Result<()> {
    negotiate_no_auth(stream).await?;
    let mut request = Vec::with_capacity(22);
    request.extend_from_slice(&[5, 1, 0]);
    match target {
        SocketAddr::V4(v4) => {
            request.push(1);
            request.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            request.push(4);
            request.extend_from_slice(&v6.ip().octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    timeout(SOCKS_TIMEOUT, stream.write_all(&request)).await??;
    let bound = read_socks_reply(stream).await?;
    let _ = bound;
    Ok(())
}

/// No-auth SOCKS5 UDP ASSOCIATE; returns the relay address replies must be
/// sent to (and expects the caller to keep the control stream open).
pub async fn socks5_udp_associate(stream: &mut TcpStream) -> io::Result<SocketAddr> {
    negotiate_no_auth(stream).await?;
    // UDP ASSOCIATE with an unspecified client address.
    let request = [5u8, 3, 0, 1, 0, 0, 0, 0, 0, 0];
    timeout(SOCKS_TIMEOUT, stream.write_all(&request)).await??;
    read_socks_reply(stream).await
}

/// Check the mixed listener without allocating a UDP relay or dialing a target.
/// A TCP-only outbound may legitimately refuse UDP ASSOCIATE (REP 7).
pub async fn probe_socks5(port: u16) -> io::Result<()> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    negotiate_no_auth(&mut stream).await
}

async fn negotiate_no_auth(stream: &mut TcpStream) -> io::Result<()> {
    timeout(SOCKS_TIMEOUT, stream.write_all(&[5, 1, 0])).await??;
    let mut method = [0u8; 2];
    timeout(SOCKS_TIMEOUT, stream.read_exact(&mut method)).await??;
    if method != [5, 0] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 无认证协商被拒绝",
        ));
    }
    Ok(())
}

/// Read a SOCKS5 reply (VER REP RSV ATYP BND.ADDR BND.PORT).
async fn read_socks_reply(stream: &mut TcpStream) -> io::Result<SocketAddr> {
    let mut head = [0u8; 4];
    timeout(SOCKS_TIMEOUT, stream.read_exact(&mut head)).await??;
    if head[0] != 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "无效的 SOCKS5 应答",
        ));
    }
    if head[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 请求失败 (REP={})", head[1]),
        ));
    }
    let host = match head[3] {
        1 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            IpAddr::from(octets)
        }
        4 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            IpAddr::from(octets)
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let name = String::from_utf8(name)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "无效的 SOCKS5 地址"))?;
            tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .next()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "无法解析 SOCKS5 绑定地址")
                })?
                .ip()
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "无效的 SOCKS5 地址类型",
            ));
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(SocketAddr::new(host, u16::from_be_bytes(port)))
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

/// Only account SIDs, never SDDL aliases or interpolated access rules.
pub fn windows_user_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let mut parts = rest.split('-');
    (0..4).all(|_| {
        parts
            .next()
            .is_some_and(|p| p.parse::<u32>().is_ok_and(|n| n.to_string() == p))
    }) && parts.next().is_none()
}

const FRAME_LIMIT: usize = 8192;
pub async fn read_control_frame(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> io::Result<Value> {
    let len = stream.read_u32().await? as usize;
    if !(1..=FRAME_LIMIT).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}
pub async fn write_control_frame(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    value: &Value,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > FRAME_LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await
}

pub const WINTUN_AMD64_SHA256: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

pub fn windows_install_plan() -> Value {
    json!({
        "title": "Windows 10 19041+ x64，管理员 Windows PowerShell 手动安装（IPv4）",
        "commands": [
            r"# 请先用桌面用户运行 whoami /user，记录本人 SID。管理员新建 C:\Program Files\LumiTun；仅 SYSTEM 和管理员可写，拒绝链接、重解析点、已有不可信目录。",
            r"# 放入经独立可信发布摘要或签名验证的 lumi-tun-helper.exe，不能验证时停止。不要提权运行下载目录、应用目录或开发目录中的程序。",
            "# 仅使用 https://www.wintun.net/builds/wintun-0.14.1.zip，先核对 SHA256 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51，再将 bin/amd64/wintun.dll 放在同一受保护目录。",
            "& {",
            r"$ErrorActionPreference = 'Stop'; $dir = 'C:\Program Files\LumiTun'; $exe = Join-Path $dir 'lumi-tun-helper.exe'; $dll = Join-Path $dir 'wintun.dll'",
            r"foreach ($p in @('C:\Program Files',$dir,$exe,$dll)) { if ((Get-Item -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point' } }",
            r"foreach ($p in @('C:\Program Files',$dir,$exe,$dll)) { $acl = Get-Acl -LiteralPath $p; $trusted = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'); if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw 'Untrusted owner' }; foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) { if ($ace.AccessControlType -eq 'Allow' -and -not ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ($ace.FileSystemRights -band 0x500D0156) -and $ace.IdentityReference.Value -notin $trusted) { throw 'Untrusted writer' } } }",
            format!("if ((Get-FileHash -Algorithm SHA256 -LiteralPath $dll).Hash -ne '{WINTUN_AMD64_SHA256}' -or (Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') {{ throw 'Invalid Wintun' }}"),
            r"$hash = Read-Host 'Trusted helper SHA256'; if ($hash -notmatch '^[a-fA-F0-9]{64}$' -or (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash -ne $hash) { throw 'Invalid helper' }",
            r"$sid = Read-Host 'Lumi desktop user SID'; if ($sid -notmatch '^S-1-5-21-([0-9]+-){3}[0-9]+$') { throw 'Invalid SID' }",
            r#"New-Service -Name LumiTunService -BinaryPathName ('"' + $exe + '" --service ' + $sid) -StartupType Manual -ErrorAction Stop"#,
            "Start-Service -Name LumiTunService",
            "}",
            "# 以后重启需管理员 Start-Service。仅当 Rill 子进程及隧道探测通过后 active 才为 true；不替换默认路由或物理网卡 DNS。",
        ],
        "uninstallCommands": [
            "Stop-Service -Name LumiTunService -ErrorAction Stop",
            r"if ((Get-Service LumiTunService).Status -eq 'Stopped') { & ([Environment]::SystemDirectory + '\sc.exe') delete LumiTunService }",
            "# 确认已停止并删除服务后，仅移除本次安装的两个文件，不删除共享系统驱动。",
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
        for key in ["commands", "uninstallCommands"] {
            out.push_str(if key == "commands" {
                "Windows 10 19041+ x64 管理员 Windows PowerShell 安装（IPv4）:\n"
            } else {
                "\n卸载:\n"
            });
            for command in plan[key]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                out.push_str(command);
                out.push('\n');
            }
        }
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
        for bad in [
            "not-a-cidr",
            "198.18.0.0",
            "198.18.0.0/33",
            "198.18.0.0/7",
            "2001:db8::/32",
            "10.0.0.0/31",
            "10.0.0.0/29x",
        ] {
            assert!(validate_fakeip_range(bad).is_err(), "{bad}");
        }
        assert!(validate_fakeip_range("10.77.0.0/29").is_ok());
        assert_eq!(fakeip_network("198.18.1.7/15").unwrap(), "198.18.0.0/15");
    }

    #[test]
    fn http_request_parsing() {
        let raw = b"POST /start HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
        let (method, path, body) = parse_http_request(raw).unwrap();
        assert_eq!(
            (method.as_str(), path.as_str(), body.as_str()),
            ("POST", "/start", "{}")
        );

        let get = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let (method, path, body) = parse_http_request(get).unwrap();
        assert_eq!(
            (method.as_str(), path.as_str(), body.as_str()),
            ("GET", "/health", "")
        );

        assert!(
            parse_http_request(b"POST /start HTTP/1.1\r\nContent-Length: 10\r\n\r\n{}").is_err()
        );
        assert!(parse_http_request(b"broken").is_err());
    }

    #[test]
    fn mac_setup_and_cleanup_respect_tailnet_ownership() {
        for mut commands in [
            route_plan("utun4", DEFAULT_FAKEIP_RANGE, 1500).unwrap(),
            route_cleanup_plan("utun4", DEFAULT_FAKEIP_RANGE).unwrap(),
        ] {
            restrict_tailnet(&mut commands, true);
            assert_eq!(commands.len(), 3);
            restrict_tailnet(&mut commands, false);
            assert_eq!(commands.len(), 2);
            assert!(!commands.iter().flatten().any(|s| s == TAILSCALE_CGNAT_CIDR));
            assert!(commands.iter().flatten().any(|s| s == DEFAULT_FAKEIP_RANGE));
        }
    }

    #[test]
    fn tailnet_flag_is_explicit_and_backwards_compatible() {
        let parse = |v: Value| StartParams::from_json(&v.to_string());
        assert!(
            parse(json!({"mixedPort":7890,"dnsPort":5353}))
                .unwrap()
                .tailnet
        );
        assert!(
            !parse(json!({"mixedPort":7890,"dnsPort":5353,"tailnet":false}))
                .unwrap()
                .tailnet
        );
        assert!(parse(json!({"mixedPort":7890,"dnsPort":5353,"tailnet":"false"})).is_err());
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
            r#"{"mixedPort":7890,"dnsPort":5353,"mtu":65536}"#,
            r#"{"mixedPort":7890,"dnsPort":5353,"fakeIpRange":true}"#,
            r#"not-json"#,
        ] {
            assert!(StartParams::from_json(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn route_and_cleanup_plan_cover_fakeip_and_tailscale_cgnat() {
        let plan = route_plan("utun7", "198.18.0.0/15", 1500).unwrap();
        assert_eq!(
            plan[0],
            vec![
                "ifconfig",
                "utun7",
                "inet",
                "198.18.0.1",
                "198.18.0.2",
                "mtu",
                "1500",
                "up"
            ]
        );
        let rendered: Vec<String> = plan.iter().map(|c| c.join(" ")).collect();
        assert!(
            rendered
                .iter()
                .any(|c| c.contains("198.18.0.0/15") && c.contains("utun7"))
        );
        assert!(
            rendered
                .iter()
                .any(|c| c.contains("100.64.0.0/10") && c.contains("utun7"))
        );
        // Never take over the default route: proxy/QUIC/tailscale control stay
        // on the physical interface.
        assert!(
            rendered
                .iter()
                .all(|c| !c.contains("0.0.0.0/1") && !c.contains("128.0.0.0/1"))
        );
        let cleanup = route_cleanup_plan("utun7", "198.18.0.0/15").unwrap();
        let rendered_cleanup: Vec<String> = cleanup.iter().map(|c| c.join(" ")).collect();
        assert_eq!(rendered_cleanup.len(), 3);
        assert!(
            rendered_cleanup
                .iter()
                .all(|c| c.contains("delete") || c.contains("down"))
        );
        assert!(rendered_cleanup.iter().any(|c| c.contains("100.64.0.0/10")));
        assert!(rendered_cleanup.iter().any(|c| c.contains("198.18.0.0/15")));
        assert!(rendered_cleanup.last().unwrap().contains("utun7 down"));
        assert!(route_plan("utun7", "bad", 1500).is_err());

        // A custom range derives its gateway pair from the network address and
        // is cleaned up with the same remembered range.
        let custom = route_plan("utun3", "10.77.0.0/29", 1400).unwrap();
        assert_eq!(
            custom[0],
            vec![
                "ifconfig",
                "utun3",
                "inet",
                "10.77.0.1",
                "10.77.0.2",
                "mtu",
                "1400",
                "up"
            ]
        );
        let rendered_custom: Vec<String> = custom.iter().map(|c| c.join(" ")).collect();
        assert!(rendered_custom.iter().any(|c| c.contains("10.77.0.0/29")));
        assert!(rendered_custom.iter().any(|c| c.contains("100.64.0.0/10")));
        let custom_cleanup = route_cleanup_plan("utun3", "10.77.0.0/29").unwrap();
        let rendered_custom_cleanup: Vec<String> =
            custom_cleanup.iter().map(|c| c.join(" ")).collect();
        assert!(
            rendered_custom_cleanup
                .iter()
                .any(|c| c.contains("10.77.0.0/29"))
        );
        assert!(
            rendered_custom_cleanup
                .iter()
                .any(|c| c.contains("100.64.0.0/10"))
        );
    }

    #[test]
    fn utun_header_round_trip_and_short_packet_boundaries() {
        let ipv4 = [
            0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 198, 18, 0, 3,
        ];
        let framed = utun_frame(&ipv4).unwrap();
        assert_eq!(&framed[..4], &[0, 0, 0, 2]);
        assert_eq!(utun_strip_header(&framed), Some(&ipv4[..]));

        let ipv6 = [
            0x60u8, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let framed6 = utun_frame(&ipv6).unwrap();
        assert_eq!(&framed6[..4], &[0, 0, 0, 30]);
        assert_eq!(utun_strip_header(&framed6), Some(&ipv6[..]));

        // Short packets and family/version mismatches are rejected.
        assert!(utun_frame(&[]).is_none());
        assert!(utun_frame(&[0x00]).is_none());
        assert!(utun_frame(&[0x50]).is_none());
        assert!(utun_strip_header(&[]).is_none());
        assert!(utun_strip_header(&[0, 0, 0]).is_none());
        assert!(utun_strip_header(&[0, 0, 0, 2]).is_none());
        assert!(utun_strip_header(&[0, 0, 0, 2, 0x60]).is_none());
        assert!(utun_strip_header(&[0, 0, 0, 30, 0x45]).is_none());
        assert!(utun_strip_header(&[0, 0, 0, 99, 0x45]).is_none());
        assert!(utun_strip_header(&[0, 0, 0, 2, 0x00]).is_none());
    }

    fn dns_reply(query: &[u8]) -> Vec<u8> {
        // Minimal A reply: echo id/flags + question, one A record 127.0.0.9.
        let mut reply = query.to_vec();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[6] = 0;
        reply[7] = 1;
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 9]);
        reply
    }

    fn dns_query() -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["demo", "invalid"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        query
    }

    async fn mock_dns(upstream: UdpSocket) {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, from)) = upstream.recv_from(&mut buf).await else {
                return;
            };
            let _ = upstream.send_to(&dns_reply(&buf[..n]), from).await;
        }
    }

    #[tokio::test]
    async fn dns_forwarder_udp_and_tcp_end_to_end() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let mock = tokio::spawn(mock_dns(upstream));

        // UDP listener on an ephemeral port forwarding to the mock upstream.
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let udp_task = tokio::spawn(serve_dns_udp(udp, upstream_addr));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let query = dns_query();
        client.send_to(&query, udp_addr).await.unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let expected = dns_reply(&query);
        assert_eq!(&buf[..n], &expected[..]);

        // TCP listener: length-prefixed query in, length-prefixed reply out.
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        let tcp_task = tokio::spawn(serve_dns_tcp(tcp, upstream_addr));
        let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
        stream
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&query).await.unwrap();
        let mut len = [0u8; 2];
        timeout(Duration::from_secs(2), stream.read_exact(&mut len))
            .await
            .unwrap()
            .unwrap();
        let mut answer = vec![0u8; u16::from_be_bytes(len) as usize];
        timeout(Duration::from_secs(2), stream.read_exact(&mut answer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer, expected);

        // A second sequential query on the same TCP connection still works.
        stream
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&query).await.unwrap();
        timeout(Duration::from_secs(2), stream.read_exact(&mut len))
            .await
            .unwrap()
            .unwrap();
        let mut again = vec![0u8; u16::from_be_bytes(len) as usize];
        timeout(Duration::from_secs(2), stream.read_exact(&mut again))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again, expected);

        udp_task.abort();
        tcp_task.abort();
        mock.abort();
        let _ = udp_task.await;
        let _ = tcp_task.await;
    }

    #[tokio::test]
    async fn socks5_probe_works_without_udp_and_rejects_failed_negotiation() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        for method in [0, 0xff] {
            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut hello = [0; 3];
                stream.read_exact(&mut hello).await.unwrap();
                assert_eq!(hello, [5, 1, 0]);
                stream.write_all(&[5, method]).await.unwrap();
                assert_eq!(stream.read(&mut hello).await.unwrap(), 0);
            };
            let (result, ()) = tokio::join!(probe_socks5(port), server);
            assert_eq!(result.is_ok(), method == 0);
        }
    }

    #[tokio::test]
    async fn socks5_connect_and_udp_associate_helpers() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = [0u8; 3];
            stream.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut head = [0u8; 4];
            stream.read_exact(&mut head).await.unwrap();
            assert_eq!(head, [5, 1, 0, 1]);
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest, &[198, 18, 0, 5, 0x01, 0xbb]);
            // Success reply with bound loopback.
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90])
                .await
                .unwrap();
            // Wait for the client to close.
            let mut buf = [0u8; 1];
            let _ = stream.read(&mut buf).await;
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        socks5_connect(&mut client, "198.18.0.5:443".parse().unwrap())
            .await
            .unwrap();
        drop(client);
        server.await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = [0u8; 3];
            stream.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            stream.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x12, 0x34])
                .await
                .unwrap();
            let mut buf = [0u8; 1];
            let _ = stream.read(&mut buf).await;
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let relay = socks5_udp_associate(&mut client).await.unwrap();
        assert_eq!(relay, "127.0.0.1:4660".parse().unwrap());
        drop(client);
        server.await.unwrap();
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
        let cmds = win["commands"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(cmds.contains(r#"'"' + $exe + '" --service ' + $sid"#));
        assert!(cmds.contains(WINTUN_AMD64_SHA256));
        assert!(cmds.contains("New-Service -Name LumiTunService"));
        assert!(!cmds.contains("LUMI_TUN_HELPER_BIN"));
        assert!(
            win["uninstallCommands"][1]
                .as_str()
                .unwrap()
                .contains("delete LumiTunService")
        );
    }
    #[test]
    fn only_numeric_account_sids_are_accepted() {
        assert!(windows_user_sid("S-1-5-21-1-2-3-1001"));
        for sid in [
            "WD",
            "S-1-5-18",
            "S-1-5-21-1-2-3-4)(A;;GA;;;WD",
            "S-1-5-21-1-2-3-4294967296",
        ] {
            assert!(!windows_user_sid(sid));
        }
    }
    #[tokio::test]
    async fn framed_control_handles_fragmentation_and_bounds() {
        let (mut tx, mut rx) = tokio::io::duplex(2);
        let value = json!({"op":"/prepare","params":{"dnsPort":5353}});
        let (write, read) = tokio::join!(
            write_control_frame(&mut tx, &value),
            read_control_frame(&mut rx)
        );
        write.unwrap();
        assert_eq!(read.unwrap(), value);
        assert!(read_control_frame(&mut &[0xff; 4][..]).await.is_err());
        assert!(
            read_control_frame(&mut &[0, 0, 0, 3, b'{'][..])
                .await
                .is_err()
        );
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
