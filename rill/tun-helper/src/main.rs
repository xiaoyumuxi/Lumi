use lumi_tun_helper::{
    DEFAULT_SOCKET, HELPER_VERSION, StartParams, json_response, launchd_plist, parse_http_request,
    print_install_plan,
};
use serde_json::json;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Default)]
struct Runtime {
    tunnel: Option<platform::ActiveTunnel>,
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use lumi_tun_helper::{
        dns_apply_command, dns_restore_command, parse_default_route, route_cleanup_plan, route_plan,
        validate_fakeip_range,
    };
    use std::ffi::CStr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::Command;

    const AF_SYSTEM: libc::c_int = 32;
    const SYSPROTO_CONTROL: libc::c_int = 2;
    const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
    const UTUN_OPT_IFNAME: libc::c_int = 2;
    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [libc::c_char; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    pub struct ActiveTunnel {
        fd: OwnedFd,
        utun: String,
        cleanup: Vec<Vec<String>>,
        dns_restore: Vec<(String, Vec<String>)>,
    }

    fn run(cmd: &[String]) -> Result<(), String> {
        let Some((program, args)) = cmd.split_first() else {
            return Ok(());
        };
        let status = Command::new(program)
            .args(args)
            .status()
            .map_err(|e| format!("执行 {program} 失败: {e}"))?;
        if !status.success() {
            return Err(format!("命令失败: {}", cmd.join(" ")));
        }
        Ok(())
    }

    fn create_utun() -> Result<(OwnedFd, String), String> {
        // SAFETY: standard BSD control-socket setup with owned descriptor.
        unsafe {
            let raw = libc::socket(AF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL);
            if raw < 0 {
                return Err(format!(
                    "创建 utun 套接字失败: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let fd = OwnedFd::from_raw_fd(raw);
            let mut info = CtlInfo {
                ctl_id: 0,
                ctl_name: [0; 96],
            };
            for (i, b) in UTUN_CONTROL_NAME.iter().enumerate() {
                info.ctl_name[i] = *b as libc::c_char;
            }
            if libc::ioctl(fd.as_raw_fd(), CTLIOCGINFO, &mut info) < 0 {
                return Err(format!(
                    "获取 utun 控制 ID 失败: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let addr = SockaddrCtl {
                sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
                sc_family: AF_SYSTEM as u8,
                ss_sysaddr: 2,
                sc_id: info.ctl_id,
                sc_unit: 0,
                sc_reserved: [0; 5],
            };
            if libc::connect(
                fd.as_raw_fd(),
                &addr as *const SockaddrCtl as *const libc::sockaddr,
                std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
            ) < 0
            {
                return Err(format!(
                    "连接 utun 控制失败: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut name = [0u8; 32];
            let mut len = name.len() as libc::socklen_t;
            if libc::getsockopt(
                fd.as_raw_fd(),
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                name.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            ) < 0
            {
                return Err(format!(
                    "读取 utun 名称失败: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let utun = CStr::from_ptr(name.as_ptr() as *const libc::c_char)
                .to_string_lossy()
                .into_owned();
            Ok((fd, utun))
        }
    }

    fn parse_dns_servers(output: &str) -> Vec<String> {
        output
            .lines()
            .map(str::trim)
            .filter(|line| {
                !line.is_empty()
                    && !line.starts_with("There aren't any DNS Servers")
                    && line
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
            })
            .map(str::to_string)
            .collect()
    }

    fn services() -> Vec<String> {
        let Ok(out) = Command::new("/usr/sbin/networksetup")
            .args(["-listallnetworkservices"])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .skip(1)
            .map(str::trim)
            .filter(|name| {
                if name.is_empty() || name.starts_with('*') {
                    return false;
                }
                let lower = name.to_ascii_lowercase();
                !["vpn", "utun", "tailscale", "wireguard", "ipsec", "ppp", "bridge", "tun"]
                    .iter()
                    .any(|word| lower.contains(word))
            })
            .map(str::to_string)
            .collect()
    }

    fn start(params: &StartParams, binary: &str) -> Result<ActiveTunnel, String> {
        let _ = validate_fakeip_range(&params.fake_ip_range)?;
        let (fd, utun) = create_utun()?;
        let mut cleanup = Vec::new();
        let fail = |cleanup: &[Vec<String>], message: String| -> String {
            for cmd in cleanup.iter().rev() {
                let _ = run(cmd);
            }
            message
        };
        if let Ok(out) = Command::new("/sbin/route").args(["-n", "get", "default"]).output() {
            let (gateway, iface) = parse_default_route(&String::from_utf8_lossy(&out.stdout));
            eprintln!(
                "{}: saved default gateway={:?} interface={:?}",
                HELPER_VERSION, gateway, iface
            );
        }
        let plan = route_plan(&utun, &params.fake_ip_range, params.mtu)?;
        for cmd in &plan {
            if let Err(e) = run(cmd) {
                return Err(fail(&cleanup, e));
            }
            cleanup.push(cmd.clone());
        }
        let mut dns_restore: Vec<(String, Vec<String>)> = Vec::new();
        for service in services() {
            let out = Command::new("/usr/sbin/networksetup")
                .args(["-getdnsservers", &service])
                .output()
                .map_err(|e| e.to_string())?;
            let original = parse_dns_servers(&String::from_utf8_lossy(&out.stdout));
            if let Err(e) = run(&dns_apply_command(&service, "127.0.0.1")) {
                // Roll back partial DNS/route state.
                for (svc, saved) in dns_restore.iter().rev() {
                    let _ = run(&dns_restore_command(svc.as_str(), saved.as_slice()));
                }
                return Err(fail(&cleanup, e));
            }
            dns_restore.push((service, original));
        }
        let _ = binary;
        Ok(ActiveTunnel {
            fd,
            utun,
            cleanup,
            dns_restore,
        })
    }

    impl ActiveTunnel {
        pub fn name(&self) -> &str {
            &self.utun
        }

        pub fn stop(mut self) -> Result<(), String> {
            let mut first_error = None;
            for (svc, saved) in self.dns_restore.drain(..).rev() {
                if let Err(e) = run(&dns_restore_command(&svc, &saved)) {
                    first_error.get_or_insert(e);
                }
            }
            if let Ok(cleanup) = route_cleanup_plan(&self.utun, "198.18.0.0/15") {
                for cmd in cleanup {
                    if let Err(e) = run(&cmd) {
                        first_error.get_or_insert(e);
                    }
                }
            } else {
                for cmd in self.cleanup.iter().rev() {
                    let mut delete = cmd.clone();
                    if delete.first().map(String::as_str) == Some("route") {
                        if let Some(pos) = delete.iter().position(|a| a == "add") {
                            delete[pos] = "delete".into();
                        }
                        if let Err(e) = run(&delete) {
                            first_error.get_or_insert(e);
                        }
                    }
                }
            }
            // Closing the descriptor tears down the utun interface.
            let _ = self.fd.as_raw_fd();
            match first_error {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
    }

    pub fn start_tunnel(
        state: &mut Runtime,
        params: &StartParams,
        binary: &str,
    ) -> Result<serde_json::Value, String> {
        if let Some(old) = state.tunnel.take() {
            let _ = old.stop();
        }
        let active = start(params, binary)?;
        let utun = active.name().to_string();
        state.tunnel = Some(active);
        Ok(json!({
            "ok": true,
            "active": true,
            "platform": "macos",
            "utun": utun,
            "fakeIpRange": params.fake_ip_range,
        }))
    }

    pub fn stop_tunnel(state: &mut Runtime) -> Result<serde_json::Value, String> {
        if let Some(active) = state.tunnel.take() {
            active.stop()?;
        }
        Ok(json!({"ok": true, "active": false}))
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use lumi_tun_helper::{validate_fakeip_range, WINDOWS_CONTROL_PORT};
    use std::process::Command;

    pub struct ActiveTunnel {
        commands: Vec<Vec<String>>,
    }

    impl ActiveTunnel {
        fn start(params: &StartParams) -> Result<Self, String> {
            validate_fakeip_range(&params.fake_ip_range)?;
            let commands = vec![
                vec![
                    "netsh".into(),
                    "interface".into(),
                    "ip".into(),
                    "set".into(),
                    "address".into(),
                    "name=Lumi".into(),
                    "static".into(),
                    "198.18.0.1".into(),
                    "255.255.254.0".into(),
                ],
                vec![
                    "netsh".into(),
                    "interface".into(),
                    "ipv4".into(),
                    "add".into(),
                    "route".into(),
                    lumi_tun_helper::fakeip_network(&params.fake_ip_range)?,
                    "interface=Lumi".into(),
                    "metric=1".into(),
                ],
                vec![
                    "route".into(),
                    "add".into(),
                    "0.0.0.0".into(),
                    "mask".into(),
                    "128.0.0.0".into(),
                    "198.18.0.2".into(),
                    "metric".into(),
                    "1".into(),
                ],
                vec![
                    "route".into(),
                    "add".into(),
                    "128.0.0.0".into(),
                    "mask".into(),
                    "128.0.0.0".into(),
                    "198.18.0.2".into(),
                    "metric".into(),
                    "1".into(),
                ],
                vec![
                    "netsh".into(),
                    "interface".into(),
                    "ip".into(),
                    "set".into(),
                    "dns".into(),
                    "name=Lumi".into(),
                    "static".into(),
                    "127.0.0.1".into(),
                ],
            ];
            let mut applied = Vec::new();
            for cmd in commands {
                let status = Command::new(&cmd[0])
                    .args(&cmd[1..])
                    .status()
                    .map_err(|e| format!("执行 {} 失败: {e}", cmd[0]))?;
                if !status.success() {
                    for old in applied.iter().rev() {
                        let _ = Command::new(&old[0]).args(&old[1..]).status();
                    }
                    return Err(format!("命令失败: {}", cmd.join(" ")));
                }
                applied.push(cmd);
            }
            Ok(Self { commands: applied })
        }

        fn stop(self) -> Result<(), String> {
            let _ = Command::new("route")
                .args(["delete", "128.0.0.0", "mask", "128.0.0.0"])
                .status();
            let _ = Command::new("route")
                .args(["delete", "0.0.0.0", "mask", "128.0.0.0"])
                .status();
            let _ = Command::new("netsh")
                .args(["interface", "ip", "set", "dns", "name=Lumi", "dhcp"])
                .status();
            let _ = self.commands;
            Ok(())
        }
    }

    pub fn start_tunnel(
        state: &mut Runtime,
        params: &StartParams,
        _binary: &str,
    ) -> Result<serde_json::Value, String> {
        if let Some(old) = state.tunnel.take() {
            let _ = old.stop();
        }
        let active = ActiveTunnel::start(params)?;
        state.tunnel = Some(active);
        Ok(json!({
            "ok": true,
            "active": true,
            "platform": "windows",
            "adapter": "Lumi",
            "fakeIpRange": params.fake_ip_range,
        }))
    }

    pub fn stop_tunnel(state: &mut Runtime) -> Result<serde_json::Value, String> {
        if let Some(active) = state.tunnel.take() {
            active.stop()?;
        }
        Ok(json!({"ok": true, "active": false}))
    }

    pub fn control_port() -> u16 {
        WINDOWS_CONTROL_PORT
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    use super::*;

    pub struct ActiveTunnel;

    pub fn start_tunnel(
        _state: &mut Runtime,
        _params: &StartParams,
        _binary: &str,
    ) -> Result<serde_json::Value, String> {
        Err("当前平台不支持独立提权 TUN 服务".into())
    }

    pub fn stop_tunnel(_state: &mut Runtime) -> Result<serde_json::Value, String> {
        Err("当前平台不支持独立提权 TUN 服务".into())
    }
}

#[cfg(unix)]
async fn serve_unix(listen: &str, binary: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    if std::path::Path::new(listen).exists() {
        let _ = std::fs::remove_file(listen);
    }
    let listener = UnixListener::bind(listen).map_err(|e| format!("监听 {listen} 失败: {e}"))?;
    std::fs::set_permissions(listen, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| format!("设置套接字权限失败: {e}"))?;
    let runtime = Arc::new(Mutex::new(Runtime::default()));
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = terminate.recv() => break,
            accepted = listener.accept() => {
                let Ok((mut stream, _)) = accepted else { continue };
                let runtime = runtime.clone();
                let binary = binary.to_string();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    let read = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        stream.read(&mut buf),
                    ).await;
                    let Ok(Ok(n)) = read else { return };
                    let (status, payload) = handle_control(&buf[..n], &runtime, &binary).await;
                    let _ = stream.write_all(&json_response(status, &payload)).await;
                    let _ = stream.shutdown().await;
                });
            }
        }
    }
    let _ = std::fs::remove_file(listen);
    let mut guard = runtime.lock().await;
    let _ = platform::stop_tunnel(&mut guard);
    Ok(())
}

async fn handle_control(
    raw: &[u8],
    runtime: &Mutex<Runtime>,
    binary: &str,
) -> (&'static str, serde_json::Value) {
    let Ok((method, path, body)) = parse_http_request(raw) else {
        return ("400 Bad Request", json!({"ok": false, "error": "无效的控制请求"}));
    };
    match (method.as_str(), path.as_str()) {
        ("GET", "/health") => {
            let guard = runtime.lock().await;
            (
                "200 OK",
                json!({
                    "ok": true,
                    "service": "lumi-tun-helper",
                    "version": HELPER_VERSION,
                    "active": guard.tunnel.is_some(),
                    "platform": std::env::consts::OS,
                }),
            )
        }
        ("POST", "/start") => {
            let Ok(params) = StartParams::from_json(&body) else {
                return ("400 Bad Request", json!({"ok": false, "error": "无效的启动参数"}));
            };
            let mut guard = runtime.lock().await;
            match platform::start_tunnel(&mut guard, &params, binary) {
                Ok(value) => ("200 OK", value),
                Err(error) => ("500 Internal Server Error", json!({"ok": false, "error": error})),
            }
        }
        ("POST", "/stop") => {
            let mut guard = runtime.lock().await;
            match platform::stop_tunnel(&mut guard) {
                Ok(value) => ("200 OK", value),
                Err(error) => ("500 Internal Server Error", json!({"ok": false, "error": error})),
            }
        }
        _ => ("404 Not Found", json!({"ok": false, "error": "unknown control route"})),
    }
}

#[cfg(target_os = "windows")]
async fn serve_windows(binary: &str) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let token = std::env::var("LUMI_TUN_TOKEN").unwrap_or_else(|_| {
        std::fs::read_to_string(r"C:\ProgramData\Lumi\tun.token")
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    });
    if token.len() < 16 {
        return Err("TUN 控制 token 未配置".into());
    }
    let listener = TcpListener::bind(("127.0.0.1", platform::control_port()))
        .await
        .map_err(|e| format!("监听控制端口失败: {e}"))?;
    let runtime = Arc::new(Mutex::new(Runtime::default()));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            accepted = listener.accept() => {
                let Ok((mut stream, _)) = accepted else { continue };
                let runtime = runtime.clone();
                let binary = binary.to_string();
                let token = token.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    let Ok(Ok(n)) = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        stream.read(&mut buf),
                    ).await else { return };
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let authorized = text.lines().any(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("x-lumi-token:")
                            .is_some_and(|v| v.trim() == token)
                    });
                    if !authorized {
                        let _ = stream.write_all(&json_response("403 Forbidden", &json!({"ok": false}))).await;
                        return;
                    }
                    let (status, payload) = handle_control(&buf[..n], &runtime, &binary).await;
                    let _ = stream.write_all(&json_response(status, &payload)).await;
                    let _ = stream.shutdown().await;
                });
            }
        }
    }
    let mut guard = runtime.lock().await;
    let _ = platform::stop_tunnel(&mut guard);
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = pico_free_args(std::env::args().skip(1).collect());
    let binary = if args.is_empty() {
        "lumi-tun-helper".into()
    } else {
        args.remove(0)
    };
    let mut listen: Option<String> = None;
    let mut print_plan = false;
    let mut write_plist = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--print-install-plan" => print_plan = true,
            "--write-plist" => write_plist = true,
            "--listen" => {
                if i + 1 < args.len() {
                    listen = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--help" | "-h" => {
                println!(
                    "lumi-tun-helper\n  --listen PATH            控制套接字路径 (默认 {DEFAULT_SOCKET})\n  --print-install-plan     输出 LaunchDaemon plist 与安装/卸载命令\n  --write-plist            写入系统服务定义文件"
                );
                return;
            }
            _ => {}
        }
        i += 1;
    }
    if print_plan {
        print!("{}", print_install_plan(&binary, listen.as_deref()));
        return;
    }
    if write_plist {
        #[cfg(target_os = "macos")]
        {
            let path = lumi_tun_helper::PLIST_PATH;
            let content = launchd_plist(&binary, listen.as_deref());
            if let Err(e) = std::fs::write(path, content) {
                eprintln!("写入 {path} 失败: {e}");
                std::process::exit(1);
            }
            println!("已写入 {path}");
            return;
        }
        #[cfg(not(target_os = "macos"))]
        {
            eprintln!("当前平台不支持写入 plist");
            std::process::exit(1);
        }
    }
    #[cfg(unix)]
    {
        let path = listen.unwrap_or_else(|| DEFAULT_SOCKET.to_string());
        if let Err(e) = serve_unix(&path, &binary).await {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Err(e) = serve_windows(&binary).await {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

fn pico_free_args(raw: Vec<String>) -> Vec<String> {
    // args[0] is the binary path used by the plist template.
    let binary = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "lumi-tun-helper".into());
    let mut out = vec![binary];
    out.extend(raw);
    out
}
