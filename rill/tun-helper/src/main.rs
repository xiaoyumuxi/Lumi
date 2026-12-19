#[cfg(target_os = "macos")]
use lumi_tun_helper::launchd_plist;
use lumi_tun_helper::{
    DEFAULT_SOCKET, HELPER_VERSION, StartParams, json_response, parse_http_request,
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
    use futures_util::{SinkExt, StreamExt};
    use lumi_tun_helper::{
        dns_apply_command, dns_restore_command, forward_dns_packet, parse_default_route,
        route_cleanup_plan, route_plan, serve_dns_tcp, serve_dns_udp, socks5_connect,
        socks5_udp_associate, utun_frame, utun_strip_header, validate_fakeip_range,
    };
    use netstack_smoltcp::{
        StackBuilder, TcpListener as StackTcpListener, TcpStream as StackTcpStream,
        udp::{ReadHalf as UdpRead, UdpMsg},
    };
    use rill::socks::Target;
    use std::{
        collections::HashMap,
        ffi::CStr,
        fs::File,
        io::{self, Read, Write},
        net::{IpAddr, Ipv4Addr, SocketAddr},
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        process::Command,
        sync::Mutex,
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, Interest, copy_bidirectional},
        net::{TcpListener, TcpStream, UdpSocket},
        sync::{Semaphore, mpsc},
        task::{JoinHandle, JoinSet},
        time::{sleep, timeout},
    };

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

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    const MAX_TCP_FLOWS: usize = 512;
    const MAX_UDP_FLOWS: usize = 128;
    const MAX_DNS_QUERIES: usize = 64;
    const UDP_QUEUE: usize = 16;
    const UDP_IDLE: Duration = Duration::from_secs(60);
    const DNS_PORT: u16 = 53;
    const DNS_FORWARD_TIMEOUT: Duration = Duration::from_secs(5);

    struct DataPlaneConfig {
        mixed_port: u16,
        dns_port: u16,
        mtu: u16,
    }

    pub struct ActiveTunnel {
        /// Duplicate of the utun descriptor kept until route/DNS cleanup has
        /// finished; the data-plane task owns the other duplicate.
        fd: OwnedFd,
        utun: String,
        fake_ip_range: String,
        tasks: Vec<JoinHandle<io::Result<()>>>,
        dns_restore: Vec<(String, Vec<String>)>,
    }

    fn dup_owned(fd: &OwnedFd) -> Result<OwnedFd, String> {
        let raw = unsafe { libc::dup(fd.as_raw_fd()) };
        if raw < 0 {
            return Err(format!(
                "复制 utun 描述符失败: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    fn set_nonblocking(fd: &OwnedFd) -> Result<(), String> {
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(format!(
                "设置 utun 非阻塞模式失败: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn rollback_routes(applied: &[Vec<String>]) {
        for cmd in applied.iter().rev() {
            let undo = match cmd.first().map(String::as_str) {
                Some("ifconfig") if cmd.len() >= 2 => {
                    vec!["ifconfig".to_string(), cmd[1].clone(), "down".to_string()]
                }
                Some("route") => {
                    let mut delete = cmd.clone();
                    if let Some(pos) = delete.iter().position(|a| a == "add") {
                        delete[pos] = "delete".into();
                    }
                    delete
                }
                _ => continue,
            };
            let _ = run(&undo);
        }
    }

    fn restore_dns(saved: &[(String, Vec<String>)]) {
        for (svc, original) in saved.iter().rev() {
            let _ = run(&dns_restore_command(svc, original));
        }
        flush_dns_cache();
    }

    /// Best-effort macOS DNS cache flush so FakeIP answers apply immediately
    /// on start and never linger after the tunnel stops.
    fn flush_dns_cache() {
        let _ = Command::new("/usr/bin/dscacheutil")
            .arg("-flushcache")
            .output();
    }

    async fn start_data_plane(
        file: std::fs::File,
        config: DataPlaneConfig,
    ) -> Result<JoinHandle<io::Result<()>>, String> {
        // SAFETY: `file` owns a valid non-blocking utun descriptor for the
        // entire lifetime of the AsyncFd.
        let tun = unsafe { tokio::io::unix::AsyncFd::register(file) }
            .map_err(|e| format!("注册 utun 异步描述符失败: {e}"))?;
        Ok(tokio::spawn(run_data_plane(tun, config)))
    }

    async fn run_data_plane(
        tun: tokio::io::unix::AsyncFd<std::fs::File>,
        config: DataPlaneConfig,
    ) -> io::Result<()> {
        let (stack, Some(runner), Some(udp), Some(tcp)) = StackBuilder::default()
            .enable_tcp(true)
            .enable_udp(true)
            .tcp_recv_buffer_size(65536)
            .tcp_send_buffer_size(65536)
            .mtu(config.mtu as usize)
            .build()?
        else {
            return Err(io::Error::other("用户态协议栈初始化不完整"));
        };
        let (mut sink, mut packets) = stack.split();
        let (udp_read, mut udp_write) = udp.split();
        let (replies, mut reply_queue) = mpsc::channel::<UdpMsg>(256);
        let mixed_port = config.mixed_port;
        let dns_port = config.dns_port;
        tokio::select! {
            result = runner => result,
            result = serve_tcp(tcp, mixed_port) => result,
            result = serve_udp(udp_read, mixed_port, dns_port, replies) => result,
            result = async {
                while let Some(msg) = reply_queue.recv().await {
                    if udp_write.send(msg).await.is_err() {
                        break;
                    }
                }
                Ok::<(), io::Error>(())
            } => result,
            result = async {
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = tun.async_io(Interest::READABLE, |mut f| f.read(&mut buf)).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    let Some(ip) = utun_strip_header(&buf[..n]) else { continue };
                    if let Err(e) = sink.send(ip.to_vec()).await
                        && e.kind() != io::ErrorKind::InvalidInput
                    {
                        return Err(e);
                    }
                }
            } => result,
            result = async {
                while let Some(packet) = packets.next().await {
                    let packet = packet?;
                    let Some(frame) = utun_frame(&packet) else { continue };
                    let n = tun.async_io(Interest::WRITABLE, |mut f| f.write(&frame)).await?;
                    if n != frame.len() {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                }
                Ok::<(), io::Error>(())
            } => result,
        }
    }

    async fn serve_tcp(mut listener: StackTcpListener, mixed_port: u16) -> io::Result<()> {
        let mut tasks: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
                flow = listener.next() => {
                    let Some((stream, _src, dst)) = flow else { return Ok(()) };
                    if tasks.len() >= MAX_TCP_FLOWS { continue; }
                    tasks.spawn(async move {
                        let _ = forward_tcp(stream, dst, mixed_port).await;
                    });
                }
            }
        }
    }

    async fn forward_tcp(
        mut stream: StackTcpStream,
        dst: SocketAddr,
        mixed_port: u16,
    ) -> io::Result<()> {
        let mut remote = timeout(CONNECT_TIMEOUT, async {
            let mut remote = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed_port)).await?;
            socks5_connect(&mut remote, dst).await?;
            Ok::<_, io::Error>(remote)
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 CONNECT 超时"))??;
        copy_bidirectional(&mut stream, &mut remote).await?;
        Ok(())
    }

    async fn serve_udp(
        mut rx: UdpRead,
        mixed_port: u16,
        dns_port: u16,
        replies: mpsc::Sender<UdpMsg>,
    ) -> io::Result<()> {
        let mut tasks: JoinSet<()> = JoinSet::new();
        #[allow(clippy::type_complexity)]
        let flows: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let flow_permits = Arc::new(Semaphore::new(MAX_UDP_FLOWS));
        let dns_permits = Arc::new(Semaphore::new(MAX_DNS_QUERIES));
        let upstream_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dns_port);
        loop {
            tokio::select! {
                Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
                packet = rx.next() => {
                    let Some((data, src, dst)) = packet else { return Ok(()) };
                    if dst.port() == DNS_PORT {
                        let Ok(permit) = dns_permits.clone().try_acquire_owned() else { continue };
                        let replies = replies.clone();
                        let query = data;
                        tasks.spawn(async move {
                            let _permit = permit;
                            if let Ok(answer) =
                                forward_dns_packet(upstream_dns, &query, DNS_FORWARD_TIMEOUT).await
                            {
                                let _ = replies.send((answer, dst, src)).await;
                            }
                        });
                        continue;
                    }
                    let key = (src, dst);
                    let queued = {
                        let map = flows.lock().unwrap_or_else(|e| e.into_inner());
                        match map.get(&key) {
                            Some(tx) => !matches!(
                                tx.try_send(data.clone()),
                                Err(mpsc::error::TrySendError::Closed(_))
                            ),
                            None => false,
                        }
                    };
                    if queued {
                        continue;
                    }
                    let Ok(permit) = flow_permits.clone().try_acquire_owned() else { continue };
                    let (tx, mut queue) = mpsc::channel::<Vec<u8>>(UDP_QUEUE);
                    let _ = tx.try_send(data);
                    {
                        let mut map = flows.lock().unwrap_or_else(|e| e.into_inner());
                        map.insert(key, tx);
                    }
                    let replies = replies.clone();
                    let flows = flows.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let _ = udp_flow(src, dst, mixed_port, &mut queue, replies).await;
                        let mut map = flows.lock().unwrap_or_else(|e| e.into_inner());
                        map.remove(&key);
                    });
                }
            }
        }
    }

    async fn udp_flow(
        src: SocketAddr,
        dst: SocketAddr,
        mixed_port: u16,
        queue: &mut mpsc::Receiver<Vec<u8>>,
        replies: mpsc::Sender<UdpMsg>,
    ) -> io::Result<()> {
        let mut control = timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((Ipv4Addr::LOCALHOST, mixed_port)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 UDP ASSOCIATE 连接超时"))??;
        let relay = timeout(CONNECT_TIMEOUT, socks5_udp_associate(&mut control))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 UDP ASSOCIATE 超时"))??;
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let target = Target::from(dst);
        let mut buf = vec![0u8; 65535];
        let mut control_buf = [0u8; 64];
        loop {
            tokio::select! {
                _ = sleep(UDP_IDLE) => return Ok(()),
                data = queue.recv() => {
                    let Some(data) = data else { return Ok(()) };
                    let packet = target.packet([0, 0, 0], &data);
                    socket.send_to(&packet, relay).await?;
                }
                received = socket.recv_from(&mut buf) => {
                    let (n, from) = received?;
                    if from != relay { continue; }
                    let Some((_target, payload)) = rill::socks::datagram(&buf[..n]) else { continue };
                    let _ = replies.try_send((payload.to_vec(), dst, src));
                }
                closed = control.read(&mut control_buf) => {
                    match closed {
                        Ok(0) | Err(_) => return Ok(()),
                        Ok(_) => {}
                    }
                }
            }
        }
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
                ![
                    "vpn",
                    "utun",
                    "tailscale",
                    "wireguard",
                    "ipsec",
                    "ppp",
                    "bridge",
                    "tun",
                ]
                .iter()
                .any(|word| lower.contains(word))
            })
            .map(str::to_string)
            .collect()
    }

    async fn start(params: &StartParams) -> Result<ActiveTunnel, String> {
        validate_fakeip_range(&params.fake_ip_range)?;
        let (fd, utun) = create_utun()?;
        let keep = dup_owned(&fd)?;
        set_nonblocking(&fd)?;
        let file = File::from(fd);
        if let Ok(out) = Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
        {
            let (gateway, iface) = parse_default_route(&String::from_utf8_lossy(&out.stdout));
            eprintln!("{HELPER_VERSION}: saved default gateway={gateway:?} interface={iface:?}");
        }
        let plan = route_plan(&utun, &params.fake_ip_range, params.mtu)?;
        let mut applied: Vec<Vec<String>> = Vec::new();
        for cmd in &plan {
            if let Err(e) = run(cmd) {
                rollback_routes(&applied);
                return Err(e);
            }
            applied.push(cmd.clone());
        }

        // Bind the loopback DNS listeners (UDP + TCP) before touching system
        // DNS so a busy 127.0.0.1:53 never leaves partial state behind.
        let dns_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DNS_PORT);
        let dns_udp = match UdpSocket::bind(dns_addr).await {
            Ok(socket) => socket,
            Err(e) => {
                rollback_routes(&applied);
                return Err(format!(
                    "绑定本机 DNS 转发端口 127.0.0.1:53 (UDP) 失败，可能被其他 DNS 服务占用: {e}"
                ));
            }
        };
        let dns_tcp = match TcpListener::bind(dns_addr).await {
            Ok(listener) => listener,
            Err(e) => {
                drop(dns_udp);
                rollback_routes(&applied);
                return Err(format!(
                    "绑定本机 DNS 转发端口 127.0.0.1:53 (TCP) 失败，可能被其他 DNS 服务占用: {e}"
                ));
            }
        };

        let mut dns_restore: Vec<(String, Vec<String>)> = Vec::new();
        for service in services() {
            let out = match Command::new("/usr/sbin/networksetup")
                .args(["-getdnsservers", &service])
                .output()
            {
                Ok(out) => out,
                Err(e) => {
                    restore_dns(&dns_restore);
                    drop(dns_udp);
                    drop(dns_tcp);
                    rollback_routes(&applied);
                    return Err(format!("读取 {service} 的 DNS 配置失败: {e}"));
                }
            };
            let original = parse_dns_servers(&String::from_utf8_lossy(&out.stdout));
            if let Err(e) = run(&dns_apply_command(&service, "127.0.0.1")) {
                restore_dns(&dns_restore);
                drop(dns_udp);
                drop(dns_tcp);
                rollback_routes(&applied);
                return Err(e);
            }
            dns_restore.push((service, original));
        }
        flush_dns_cache();

        let upstream = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), params.dns_port);
        let mut tasks: Vec<JoinHandle<io::Result<()>>> = vec![
            tokio::spawn(serve_dns_udp(dns_udp, upstream)),
            tokio::spawn(serve_dns_tcp(dns_tcp, upstream)),
        ];
        let config = DataPlaneConfig {
            mixed_port: params.mixed_port,
            dns_port: params.dns_port,
            mtu: params.mtu,
        };
        match start_data_plane(file, config).await {
            Ok(task) => tasks.push(task),
            Err(e) => {
                for task in &tasks {
                    task.abort();
                }
                for task in tasks {
                    let _ = task.await;
                }
                restore_dns(&dns_restore);
                rollback_routes(&applied);
                return Err(e);
            }
        }
        Ok(ActiveTunnel {
            fd: keep,
            utun,
            fake_ip_range: params.fake_ip_range.clone(),
            tasks,
            dns_restore,
        })
    }

    impl ActiveTunnel {
        pub fn name(&self) -> &str {
            &self.utun
        }

        pub async fn stop(mut self) -> Result<(), String> {
            // Stop the data plane and DNS forwarder first so sockets close
            // while the utun interface is still present for cleanup.
            let tasks = std::mem::take(&mut self.tasks);
            for task in &tasks {
                task.abort();
            }
            for task in tasks {
                let _ = task.await;
            }
            let mut first_error = None;
            for (svc, saved) in self.dns_restore.drain(..).rev() {
                if let Err(e) = run(&dns_restore_command(&svc, &saved)) {
                    first_error.get_or_insert(e);
                }
            }
            flush_dns_cache();
            match route_cleanup_plan(&self.utun, &self.fake_ip_range) {
                Ok(plan) => {
                    for cmd in plan {
                        if let Err(e) = run(&cmd) {
                            first_error.get_or_insert(e);
                        }
                    }
                }
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
            // Dropping the last utun descriptor tears down the interface.
            drop(self.fd);
            match first_error {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
    }

    pub async fn start_tunnel(
        state: &mut Runtime,
        params: &StartParams,
        _binary: &str,
    ) -> Result<serde_json::Value, String> {
        if let Some(old) = state.tunnel.take() {
            let _ = old.stop().await;
        }
        let active = start(params).await?;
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

    pub async fn stop_tunnel(state: &mut Runtime) -> Result<serde_json::Value, String> {
        if let Some(active) = state.tunnel.take() {
            active.stop().await?;
        }
        Ok(json!({"ok": true, "active": false}))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use netstack_smoltcp::smoltcp::wire::{
            IpAddress, Ipv4Address, Ipv4Packet, TcpPacket, UdpPacket,
        };
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixDatagram;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::UnixDatagram as TokioUnixDatagram,
        };

        fn fake_tun_pair() -> io::Result<(File, TokioUnixDatagram)> {
            let (fd, peer) = UnixDatagram::pair()?;
            fd.set_nonblocking(true)?;
            peer.set_nonblocking(true)?;
            let owned = unsafe { OwnedFd::from_raw_fd(fd.into_raw_fd()) };
            Ok((File::from(owned), TokioUnixDatagram::from_std(peer)?))
        }

        async fn recv_ip_frame(peer: &TokioUnixDatagram) -> io::Result<Vec<u8>> {
            let mut buf = vec![0u8; 65536];
            let n = timeout(Duration::from_secs(3), peer.recv(&mut buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "等待 utun 数据帧超时"))??;
            assert_eq!(&buf[..4], &[0, 0, 0, 2], "utun 头应为 AF_INET");
            Ok(buf[4..n].to_vec())
        }

        async fn send_ip_frame(peer: &TokioUnixDatagram, packet: &[u8]) -> io::Result<()> {
            let frame = utun_frame(packet).expect("valid IP packet");
            peer.send(&frame).await?;
            Ok(())
        }

        /// Minimal no-auth SOCKS5 server: records CONNECT targets and echoes
        /// every payload byte back on the same stream.
        async fn mock_socks_tcp(listener: TcpListener, seen: Arc<Mutex<Vec<SocketAddr>>>) {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut hello = [0u8; 3];
                    if stream.read_exact(&mut hello).await.is_err() {
                        return;
                    }
                    let _ = stream.write_all(&[5, 0]).await;
                    let mut head = [0u8; 4];
                    if stream.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    if head != [5, 1, 0, 1] {
                        return;
                    }
                    let mut addr = [0u8; 4];
                    let mut port = [0u8; 2];
                    if stream.read_exact(&mut addr).await.is_err()
                        || stream.read_exact(&mut port).await.is_err()
                    {
                        return;
                    }
                    seen.lock().unwrap().push(SocketAddr::new(
                        IpAddr::from(addr),
                        u16::from_be_bytes(port),
                    ));
                    if stream
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        }

        /// Minimal no-auth SOCKS5 UDP ASSOCIATE server: echoes each datagram
        /// back through the SOCKS5 UDP header.
        async fn mock_socks_udp(listener: TcpListener, seen: Arc<Mutex<Vec<SocketAddr>>>) {
            while let Ok((mut control, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut hello = [0u8; 3];
                    if control.read_exact(&mut hello).await.is_err() {
                        return;
                    }
                    let _ = control.write_all(&[5, 0]).await;
                    let mut req = [0u8; 10];
                    if control.read_exact(&mut req).await.is_err()
                        || req != [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]
                    {
                        return;
                    }
                    let Ok(relay) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
                        return;
                    };
                    let port = relay.local_addr().unwrap().port();
                    let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
                    reply.extend_from_slice(&port.to_be_bytes());
                    if control.write_all(&reply).await.is_err() {
                        return;
                    }
                    let mut buf = vec![0u8; 65535];
                    let mut control_buf = [0u8; 1];
                    loop {
                        tokio::select! {
                            closed = control.read(&mut control_buf) => {
                                if !matches!(closed, Ok(n) if n > 0) { return; }
                            }
                            received = relay.recv_from(&mut buf) => {
                                let Ok((n, from)) = received else { return };
                                let Some((target, payload)) = rill::socks::datagram(&buf[..n]) else { continue };
                                if let rill::socks::Host::Ip(ip) = target.host {
                                    seen.lock().unwrap().push(SocketAddr::new(ip, target.port));
                                }
                                let response = target.packet([0, 0, 0], payload);
                                let _ = relay.send_to(&response, from).await;
                            }
                        }
                    }
                });
            }
        }

        #[tokio::test]
        async fn data_plane_forwards_tcp_through_socks5_with_utun_header() -> io::Result<()> {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let mixed_port = listener.local_addr()?.port();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let server = tokio::spawn(mock_socks_tcp(listener, seen.clone()));
            let (file, peer) = fake_tun_pair()?;
            let tun =
                unsafe { tokio::io::unix::AsyncFd::register(file) }.map_err(io::Error::from)?;
            let task = tokio::spawn(run_data_plane(
                tun,
                DataPlaneConfig {
                    mixed_port,
                    dns_port: 9,
                    mtu: 1500,
                },
            ));

            let fake_ip = [198u8, 18, 0, 5];
            let mut packet = vec![
                0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, fake_ip[0], fake_ip[1],
                fake_ip[2], fake_ip[3], 0x12, 0x34, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2,
                0x40, 0, 0, 0, 0, 0,
            ];
            let dst = IpAddress::v4(fake_ip[0], fake_ip[1], fake_ip[2], fake_ip[3]);
            let checksum = |frame: &mut [u8], dst: IpAddress| {
                Ipv4Packet::new_unchecked(&mut frame[..]).fill_checksum();
                TcpPacket::new_unchecked(&mut frame[20..])
                    .fill_checksum(&IpAddress::v4(10, 0, 0, 2), &dst);
            };
            checksum(&mut packet, dst);
            send_ip_frame(&peer, &packet).await?;

            let syn_ip = recv_ip_frame(&peer).await?;
            let syn = TcpPacket::new_checked(&syn_ip[20..]).unwrap();
            assert!(
                syn.syn() && syn.ack() && !syn.rst(),
                "协议栈应以 SYN-ACK 应答"
            );
            packet[28..32].copy_from_slice(&syn.seq_number().0.wrapping_add(1).to_be_bytes());
            packet[27] = 2;
            packet[33] = 0x18;
            packet.extend_from_slice(b"hello");
            packet[3] = packet.len() as u8;
            checksum(&mut packet, dst);
            send_ip_frame(&peer, &packet).await?;

            let mut reply = Vec::new();
            while reply.len() < 5 {
                let ip = recv_ip_frame(&peer).await?;
                let segment = TcpPacket::new_checked(&ip[20..]).unwrap();
                assert!(!segment.rst(), "协议栈不应 RST");
                reply.extend_from_slice(segment.payload());
            }
            assert_eq!(&reply[..5], b"hello");
            assert_eq!(*seen.lock().unwrap(), vec![SocketAddr::from((fake_ip, 80))]);

            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            server.abort();
            Ok(())
        }

        #[tokio::test]
        async fn data_plane_forwards_udp_through_socks5_associate() -> io::Result<()> {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let mixed_port = listener.local_addr()?.port();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let server = tokio::spawn(mock_socks_udp(listener, seen.clone()));
            let (file, peer) = fake_tun_pair()?;
            let tun =
                unsafe { tokio::io::unix::AsyncFd::register(file) }.map_err(io::Error::from)?;
            let task = tokio::spawn(run_data_plane(
                tun,
                DataPlaneConfig {
                    mixed_port,
                    dns_port: 9,
                    mtu: 1500,
                },
            ));

            let fake_ip = [198u8, 18, 0, 9];
            let payload = b"ping";
            let mut packet = vec![
                0x45,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                64,
                17,
                0,
                0,
                10,
                0,
                0,
                2,
                fake_ip[0],
                fake_ip[1],
                fake_ip[2],
                fake_ip[3],
                0x13,
                0x88,
                0x01,
                0xBB,
                0,
                8 + payload.len() as u8,
                0,
                0,
            ];
            packet.extend_from_slice(payload);
            let total = packet.len() as u16;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            Ipv4Packet::new_unchecked(&mut packet[..]).fill_checksum();
            send_ip_frame(&peer, &packet).await?;

            let ip = recv_ip_frame(&peer).await?;
            let ipv4 = Ipv4Packet::new_checked(&ip[..]).unwrap();
            assert_eq!(
                ipv4.src_addr(),
                Ipv4Address::new(fake_ip[0], fake_ip[1], fake_ip[2], fake_ip[3])
            );
            assert_eq!(ipv4.dst_addr(), Ipv4Address::new(10, 0, 0, 2));
            let udp = UdpPacket::new_checked(ipv4.payload()).unwrap();
            assert_eq!((udp.src_port(), udp.dst_port()), (443, 5000));
            assert_eq!(udp.payload(), payload);
            assert_eq!(
                *seen.lock().unwrap(),
                vec![SocketAddr::from((fake_ip, 443))]
            );

            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            server.abort();
            Ok(())
        }

        #[tokio::test]
        async fn data_plane_forwards_udp_port_53_to_dns_upstream() -> io::Result<()> {
            // Mock Rill built-in DNS at `dns_port`.
            let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let dns_port = upstream.local_addr()?.port();
            let dns_task = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, from)) = upstream.recv_from(&mut buf).await {
                    let mut answer = buf[..n].to_vec();
                    if answer.len() >= 4 {
                        answer[2] = 0x81;
                        answer[3] = 0x80;
                    }
                    let _ = upstream.send_to(&answer, from).await;
                }
            });
            let (file, peer) = fake_tun_pair()?;
            let tun =
                unsafe { tokio::io::unix::AsyncFd::register(file) }.map_err(io::Error::from)?;
            let task = tokio::spawn(run_data_plane(
                tun,
                DataPlaneConfig {
                    mixed_port: 9,
                    dns_port,
                    mtu: 1500,
                },
            ));

            let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in ["a", "test"] {
                query.push(label.len() as u8);
                query.extend_from_slice(label.as_bytes());
            }
            query.push(0);
            query.extend_from_slice(&1u16.to_be_bytes());
            query.extend_from_slice(&1u16.to_be_bytes());

            let mut packet = vec![
                0x45,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                64,
                17,
                0,
                0,
                10,
                0,
                0,
                2,
                10,
                0,
                0,
                1,
                0x15,
                0xb3,
                0,
                53,
                0,
                8 + query.len() as u8,
                0,
                0,
            ];
            packet.extend_from_slice(&query);
            let total = packet.len() as u16;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            Ipv4Packet::new_unchecked(&mut packet[..]).fill_checksum();
            send_ip_frame(&peer, &packet).await?;

            let ip = recv_ip_frame(&peer).await?;
            let ipv4 = Ipv4Packet::new_checked(&ip[..]).unwrap();
            assert_eq!(ipv4.src_addr(), Ipv4Address::new(10, 0, 0, 1));
            assert_eq!(ipv4.dst_addr(), Ipv4Address::new(10, 0, 0, 2));
            let udp = UdpPacket::new_checked(ipv4.payload()).unwrap();
            assert_eq!((udp.src_port(), udp.dst_port()), (53, 5555));
            assert_eq!(&udp.payload()[..4], &[0x12, 0x34, 0x81, 0x80]);
            assert_eq!(&udp.payload()[12..], &query[12..]);

            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            dns_task.abort();
            Ok(())
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use lumi_tun_helper::{WINDOWS_CONTROL_PORT, validate_fakeip_range};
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
            let mut applied: Vec<Vec<String>> = Vec::new();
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

    pub async fn start_tunnel(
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

    pub async fn stop_tunnel(state: &mut Runtime) -> Result<serde_json::Value, String> {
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

    pub async fn start_tunnel(
        _state: &mut Runtime,
        _params: &StartParams,
        _binary: &str,
    ) -> Result<serde_json::Value, String> {
        Err("当前平台不支持独立提权 TUN 服务".into())
    }

    pub async fn stop_tunnel(_state: &mut Runtime) -> Result<serde_json::Value, String> {
        Err("当前平台不支持独立提权 TUN 服务".into())
    }
}

/// Give the control socket to `root:staff` so the desktop user (a member of
/// `staff`, but not `wheel`) can connect to the privileged daemon's 0660 socket.
#[cfg(target_os = "macos")]
fn set_socket_group_staff(listen: &str) {
    // SAFETY: plain libc calls on a NUL-terminated path/group name owned here.
    unsafe {
        if libc::geteuid() != 0 {
            return;
        }
        let group = libc::getgrnam(c"staff".as_ptr());
        let gid = if group.is_null() { 20 } else { (*group).gr_gid };
        let Ok(c_path) = std::ffi::CString::new(listen) else {
            return;
        };
        let _ = libc::chown(c_path.as_ptr(), 0, gid);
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
    #[cfg(target_os = "macos")]
    set_socket_group_staff(listen);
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
    let _ = platform::stop_tunnel(&mut guard).await;
    Ok(())
}

async fn handle_control(
    raw: &[u8],
    runtime: &Mutex<Runtime>,
    binary: &str,
) -> (&'static str, serde_json::Value) {
    let Ok((method, path, body)) = parse_http_request(raw) else {
        return (
            "400 Bad Request",
            json!({"ok": false, "error": "无效的控制请求"}),
        );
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
                return (
                    "400 Bad Request",
                    json!({"ok": false, "error": "无效的启动参数"}),
                );
            };
            let mut guard = runtime.lock().await;
            match platform::start_tunnel(&mut guard, &params, binary).await {
                Ok(value) => ("200 OK", value),
                Err(error) => (
                    "500 Internal Server Error",
                    json!({"ok": false, "error": error}),
                ),
            }
        }
        ("POST", "/stop") => {
            let mut guard = runtime.lock().await;
            match platform::stop_tunnel(&mut guard).await {
                Ok(value) => ("200 OK", value),
                Err(error) => (
                    "500 Internal Server Error",
                    json!({"ok": false, "error": error}),
                ),
            }
        }
        _ => (
            "404 Not Found",
            json!({"ok": false, "error": "unknown control route"}),
        ),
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
    let _ = platform::stop_tunnel(&mut guard).await;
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
            use std::os::unix::fs::PermissionsExt;
            let path = lumi_tun_helper::PLIST_PATH;
            let content = launchd_plist(&binary, listen.as_deref());
            if let Err(e) = std::fs::write(path, content) {
                eprintln!("写入 {path} 失败: {e}");
                std::process::exit(1);
            }
            // launchd rejects system LaunchDaemons plists writable by non-root.
            if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)) {
                eprintln!("设置 {path} 权限失败: {e}");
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
