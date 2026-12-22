//! Real mixed inbound, rule router and Shadowsocks UDP server for both desktop planes.
use netstack_smoltcp::smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};
use rill::{
    dispatch::RestoreDriver,
    dns::{DnsConfig, DnsResolver as RillDns},
    model::NodeConfig,
    pool::OutboundPool,
    router::{RoutedDriver, RoutingMode},
    tracker::Tracker,
};
use serde_json::json;
use shadowsocks_service::{
    net::FlowStat,
    server::{Server, ServerBuilder},
    shadowsocks::{
        ServerConfig,
        config::Mode,
        crypto::CipherKind,
        dns_resolver::{DnsResolve, DnsResolver},
    },
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    time::timeout,
};

const LOCAL: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const WAIT: Duration = Duration::from_secs(3);
const PASSWORD: &str = "desktop-udp-test";

// Only the SS server can resolve the synthetic name. Check the original port
// before mapping the service to an unprivileged, ephemeral loopback endpoint.
struct LocalService(SocketAddr);

impl DnsResolve for LocalService {
    async fn resolve(&self, name: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        assert_eq!((name, port), ("lumi.invalid", 443));
        Ok(vec![self.0])
    }
}

pub struct Route {
    pub mixed_port: u16,
    dns: Arc<RillDns>,
    endpoint: UdpSocket,
    pool: Arc<OutboundPool>,
    listener: TcpListener,
    server: Server,
    stats: Arc<FlowStat>,
    tracker: Arc<Tracker>,
}

impl Route {
    pub async fn new() -> io::Result<Self> {
        let endpoint = UdpSocket::bind(LOCAL).await?;
        let dst = endpoint.local_addr()?;
        let mut config =
            ServerConfig::new(SocketAddr::from(LOCAL), PASSWORD, CipherKind::AES_256_GCM)
                .map_err(io::Error::other)?;
        config.set_mode(Mode::UdpOnly);
        let mut builder = ServerBuilder::new(config);
        builder.set_dns_resolver(Arc::new(DnsResolver::custom_resolver(LocalService(dst))));
        let stats = builder.flow_stat();
        let server = builder.build().await?;
        let ss = server.udp_server().unwrap().local_addr()?;
        // GLOBAL uses a different key: silently bypassing the rule cannot work.
        let pool = OutboundPool::from_json(
            &json!({
                "primary": "other-ss",
                "nodes": [
                    {"name": "other-ss", "config": {"type": "shadowsocks", "server": ss.to_string(),
                        "cipher": "aes-256-gcm", "password": "not-the-rule-key"}},
                    {"name": "rule-ss", "config": {"type": "shadowsocks", "server": ss.to_string(),
                        "cipher": "aes-256-gcm", "password": PASSWORD}}
                ],
                "routing": {"mode": "rule", "rules": [
                    {"type": "DOMAIN", "payload": "lumi.invalid", "target": "rule-ss"},
                    {"type": "DST-PORT", "payload": dst.port().to_string(), "target": "rule-ss"},
                    {"type": "MATCH", "target": "REJECT"}
                ]}
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(pool.router().mode(), RoutingMode::Rule);
        assert!(pool.resolve("rule-ss").is_some());
        let dns = Arc::new(
            RillDns::new(DnsConfig::default(), pool.router(), pool.clone(), true).unwrap(),
        );
        let listener = TcpListener::bind(LOCAL).await?;
        Ok(Self {
            mixed_port: listener.local_addr()?.port(),
            dns,
            endpoint,
            pool,
            listener,
            server,
            stats,
            tracker: Tracker::new(1),
        })
    }

    pub fn separate_dns(&self) -> RillDns {
        RillDns::new(
            DnsConfig::default(),
            self.pool.router(),
            self.pool.clone(),
            true,
        )
        .unwrap()
    }

    #[cfg(target_os = "macos")]
    pub fn fake_ip(&self) -> Ipv4Addr {
        // Keep the original macOS utun regression address (198.18.0.9).
        let pool = self.dns.fake_ip();
        for n in 3..9 {
            pool.allocate_v4(&format!("reserved-{n}.invalid"));
        }
        let ip = pool.allocate_v4("lumi.invalid");
        assert_eq!(ip, Ipv4Addr::new(198, 18, 0, 9));
        ip
    }

    #[cfg(target_os = "macos")]
    pub fn address(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub async fn run(self, check: impl AsyncFnOnce(&Endpoint) -> io::Result<()>) -> io::Result<()> {
        let endpoint = Endpoint {
            socket: self.endpoint,
            stats: self.stats,
            tracker: self.tracker,
        };
        // Exactly one production UDP ASSOCIATE for the entire exchange.
        let inbound = async {
            let (stream, peer) = self.listener.accept().await?;
            let driver = RoutedDriver::new(
                self.pool.router(),
                self.pool,
                Arc::new(NodeConfig::Direct { module_dir: None }.build().unwrap()),
                endpoint.tracker.clone(),
                0,
                peer.to_string(),
            );
            let driver = RestoreDriver::new(driver, self.dns);
            rill::mixed::handle(stream, &driver, WAIT).await
        };
        tokio::select! {
            result = self.server.run() => panic!("SS server stopped: {result:?}"),
            result = inbound => panic!("Rill mixed inbound stopped: {result:?}"),
            result = timeout(Duration::from_secs(12), check(&endpoint)) => result?,
        }
    }
}

pub struct Endpoint {
    socket: UdpSocket,
    stats: Arc<FlowStat>,
    tracker: Arc<Tracker>,
}

impl Endpoint {
    pub async fn receive(&self, expected: &[u8]) -> io::Result<SocketAddr> {
        let mut buf = [0; 1500];
        let (n, from) = timeout(WAIT, self.socket.recv_from(&mut buf))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "missing endpoint datagram {expected:?}; SS rx={}, tx={}; Rill: {}",
                    self.stats.rx(),
                    self.stats.tx(),
                    self.tracker.snapshot()
                )
            })?;
        assert_eq!(&buf[..n], expected);
        assert_eq!(from.ip(), Ipv4Addr::LOCALHOST);
        assert!(self.stats.rx() > 0, "request bypassed SS");
        Ok(from)
    }

    pub async fn reply(&self, to: SocketAddr, data: &[u8]) -> io::Result<()> {
        assert_eq!(self.socket.send_to(data, to).await?, data.len());
        Ok(())
    }

    pub fn assert_route(&self, target: &str, rule: &str) {
        assert!(self.stats.tx() > 0, "replies bypassed SS");
        let snapshot = self.tracker.snapshot();
        assert_eq!(snapshot["activeCount"], 1);
        let flow = &snapshot["connections"][0];
        assert_eq!(flow["network"], "udp");
        assert_eq!(flow["target"], target);
        assert_eq!(flow["outbound"], "rule-ss");
        assert_eq!(flow["rule"], rule);
    }
}

pub fn packet(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), payload: &[u8]) -> Vec<u8> {
    let udp = UdpRepr {
        src_port: src.1,
        dst_port: dst.1,
    };
    let ip = Ipv4Repr {
        src_addr: src.0,
        dst_addr: dst.0,
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 64,
    };
    let caps = Default::default();
    let mut bytes = vec![0; ip.buffer_len() + ip.payload_len];
    let mut frame = Ipv4Packet::new_unchecked(&mut bytes[..]);
    ip.emit(&mut frame, &caps);
    udp.emit(
        &mut UdpPacket::new_unchecked(frame.payload_mut()),
        &src.0.into(),
        &dst.0.into(),
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &caps,
    );
    bytes
}

pub fn assert_packet(bytes: &[u8], src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), payload: &[u8]) {
    let ip = Ipv4Packet::new_checked(bytes).unwrap();
    assert_eq!(ip.version(), 4);
    assert_eq!(ip.total_len() as usize, bytes.len());
    assert!(ip.verify_checksum());
    assert_eq!(ip.next_header(), IpProtocol::Udp);
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!((ip.src_addr(), udp.src_port()), src);
    assert_eq!((ip.dst_addr(), udp.dst_port()), dst);
    assert_eq!(udp.len() as usize, ip.payload().len());
    assert_ne!(udp.checksum(), 0);
    assert!(udp.verify_checksum(&src.0.into(), &dst.0.into()));
    assert_eq!(udp.payload(), payload);
}
