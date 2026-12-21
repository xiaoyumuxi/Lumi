//! Platform-independent TUN data-plane engine shared by macOS, Windows and
//! Android. Restores FakeIP destinations to domains, routes flows through the
//! compiled rule plan and never needs a loopback TCP socket pair.
#![forbid(unsafe_code)]

use crate::{
    dispatch::Driver,
    dns::DnsResolver,
    outbound::{Outbound, Stream},
    pool::OutboundPool,
    router::{NetProto, Router, RuleAction},
    socks::{Host, Target},
    tracker::{CountedStream, Tracker, wait_cancel},
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{UdpSocket, lookup_host},
    time::timeout,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPacketInfo {
    pub version: u8,
    pub protocol: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    /// Offset of the TCP/UDP header (or transport payload for other protocols).
    pub payload_offset: usize,
}

impl IpPacketInfo {
    pub fn src(&self) -> Option<SocketAddr> {
        self.src_port.map(|port| SocketAddr::new(self.src_ip, port))
    }

    pub fn dst(&self) -> Option<SocketAddr> {
        self.dst_port.map(|port| SocketAddr::new(self.dst_ip, port))
    }

    pub fn parse(packet: &[u8]) -> Option<Self> {
        let version = *packet.first()? >> 4;
        match version {
            4 => Self::parse_v4(packet),
            6 => Self::parse_v6(packet),
            _ => None,
        }
    }

    fn parse_v4(packet: &[u8]) -> Option<Self> {
        if packet.len() < 20 {
            return None;
        }
        let ihl = ((packet[0] & 0x0F) as usize) * 4;
        if ihl < 20 || ihl > packet.len() {
            return None;
        }
        let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        let end = if total == 0 {
            packet.len()
        } else {
            total.min(packet.len())
        };
        if end < ihl {
            return None;
        }
        let protocol = packet[9];
        let frag = u16::from_be_bytes([packet[6], packet[7]]);
        let fragment_offset = frag & 0x1FFF;
        let src_ip = IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        ));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        ));
        let (src_port, dst_port) = parse_ports(protocol, &packet[ihl..end], fragment_offset == 0)?;
        Some(Self {
            version: 4,
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            payload_offset: ihl,
        })
    }

    fn parse_v6(packet: &[u8]) -> Option<Self> {
        if packet.len() < 40 {
            return None;
        }
        let mut next = packet[6];
        let mut pos = 40usize;
        let mut fragments = 0usize;
        for _ in 0..8 {
            match next {
                0 | 43 | 60 => {
                    // Hop-by-hop, routing and destination options headers.
                    let header = *packet.get(pos)?;
                    let len = (*packet.get(pos + 1)? as usize + 1) * 8;
                    if len < 8 || pos + len > packet.len() {
                        return None;
                    }
                    next = header;
                    pos += len;
                }
                44 => {
                    // Fragment header.
                    if pos + 8 > packet.len() {
                        return None;
                    }
                    let frag = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
                    fragments = (frag >> 3) as usize;
                    next = packet[pos];
                    pos += 8;
                }
                51 => {
                    // Authentication header.
                    let len = (*packet.get(pos + 1)? as usize + 2) * 4;
                    if pos + len > packet.len() {
                        return None;
                    }
                    next = packet[pos];
                    pos += len;
                }
                _ => break,
            }
        }
        let src = <[u8; 16]>::try_from(&packet[8..24]).ok()?;
        let dst = <[u8; 16]>::try_from(&packet[24..40]).ok()?;
        let src_ip = IpAddr::V6(Ipv6Addr::from(src));
        let dst_ip = IpAddr::V6(Ipv6Addr::from(dst));
        let (src_port, dst_port) = parse_ports(next, &packet[pos..], fragments == 0)?;
        Some(Self {
            version: 6,
            protocol: next,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            payload_offset: pos,
        })
    }
}

fn parse_ports(
    protocol: u8,
    transport: &[u8],
    first_fragment: bool,
) -> Option<(Option<u16>, Option<u16>)> {
    match protocol {
        6 => {
            if transport.len() < 20 {
                return None;
            }
            if !first_fragment {
                return Some((None, None));
            }
            Some((
                Some(u16::from_be_bytes([transport[0], transport[1]])),
                Some(u16::from_be_bytes([transport[2], transport[3]])),
            ))
        }
        17 => {
            if transport.len() < 8 {
                return None;
            }
            if !first_fragment {
                return Some((None, None));
            }
            Some((
                Some(u16::from_be_bytes([transport[0], transport[1]])),
                Some(u16::from_be_bytes([transport[2], transport[3]])),
            ))
        }
        _ => Some((None, None)),
    }
}

pub struct TunEngine {
    router: Router,
    pool: Arc<OutboundPool>,
    direct: Arc<Outbound>,
    direct_available: bool,
    tracker: Arc<Tracker>,
    dns: Arc<DnsResolver>,
    deadline: Duration,
}

impl TunEngine {
    pub fn new(
        router: Router,
        pool: Arc<OutboundPool>,
        direct: Arc<Outbound>,
        direct_available: bool,
        tracker: Arc<Tracker>,
        dns: Arc<DnsResolver>,
        deadline: Duration,
    ) -> Self {
        Self {
            router,
            pool,
            direct,
            direct_available,
            tracker,
            dns,
            deadline,
        }
    }

    pub fn router(&self) -> &Router {
        &self.router
    }

    pub fn pool(&self) -> &Arc<OutboundPool> {
        &self.pool
    }

    pub fn tracker(&self) -> &Arc<Tracker> {
        &self.tracker
    }

    pub fn dns(&self) -> &Arc<DnsResolver> {
        &self.dns
    }

    /// Restore a FakeIP destination to its original domain name.
    pub fn resolve_target(&self, dst: SocketAddr) -> (Target, bool) {
        if let Some(domain) = self.dns.fake_ip().lookup(dst.ip()) {
            (
                Target {
                    host: Host::Domain(domain),
                    port: dst.port(),
                },
                true,
            )
        } else {
            (Target::from(dst), false)
        }
    }

    pub async fn handle_tcp<S>(
        &self,
        local: S,
        src: SocketAddr,
        dst: SocketAddr,
        shard: usize,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (target, _was_fake) = self.resolve_target(dst);
        let decision = self.router.snapshot().evaluate_for(
            self.pool.primary_protocol(),
            NetProto::Tcp,
            &target,
        );
        let (driver, outbound_name) = match &decision.action {
            RuleAction::Reject => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "rejected by routing rule",
                ));
            }
            RuleAction::Direct if !self.direct_available => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "direct outbound unavailable",
                ));
            }
            RuleAction::Direct => (self.direct.clone(), "DIRECT".to_string()),
            RuleAction::Outbound(name) => match self.pool.resolve(name) {
                Some((resolved, driver)) => (driver, resolved),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::HostUnreachable,
                        "routing target not found",
                    ));
                }
            },
        };
        let guard = self.tracker.register(
            shard,
            "tcp",
            src.to_string(),
            target.address(),
            outbound_name,
            decision.rule_label,
        );
        let remote = match timeout(self.deadline, driver.open(&target)).await {
            Ok(Ok(remote)) => remote,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        };
        let counted = CountedStream::new(local, guard.counters.clone());
        let local: Box<dyn Stream> = Box::new(counted);
        let cancelled = wait_cancel(&guard.cancel);
        tokio::pin!(cancelled);
        tokio::select! {
            biased;
            _ = &mut cancelled => Ok(()),
            result = driver.relay_boxed(local, remote) => result,
        }
    }

    pub async fn handle_udp_packet(
        &self,
        _src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
        if dst.port() == 53 {
            let answer = self.dns.resolve_packet_async(payload).await?;
            return Ok(Some((dst, answer)));
        }
        let (target, _was_fake) = self.resolve_target(dst);
        let decision = self.router.snapshot().evaluate_for(
            self.pool.primary_protocol(),
            NetProto::Udp,
            &target,
        );
        match decision.action {
            RuleAction::Reject => Ok(None),
            RuleAction::Direct => {
                if !self.direct_available {
                    return Ok(None);
                }
                let Some(answer) = self.direct_udp(&target, payload).await? else {
                    return Ok(None);
                };
                Ok(Some((dst, answer)))
            }
            // Upper layers own proxy UDP associations.
            RuleAction::Outbound(_) => Ok(None),
        }
    }

    async fn direct_udp(&self, target: &Target, payload: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let peer = match target.host {
            Host::Ip(ip) => SocketAddr::new(ip, target.port),
            Host::Domain(_) => match timeout(self.deadline, lookup_host(target.address())).await {
                Ok(Ok(mut addrs)) => match addrs.next() {
                    Some(addr) => addr,
                    None => return Ok(None),
                },
                _ => return Ok(None),
            },
        };
        let bind = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let exchange = async {
            let socket = UdpSocket::bind(bind).await?;
            socket.connect(peer).await?;
            socket.send(payload).await?;
            let mut buf = vec![0u8; 65535];
            let n = socket.recv(&mut buf).await?;
            Ok::<_, io::Error>(buf[..n].to_vec())
        };
        match timeout(self.deadline, exchange).await {
            Ok(Ok(answer)) => Ok(Some(answer)),
            Ok(Err(_)) | Err(_) => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dns::DnsConfig,
        outbound::Outbound,
        pool::OutboundPool,
        router::{RoutingMode, RulePlan, RuleSpec},
        tracker::Tracker,
    };
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
        net::UdpSocket,
        time::timeout,
    };

    struct Recorder {
        opens: Arc<Mutex<Vec<String>>>,
    }

    impl Driver for Recorder {
        type Connection = DuplexStream;

        async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
            self.opens.lock().unwrap().push(target.address());
            let (local, mut remote) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match remote.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if remote.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            Ok(local)
        }
    }

    fn make_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet
    }

    fn answer_ipv4(answer: &[u8]) -> Ipv4Addr {
        let n = answer.len();
        Ipv4Addr::new(answer[n - 4], answer[n - 3], answer[n - 2], answer[n - 1])
    }

    struct Harness {
        engine: Arc<TunEngine>,
        pool_opens: Arc<Mutex<Vec<String>>>,
        direct_opens: Arc<Mutex<Vec<String>>>,
        tracker: Arc<Tracker>,
    }

    fn harness(mode: RoutingMode, rules: Vec<RuleSpec>, direct_available: bool) -> Harness {
        let pool_opens = Arc::new(Mutex::new(Vec::new()));
        let pool_driver = Arc::new(Outbound::new(Recorder {
            opens: pool_opens.clone(),
        }));
        let pool = OutboundPool::new("node".into(), "Other", true, pool_driver);
        let router = pool.router();
        let plan = RulePlan::compile(mode, &rules, &HashMap::new()).unwrap();
        router.replace_plan(plan);
        let direct_opens = Arc::new(Mutex::new(Vec::new()));
        let direct = Arc::new(Outbound::new(Recorder {
            opens: direct_opens.clone(),
        }));
        let dns = Arc::new(
            DnsResolver::new(
                DnsConfig::default(),
                router.clone(),
                pool.clone(),
                direct_available,
            )
            .unwrap(),
        );
        let tracker = Tracker::new(1);
        let engine = Arc::new(TunEngine::new(
            router,
            pool,
            direct,
            direct_available,
            tracker.clone(),
            dns,
            Duration::from_secs(2),
        ));
        Harness {
            engine,
            pool_opens,
            direct_opens,
            tracker,
        }
    }

    async fn wait_for_connection(tracker: &Tracker) -> serde_json::Value {
        for _ in 0..200 {
            let snapshot = tracker.snapshot();
            if let Some(conn) = snapshot["connections"].as_array().and_then(|c| c.first()) {
                return conn.clone();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!(
            "tracker never observed the connection: {}",
            tracker.snapshot()
        );
    }

    fn tcp_flow(
        engine: Arc<TunEngine>,
        dst: SocketAddr,
    ) -> (DuplexStream, tokio::task::JoinHandle<io::Result<()>>) {
        let (client, server) = tokio::io::duplex(4096);
        let src: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let handle = tokio::spawn(async move { engine.handle_tcp(server, src, dst, 0).await });
        (client, handle)
    }

    #[test]
    fn parses_ipv4_and_ipv6_packets() {
        // IPv4 TCP 10.0.0.2:4660 -> 198.18.0.3:443
        let mut v4 = vec![
            0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 198, 18, 0, 3, 0x12, 0x34, 0x01,
            0xBB, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0,
        ];
        let info = IpPacketInfo::parse(&v4).unwrap();
        assert_eq!(info.version, 4);
        assert_eq!(info.protocol, 6);
        assert_eq!(info.src().unwrap(), "10.0.0.2:4660".parse().unwrap());
        assert_eq!(info.dst().unwrap(), "198.18.0.3:443".parse().unwrap());
        assert_eq!(info.payload_offset, 20);

        // IPv4 UDP with a too-short UDP header is rejected.
        v4[9] = 17;
        assert!(IpPacketInfo::parse(&v4[..22]).is_none());

        // IPv6 UDP 10::2:5353 -> fc00:198:18::1:53
        let mut v6 = vec![0u8; 48];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&8u16.to_be_bytes());
        v6[6] = 17;
        v6[7] = 64;
        v6[8..24].copy_from_slice(&"fd00::2".parse::<Ipv6Addr>().unwrap().octets());
        v6[24..40].copy_from_slice(&"fc00:198:18::1".parse::<Ipv6Addr>().unwrap().octets());
        v6[40..42].copy_from_slice(&5353u16.to_be_bytes());
        v6[42..44].copy_from_slice(&53u16.to_be_bytes());
        let info = IpPacketInfo::parse(&v6).unwrap();
        assert_eq!(info.version, 6);
        assert_eq!(info.protocol, 17);
        assert_eq!(info.src().unwrap(), "[fd00::2]:5353".parse().unwrap());
        assert_eq!(info.dst().unwrap(), "[fc00:198:18::1]:53".parse().unwrap());
        assert_eq!(info.payload_offset, 40);

        assert!(IpPacketInfo::parse(&[0u8; 10]).is_none());
        v6[0] = 0x40;
        assert!(IpPacketInfo::parse(&v6).is_none());
    }

    #[test]
    fn restore_fakeip_target() {
        let h = harness(RoutingMode::Global, vec![], true);
        let fake = h.engine.dns().fake_ip().allocate_v4("Demo.INVALID");
        let (target, restored) = h
            .engine
            .resolve_target(SocketAddr::new(IpAddr::V4(fake), 443));
        assert!(restored);
        assert_eq!(target.host, Host::Domain("demo.invalid".into()));
        assert_eq!(target.port, 443);
        let real: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let (target, restored) = h.engine.resolve_target(real);
        assert!(!restored);
        assert_eq!(target, Target::from(real));
    }

    #[tokio::test]
    async fn fakeip_dns_then_tcp_records_real_domain_and_bytes() {
        let rules = vec![RuleSpec::new("DOMAIN-SUFFIX", "demo.invalid", "node")];
        let h = harness(RoutingMode::Rule, rules, true);
        let client: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let dns_dst: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let (_, answer) = h
            .engine
            .handle_udp_packet(client, dns_dst, &make_query("demo.invalid", 1))
            .await
            .unwrap()
            .unwrap();
        let fake = answer_ipv4(&answer);
        assert!(h.engine.dns().fake_ip().is_fake_ip(IpAddr::V4(fake)));

        let (mut stream, handle) =
            tcp_flow(h.engine.clone(), SocketAddr::new(IpAddr::V4(fake), 443));
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        timeout(Duration::from_secs(2), stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"ping");

        let conn = wait_for_connection(&h.tracker).await;
        assert_eq!(conn["target"], "demo.invalid:443");
        assert_eq!(conn["network"], "tcp");
        assert_eq!(conn["outbound"], "node");
        assert_eq!(conn["rule"], "DOMAIN-SUFFIX,demo.invalid");
        for _ in 0..200 {
            let snap = h.tracker.snapshot();
            if snap["connections"][0]["upload"] == 4 && snap["connections"][0]["download"] == 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let snap = h.tracker.snapshot();
        assert_eq!(snap["connections"][0]["upload"], 4);
        assert_eq!(snap["connections"][0]["download"], 4);
        assert_eq!(*h.pool_opens.lock().unwrap(), vec!["demo.invalid:443"]);
        stream.shutdown().await.unwrap();
        timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(h.tracker.snapshot()["activeCount"], 0);
    }

    #[tokio::test]
    async fn rules_direct_reject_and_missing_node() {
        // DIRECT rule restores FakeIP and calls the direct driver.
        let h = harness(
            RoutingMode::Rule,
            vec![RuleSpec::new("DOMAIN-SUFFIX", "direct.invalid", "DIRECT")],
            true,
        );
        let fake = h.engine.dns().fake_ip().allocate_v4("direct.invalid");
        let (mut stream, handle) =
            tcp_flow(h.engine.clone(), SocketAddr::new(IpAddr::V4(fake), 80));
        stream.write_all(b"go").await.unwrap();
        let mut reply = [0u8; 2];
        timeout(Duration::from_secs(2), stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"go");
        assert_eq!(*h.direct_opens.lock().unwrap(), vec!["direct.invalid:80"]);
        assert!(h.pool_opens.lock().unwrap().is_empty());
        stream.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();

        // REJECT rule drops both DNS (NXDOMAIN) and TCP.
        let h = harness(
            RoutingMode::Rule,
            vec![RuleSpec::new("DOMAIN-SUFFIX", "blocked.invalid", "REJECT")],
            true,
        );
        let (_, answer) = h
            .engine
            .handle_udp_packet(
                "127.0.0.1:1".parse().unwrap(),
                "127.0.0.1:53".parse().unwrap(),
                &make_query("blocked.invalid", 1),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer[3] & 0x0F, 3);
        let fake = h.engine.dns().fake_ip().allocate_v4("blocked.invalid");
        let (_, server) = tokio::io::duplex(64);
        let err = h
            .engine
            .handle_tcp(
                server,
                "127.0.0.1:1".parse().unwrap(),
                SocketAddr::new(IpAddr::V4(fake), 443),
                0,
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Unknown outbound name is a routing error.
        let h = harness(
            RoutingMode::Rule,
            vec![RuleSpec::new("DOMAIN-SUFFIX", "missing.invalid", "missing")],
            true,
        );
        let fake = h.engine.dns().fake_ip().allocate_v4("missing.invalid");
        let (_, server) = tokio::io::duplex(64);
        let err = h
            .engine
            .handle_tcp(
                server,
                "127.0.0.1:1".parse().unwrap(),
                SocketAddr::new(IpAddr::V4(fake), 443),
                0,
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::HostUnreachable);
    }

    #[tokio::test]
    async fn udp_direct_reject_and_proxy_passthrough() {
        // Direct UDP forwarding uses a real socket.
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let h = harness(RoutingMode::Direct, vec![], true);
        let (from, answer) = h
            .engine
            .handle_udp_packet("127.0.0.1:30000".parse().unwrap(), echo_addr, b"pong")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, echo_addr);
        assert_eq!(&answer, b"pong");
        echo_task.abort();

        // Reject drops the datagram.
        let h = harness(
            RoutingMode::Rule,
            vec![RuleSpec::new("NETWORK", "udp", "REJECT")],
            true,
        );
        assert!(
            h.engine
                .handle_udp_packet(
                    "127.0.0.1:30000".parse().unwrap(),
                    "127.0.0.1:9999".parse().unwrap(),
                    b"drop"
                )
                .await
                .unwrap()
                .is_none()
        );

        // Proxy traffic is handed back to the caller (None) after target rewrite.
        let h = harness(RoutingMode::Global, vec![], true);
        assert!(
            h.engine
                .handle_udp_packet(
                    "127.0.0.1:30000".parse().unwrap(),
                    "1.1.1.1:9999".parse().unwrap(),
                    b"proxy"
                )
                .await
                .unwrap()
                .is_none()
        );
    }
}
