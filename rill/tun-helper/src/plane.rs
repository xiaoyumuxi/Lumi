//! Shared raw-IP data plane. Only the device boundary knows about utun framing.
use futures_util::{SinkExt, StreamExt};
use lumi_tun_helper::{forward_dns_packet, socks5_connect, socks5_udp_associate};
use netstack_smoltcp::{
    StackBuilder, TcpListener as StackTcpListener, TcpStream as StackTcpStream,
    udp::{ReadHalf as UdpRead, UdpMsg},
};
use rill::socks::Target;

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
    sync::{Semaphore, mpsc},
    task::JoinSet,
    time::{sleep, timeout},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TCP_FLOWS: usize = 512;
const MAX_UDP_FLOWS: usize = 128;
const MAX_DNS_QUERIES: usize = 64;
const UDP_QUEUE: usize = 16;
const UDP_IDLE: Duration = Duration::from_secs(60);
pub const DNS_PORT: u16 = 53;
const DNS_FORWARD_TIMEOUT: Duration = Duration::from_secs(5);

pub struct DataPlaneConfig {
    pub mixed_port: u16,
    pub dns_port: u16,
    pub mtu: u16,
}

pub trait PacketIo: Sync + Send {
    fn receive(
        &self,
        buffer: &mut [u8],
    ) -> impl Future<Output = io::Result<Option<Vec<u8>>>> + Send;
    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}

/// Rill restores TCP targets itself, but UDP ASSOCIATE only restores the
/// sender hint. Never hand a synthetic address to a UDP driver as a real IP.
/// Learn only exact Rill-generated A replies, not arbitrary upstream records.
#[derive(Default)]
struct Names {
    values: HashMap<Ipv4Addr, String>,
    order: VecDeque<Ipv4Addr>,
}
impl Names {
    fn remember(&mut self, ip: Ipv4Addr, name: String, capacity: usize) {
        if !self.values.contains_key(&ip) {
            if self.values.len() >= capacity
                && let Some(old) = self.order.pop_front()
            {
                self.values.remove(&old);
            }
            self.order.push_back(ip);
        }
        self.values.insert(ip, name);
    }
}

#[derive(Default, Clone)]
struct FakeDns {
    #[cfg(windows)]
    system: crate::windows::worker::SystemDns,
    peer: Option<Ipv4Addr>,
    names: Arc<Mutex<Names>>,
}
impl FakeDns {
    fn local_answer(&self, _query: &[u8]) -> Option<Vec<u8>> {
        #[cfg(windows)]
        if self.peer.is_some() {
            return self.system.answer(_query);
        }
        None
    }
    fn answer(&self, query: &[u8], answer: Vec<u8>) -> Vec<u8> {
        use rill::dns::wire;
        if self.peer.is_none() {
            return answer;
        }
        let Ok(q) = wire::parse_query(query) else {
            return answer;
        };
        if q.qclass != wire::CLASS_IN {
            return answer;
        }
        if q.qtype == wire::TYPE_AAAA && answer.len() >= 16 {
            let mut octets = [0; 16];
            octets.copy_from_slice(&answer[answer.len() - 16..]);
            // No IPv6 route is installed. Suppress only synthetic AAAA, not
            // direct, real IPv6 addresses.
            if octets[..6] == [0xfc, 0, 1, 0x98, 0, 0x18]
                && answer == wire::build_aaaa_response(&q, octets.into(), 1)
            {
                return wire::build_empty_noerror(&q);
            }
        }
        if q.qtype == wire::TYPE_A && answer.len() >= 4 && q.qname.len() <= 255 {
            let mut octets = [0; 4];
            octets.copy_from_slice(&answer[answer.len() - 4..]);
            let ip = Ipv4Addr::from(octets);
            if matches!(octets, [198, 18 | 19, _, _]) && answer == wire::build_a_response(&q, ip, 1)
            {
                let mut names = self.names.lock().unwrap_or_else(|e| e.into_inner());
                names.remember(ip, q.qname, rill::dns::FakeIpPool::DEFAULT_CAPACITY);
            }
        }
        answer
    }
    fn udp_answer(&self, query: &[u8], answer: Vec<u8>, mtu: u16) -> Vec<u8> {
        use rill::dns::wire;
        if answer.len() + 28 > usize::from(mtu)
            && let Ok(q) = wire::parse_query(query)
        {
            return wire::build_truncated(&q);
        }
        self.answer(query, answer)
    }
    fn udp_target(&self, dst: SocketAddr) -> Option<Target> {
        if self.peer.is_none() {
            return Some(Target::from(dst));
        }
        let IpAddr::V4(ip) = dst.ip() else {
            return None;
        };
        // The Windows stack filter admits CGNAT only for an owned /32.
        // A real device address has no synthetic DNS mapping. All other
        // non-mapped addresses still fail closed below.
        #[cfg(windows)]
        if lumi_tun_helper::windows_routes::device(ip) {
            return Some(Target::from(dst));
        }
        let domain = self
            .names
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values
            .get(&ip)?
            .clone();
        Some(Target {
            host: rill::socks::Host::Domain(domain),
            port: dst.port(),
        })
    }
    fn intercept(&self, dst: SocketAddr) -> bool {
        dst.port() == DNS_PORT && self.peer.is_none_or(|peer| peer == dst.ip())
    }
}

// netstack-smoltcp 0.2.5 treats an incomplete UDP datagram as stream EOF.
// It has no UDP reassembly; discard individual fragments, not the tunnel.
fn incomplete_udp(ip: &[u8]) -> bool {
    use netstack_smoltcp::smoltcp::wire::{IpProtocol, Ipv4Packet, UdpPacket};
    ip.first().is_some_and(|b| b >> 4 == 4)
        && Ipv4Packet::new_checked(ip).is_ok_and(|p| {
            p.next_header() == IpProtocol::Udp
                && (p.more_frags()
                    || p.frag_offset() != 0
                    || UdpPacket::new_checked(p.payload()).is_err())
        })
}

pub struct Plane {
    #[cfg(windows)]
    pub(crate) peers: crate::windows::peers::Peers,
    dns: FakeDns,
    config: DataPlaneConfig,
    stack: netstack_smoltcp::Stack,
    runner: netstack_smoltcp::Runner,
    udp: netstack_smoltcp::UdpSocket,
    tcp: StackTcpListener,
}
impl Plane {
    #[cfg(windows)]
    pub(crate) fn system_dns(&self) -> crate::windows::worker::SystemDns {
        self.dns.system.clone()
    }
    #[cfg(target_os = "macos")]
    pub fn new(config: DataPlaneConfig) -> io::Result<Self> {
        Self::build(config, StackBuilder::default(), FakeDns::default())
    }
    #[cfg(any(windows, test))]
    pub fn for_fakeip(config: DataPlaneConfig, plan: crate::transaction::Plan) -> io::Result<Self> {
        #[cfg(windows)]
        let peers = crate::windows::peers::Peers::default();
        #[cfg(windows)]
        let allowed = peers.clone();
        let builder = StackBuilder::default().add_ip_filter_fn(move |src, dst| {
            let IpAddr::V4(ip) = *dst else { return false };
            if *src != plan.local {
                return false;
            }
            #[cfg(windows)]
            if lumi_tun_helper::windows_routes::device(ip) {
                return allowed.owns(ip);
            }
            (u32::from(ip) ^ u32::from(plan.network)) >> (32 - plan.prefix) == 0
        });
        let plane = Self::build(
            config,
            builder,
            FakeDns {
                peer: Some(plan.dns),
                ..Default::default()
            },
        )?;
        #[cfg(windows)]
        let plane = Self { peers, ..plane };
        Ok(plane)
    }
    fn build(config: DataPlaneConfig, builder: StackBuilder, dns: FakeDns) -> io::Result<Self> {
        let (stack, Some(runner), Some(udp), Some(tcp)) = builder
            .enable_tcp(true)
            .enable_udp(true)
            .tcp_recv_buffer_size(65536)
            .tcp_send_buffer_size(65536)
            .mtu(config.mtu as usize)
            .build()?
        else {
            return Err(io::Error::other("用户态协议栈初始化不完整"));
        };

        Ok(Self {
            #[cfg(windows)]
            peers: Default::default(),
            config,
            stack,
            runner,
            udp,
            tcp,
            dns,
        })
    }
    pub async fn run(self, tun: impl PacketIo) -> io::Result<()> {
        let Self {
            config,
            stack,
            runner,
            udp,
            tcp,
            dns,
            ..
        } = self;
        let (mut sink, mut packets) = stack.split();
        let (udp_read, mut udp_write) = udp.split();
        let (replies, mut reply_queue) = mpsc::channel::<UdpMsg>(256);
        let mixed_port = config.mixed_port;
        let dns_port = config.dns_port;
        tokio::select! {
            result = runner => result,
            result = serve_tcp(tcp, mixed_port, dns_port,dns.clone()) => result,
            result = serve_udp(udp_read, mixed_port, dns_port, replies,dns.clone(),config.mtu) => result,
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

                    let Some(ip) = tun.receive(&mut buf).await? else { return Ok(()) };
                    if incomplete_udp(&ip) { continue; }
                    if let Err(e) = sink.send(ip).await
                        && e.kind() != io::ErrorKind::InvalidInput
                    {
                        return Err(e);
                    }
                }
            } => result,
            result = async {
                while let Some(packet) = packets.next().await {
                    let packet = packet?;

                    tun.send(&packet).await?;
                }
                Ok::<(), io::Error>(())
            } => result,
        }
    }
}
async fn serve_tcp(
    mut listener: StackTcpListener,
    mixed_port: u16,
    dns_port: u16,
    dns: FakeDns,
) -> io::Result<()> {
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
            flow = listener.next() => {
                let Some((stream, _src, dst)) = flow else { return Ok(()) };
                if tasks.len() >= MAX_TCP_FLOWS { continue; }
                let dns=dns.clone();
                tasks.spawn(async move {
                    if dns.peer.is_some() && dns.intercept(dst) {
                        let _ = lumi_tun_helper::serve_dns_tcp_with_local(
                            stream, (Ipv4Addr::LOCALHOST, dns_port).into(),
                            |q| dns.local_answer(q), |q,a| dns.answer(q,a),
                        ).await;
                    } else {
                        let _ = forward_tcp(stream, dst, mixed_port).await;
                    }
                });
            }
        }
    }
}

async fn forward_tcp(stream: StackTcpStream, dst: SocketAddr, mixed_port: u16) -> io::Result<()> {
    let remote = timeout(CONNECT_TIMEOUT, async {
        let mut remote = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed_port)).await?;
        socks5_connect(&mut remote, dst).await?;
        Ok::<_, io::Error>(remote)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 CONNECT 超时"))??;
    rill_relay::relay(stream, remote).await
}

async fn serve_udp(
    mut rx: UdpRead,
    mixed_port: u16,
    dns_port: u16,
    replies: mpsc::Sender<UdpMsg>,
    dns: FakeDns,
    mtu: u16,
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
                if dns.intercept(dst) {
                    let dns=dns.clone();
                    let Ok(permit) = dns_permits.clone().try_acquire_owned() else { continue };
                    let replies = replies.clone();
                    let query = data;
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Some(answer) = dns.local_answer(&query) {
                            let _ = replies.send((answer, dst, src)).await;
                        } else if let Ok(answer) =
                            forward_dns_packet(upstream_dns, &query, DNS_FORWARD_TIMEOUT).await
                        {
                            let _ = replies.send((dns.udp_answer(&query,answer,mtu), dst, src)).await;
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
                let Some(target)=dns.udp_target(dst) else {continue};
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
                    let _ = udp_flow(src, dst,target, mixed_port, &mut queue, replies).await;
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
    target: Target,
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
    if cfg!(windows) && (relay.ip() != Ipv4Addr::LOCALHOST || relay.port() == 0) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::Plan;
    use rill::dns::wire;

    const A: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04lumi\x07invalid\x00\x00\x01\x00\x01";
    #[test]
    fn bounded_names_evict_only_the_oldest_mapping() {
        let mut names = Names::default();
        let ip = |n| Ipv4Addr::new(198, 18, 0, n);
        for n in [3, 4, 4, 5] {
            names.remember(ip(n), n.to_string(), 2);
        }
        assert_eq!(names.order.len(), 2);
        assert!(!names.values.contains_key(&ip(3)));
        assert_eq!(names.values[&ip(4)], "4");
        assert_eq!(names.values[&ip(5)], "5");
    }

    #[test]
    fn dns_over_mtu_requests_tcp_retry() {
        let dns = FakeDns::default();
        let q = wire::parse_query(A).unwrap();
        let large = vec![0; 1473];
        assert_eq!(dns.udp_answer(A, large, 1500), wire::build_truncated(&q));
        let fits = vec![0; 1472];
        assert_eq!(dns.udp_answer(A, fits.clone(), 1500), fits);
    }

    #[test]
    fn synthetic_answers_only_and_no_unknown_udp_fallback() {
        let dns = FakeDns {
            peer: Some(Ipv4Addr::new(198, 18, 0, 2)),
            ..Default::default()
        };
        let dst: SocketAddr = "198.18.0.5:443".parse().unwrap();
        let q = wire::parse_query(A).unwrap();
        dns.answer(
            A,
            wire::build_a_response(&q, Ipv4Addr::new(198, 18, 0, 5), 300),
        );
        assert_eq!(dns.udp_target(dst), None);
        let mut aaaa = A.to_vec();
        aaaa[A.len() - 3] = 28;
        let q = wire::parse_query(&aaaa).unwrap();
        let v6 = wire::build_aaaa_response(&q, "fc00:198:18::4".parse().unwrap(), 1);
        assert_eq!(dns.answer(&aaaa, v6), wire::build_empty_noerror(&q));
        let real = wire::build_aaaa_response(&q, "2001:db8::17".parse().unwrap(), 1);
        assert_eq!(dns.answer(&aaaa, real.clone()), real);
    }

    struct Raw {
        input: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
        output: mpsc::Sender<Vec<u8>>,
    }
    impl PacketIo for Raw {
        async fn receive(&self, _: &mut [u8]) -> io::Result<Option<Vec<u8>>> {
            Ok(self.input.lock().await.recv().await)
        }
        async fn send(&self, p: &[u8]) -> io::Result<()> {
            self.output.send(p.to_vec()).await.map_err(io::Error::other)
        }
    }

    #[cfg(windows)]
    mod e2e;

    #[tokio::test]
    async fn raw_ip_dns_then_socks_udp_roundtrip_and_device_eof() -> io::Result<()> {
        use crate::udp_test::{Route, assert_packet, packet};

        let route = Route::new().await?;
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let params = lumi_tun_helper::StartParams {
            mixed_port: route.mixed_port,
            dns_port: upstream.local_addr()?.port(),
            fake_ip_range: "198.18.0.0/15".into(),
            tailnet: false,
            mtu: 1500,
        };
        let plan = Plan::new(&params).unwrap();
        let src = (plan.local, 5555);
        let dns = (plan.dns, 53);
        let dst = (Ipv4Addr::new(198, 18, 0, 5), 443);
        let plane = Plane::for_fakeip(
            DataPlaneConfig {
                mixed_port: params.mixed_port,
                dns_port: params.dns_port,
                mtu: params.mtu,
            },
            plan,
        )?;
        let (tx, input) = mpsc::channel(4);
        let (output, mut rx) = mpsc::channel(4);
        let task = tokio::spawn(plane.run(Raw {
            input: tokio::sync::Mutex::new(input),
            output,
        }));
        // Keep the DNS mapping out of the inbound resolver: the Windows plane
        // itself must send lumi.invalid:443 rather than the synthetic address.
        let resolver = route.separate_dns();
        resolver.fake_ip().allocate_v4("first.invalid");
        resolver.fake_ip().allocate_v4("second.invalid");
        route
            .run(async |endpoint| {
                // First fragment with an incomplete UDP body must not end the plane.
                let mut fragment = packet(src, dns, A);
                fragment[6] = 0x20;
                fragment[24..26].copy_from_slice(&1500u16.to_be_bytes());
                tx.send(fragment).await.unwrap();
                tx.send(packet(src, dns, A)).await.unwrap();
                let mut buf = [0; 512];
                let (n, from) = upstream.recv_from(&mut buf).await?;
                assert_eq!(&buf[..n], A);
                let answer = resolver.resolve_packet_async(&buf[..n]).await?;
                assert_eq!(
                    answer,
                    wire::build_a_response(&wire::parse_query(A)?, dst.0, 1)
                );
                upstream.send_to(&answer, from).await?;
                assert_packet(&rx.recv().await.unwrap(), dns, src, &answer);

                tx.send(packet(src, dst, b"ping")).await.unwrap();
                let client = endpoint.receive(b"ping").await?;
                for reply in [b"one", b"two"] {
                    endpoint.reply(client, reply).await?;
                    assert_packet(&rx.recv().await.unwrap(), dst, src, reply);
                }
                tx.send(packet(src, dst, b"again")).await.unwrap();
                assert_eq!(endpoint.receive(b"again").await?, client);
                endpoint.reply(client, b"done").await?;
                assert_packet(&rx.recv().await.unwrap(), dst, src, b"done");
                endpoint.assert_route("lumi.invalid:443", "DOMAIN,lumi.invalid");
                Ok(())
            })
            .await?;
        drop(tx);
        timeout(Duration::from_secs(3), task).await??
    }
}
