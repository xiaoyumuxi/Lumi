//! Shared raw-IP data plane. Only the device boundary knows about utun framing.
use futures_util::{SinkExt, StreamExt};
use lumi_tun_helper::{forward_dns_packet, socks5_connect, socks5_udp_associate};
use netstack_smoltcp::{
    StackBuilder, TcpListener as StackTcpListener, TcpStream as StackTcpStream,
    udp::{ReadHalf as UdpRead, UdpMsg},
};
use rill::socks::Target;

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, copy_bidirectional},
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
#[derive(Default, Clone)]
struct FakeDns {
    peer: Option<Ipv4Addr>,
    names: Arc<Mutex<HashMap<Ipv4Addr, String>>>,
}
impl FakeDns {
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
                if names.len() >= rill::dns::FakeIpPool::DEFAULT_CAPACITY
                    && !names.contains_key(&ip)
                {
                    names.clear()
                }
                names.insert(ip, q.qname);
            }
        }
        answer
    }
    fn udp_target(&self, dst: SocketAddr) -> Option<Target> {
        if self.peer.is_none() {
            return Some(Target::from(dst));
        }
        let IpAddr::V4(ip) = dst.ip() else {
            return None;
        };
        let domain = self
            .names
            .lock()
            .unwrap_or_else(|e| e.into_inner())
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

pub struct Plane {
    dns: FakeDns,
    config: DataPlaneConfig,
    stack: netstack_smoltcp::Stack,
    runner: netstack_smoltcp::Runner,
    udp: netstack_smoltcp::UdpSocket,
    tcp: StackTcpListener,
}
impl Plane {
    #[cfg(target_os = "macos")]
    pub fn new(config: DataPlaneConfig) -> io::Result<Self> {
        Self::build(config, StackBuilder::default(), FakeDns::default())
    }
    #[cfg(any(windows, test))]
    pub fn for_fakeip(config: DataPlaneConfig, plan: crate::transaction::Plan) -> io::Result<Self> {
        let builder = StackBuilder::default().add_ip_filter_fn(move |src, dst| {
            let IpAddr::V4(ip) = *dst else { return false };
            *src == plan.local
                && (u32::from(ip) ^ u32::from(plan.network)) >> (32 - plan.prefix) == 0
        });
        Self::build(
            config,
            builder,
            FakeDns {
                peer: Some(plan.dns),
                ..Default::default()
            },
        )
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
        } = self;
        let (mut sink, mut packets) = stack.split();
        let (udp_read, mut udp_write) = udp.split();
        let (replies, mut reply_queue) = mpsc::channel::<UdpMsg>(256);
        let mixed_port = config.mixed_port;
        let dns_port = config.dns_port;
        tokio::select! {
            result = runner => result,
            result = serve_tcp(tcp, mixed_port, dns_port,dns.clone()) => result,
            result = serve_udp(udp_read, mixed_port, dns_port, replies,dns.clone()) => result,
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
                        let _ = lumi_tun_helper::serve_dns_tcp_conn(stream, (Ipv4Addr::LOCALHOST, dns_port).into(), |q,a|dns.answer(q,a)).await;
                    } else {
                        let _ = forward_tcp(stream, dst, mixed_port).await;
                    }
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
    dns: FakeDns,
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
                        if let Ok(answer) =
                            forward_dns_packet(upstream_dns, &query, DNS_FORWARD_TIMEOUT).await
                        {
                            let _ = replies.send((dns.answer(&query,answer), dst, src)).await;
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
    use netstack_smoltcp::smoltcp::wire::{Ipv4Packet, UdpPacket};
    use rill::dns::wire;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    const A: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04lumi\x07invalid\x00\x00\x01\x00\x01";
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
    fn udp(dst: u8, port: u16, data: &[u8]) -> Vec<u8> {
        let mut packet = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 198, 18, 0, 1, 198, 18, 0, dst, 0x15, 0xb3, 0,
            0, 0, 0, 0, 0,
        ];
        packet.extend_from_slice(data);
        packet[2..4].copy_from_slice(&((data.len() + 28) as u16).to_be_bytes());
        packet[22..24].copy_from_slice(&port.to_be_bytes());
        packet[24..26].copy_from_slice(&((data.len() + 8) as u16).to_be_bytes());
        Ipv4Packet::new_unchecked(&mut packet[..]).fill_checksum();
        packet
    }
    #[tokio::test]
    async fn raw_ip_dns_then_socks_udp_roundtrip_and_device_eof() -> io::Result<()> {
        let host = Ipv4Addr::LOCALHOST;
        let upstream = UdpSocket::bind((host, 0)).await?;
        let socks = TcpListener::bind((host, 0)).await?;
        let params = lumi_tun_helper::StartParams {
            mixed_port: socks.local_addr()?.port(),
            dns_port: upstream.local_addr()?.port(),
            fake_ip_range: "198.18.0.0/15".into(),
            mtu: 1500,
        };
        let plan = Plan::new(&params).unwrap();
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
        timeout(Duration::from_secs(3), async {
            tx.send(udp(2, 53, A)).await.unwrap();
            let mut buf = [0; 512];
            let (n, from) = upstream.recv_from(&mut buf).await?;
            assert_eq!(&buf[..n], A);
            let answer =
                wire::build_a_response(&wire::parse_query(A)?, Ipv4Addr::new(198, 18, 0, 5), 1);
            upstream.send_to(&answer, from).await?;
            let packet = rx.recv().await.unwrap();
            assert_eq!(packet[0] >> 4, 4);
            assert_eq!(
                UdpPacket::new_checked(&packet[20..]).unwrap().payload(),
                answer
            );
            tx.send(udp(5, 443, b"ping")).await.unwrap();
            let (mut ctrl, _) = socks.accept().await?;
            ctrl.read_exact(&mut buf[..3]).await?;
            assert_eq!(&buf[..3], &[5, 1, 0]);
            ctrl.write_all(&[5, 0]).await?;
            ctrl.read_exact(&mut buf[..10]).await?;
            assert_eq!(&buf[..10], &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            let relay = UdpSocket::bind((host, 0)).await?;
            ctrl.write_all(&Target::from(relay.local_addr()?).packet([5, 0, 0], &[]))
                .await?;
            let (n, from) = relay.recv_from(&mut buf).await?;
            let (target, data) = rill::socks::datagram(&buf[..n]).unwrap();
            assert_eq!(target.address(), "lumi.invalid:443");
            assert_eq!(data, b"ping");
            relay.send_to(&buf[..n], from).await?;
            let packet = rx.recv().await.unwrap();
            assert_eq!(&packet[12..20], &[198, 18, 0, 5, 198, 18, 0, 1]);
            assert_eq!(
                UdpPacket::new_checked(&packet[20..]).unwrap().payload(),
                b"ping"
            );
            drop(tx);
            task.await?
        })
        .await?
    }
}
