//! Single-peer userspace WireGuard. Never fall back to a direct data socket.
use super::{Outbound, direct::resolve_ips, model::Secret};
use crate::{
    dispatch::Driver,
    socks::Target,
    udp::{self, BUFFER, IDLE},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::OnceCell,
    time::{Instant, sleep, timeout},
};
use tokio_wireguard::{
    Config, Interface, UdpSocket, config,
    x25519::{PublicKey, StaticSecret},
};

/// Tunnel settings, spelled as in Clash Meta profiles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Options {
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv6: Option<String>,
    private_key: Secret<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pre_shared_key: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns: Option<Vec<IpAddr>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_dns_resolve: Option<bool>,
    public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_ips: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mtu: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    persistent_keepalive: Option<u16>,
}
fn key(s: &str) -> Option<[u8; 32]> {
    let bytes = STANDARD.decode(s).ok()?.try_into().ok()?;
    (bytes != [0; 32]).then_some(bytes)
}
fn parse(o: &Options) -> Option<(Config, Vec<IpAddr>)> {
    let mut addresses = Vec::new();
    let mut defaults = Vec::new();
    for (s, v4) in [(&o.ip, true), (&o.ipv6, false)] {
        let Some(s) = s else { continue };
        let ip: IpAddr = s.split('/').next()?.parse().ok()?;
        if ip.is_ipv4() != v4 || ip.is_unspecified() || s.contains(',') {
            return None;
        }
        addresses.push(if s.contains('/') {
            s.clone()
        } else {
            format!("{ip}/{}", if v4 { 32 } else { 128 })
        });
        defaults.push(if v4 {
            "0.0.0.0/0".to_owned()
        } else {
            "::/0".to_owned()
        });
    }
    let allowed = o.allowed_ips.clone().unwrap_or(defaults);
    if addresses.is_empty()
        || allowed.is_empty()
        || allowed.len() > 256
        || o.mtu.is_some_and(|m| !(1280..=9000).contains(&m))
    {
        return None;
    }
    let private_key = StaticSecret::from(key(o.private_key.expose())?);
    let public_key = PublicKey::from(key(&o.public_key)?);
    if public_key == PublicKey::from(&private_key) {
        return None;
    }
    let dns = o.dns.clone().unwrap_or_default();
    let remote = o.remote_dns_resolve.unwrap_or(!dns.is_empty());
    let config = Config {
        interface: config::Interface {
            address: addresses.join(",").parse().ok()?,
            private_key,
            listen_port: None,
            mtu: o.mtu,
        },
        peers: vec![config::Peer {
            endpoint: None,
            preshared_key: match &o.pre_shared_key {
                Some(s) => Some(key(s.expose())?),
                None => None,
            },
            public_key,
            allowed_ips: allowed
                .iter()
                .map(|s| s.parse())
                .collect::<Result<_, _>>()
                .ok()?,
            persistent_keepalive: o.persistent_keepalive.filter(|n| *n != 0),
        }],
    };
    if dns.len() > 8
        || (remote && dns.is_empty())
        || dns.iter().any(|ip| {
            ip.is_unspecified() || ip.is_multicast() || (remote && !allowed_target(&config, *ip))
        })
    {
        return None;
    }
    Some((config, if remote { dns } else { Vec::new() }))
}
fn allowed_target(cfg: &Config, ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !super::direct::is_fake_destination(ip)
        && cfg
            .interface
            .address
            .addresses()
            .any(|local| local.is_ipv4() == ip.is_ipv4())
        && cfg.peers[0].allowed_ips.iter().any(|net| net.contains(&ip))
}
impl Options {
    pub fn valid(&self) -> bool {
        parse(self).is_some()
    }
}
pub(super) fn build(
    server: crate::model::Server,
    options: &Options,
) -> Result<Outbound, &'static str> {
    let (config, dns) = parse(options).ok_or("invalid WireGuard configuration")?;
    Ok(Outbound::new(WireGuard(Arc::new(Tunnel {
        server,
        dns,
        config,
        dns_cache: DnsCache::default(),
        iface: OnceCell::new(),
    }))))
}
struct Tunnel {
    server: crate::model::Server,
    config: Config,
    dns: Vec<IpAddr>,
    dns_cache: DnsCache,
    iface: OnceCell<Interface>,
}

const DNS_CAPACITY: usize = 256;
const DNS_STAGGER: Duration = Duration::from_millis(200);

struct DnsAnswer {
    ips: Vec<IpAddr>,
    // None means share with current waiters only (TTL zero).
    expires: Option<Instant>,
}

type Lookup = Arc<OnceCell<Option<DnsAnswer>>>;

#[derive(Default)]
struct DnsCache(Mutex<HashMap<String, Lookup>>);

impl DnsCache {
    // An empty cell is a flight, not a lock on other domains. If its initializer
    // is cancelled, Tokio lets the next waiter initialize the same cell.
    fn lookup(&self, name: &str) -> io::Result<Lookup> {
        let mut entries = self.0.lock().unwrap();
        let now = Instant::now();
        if let Some(cell) = entries.get(name) {
            match cell.get() {
                None => return Ok(cell.clone()),
                Some(Some(answer)) if answer.expires.is_some_and(|end| now < end) => {
                    return Ok(cell.clone());
                }
                _ => {
                    entries.remove(name);
                }
            }
        }
        if entries.len() >= DNS_CAPACITY {
            // Prefer abandoned flights and expired entries. Never displace a
            // live flight (including a cancelled leader with waiting callers).
            let victim = entries
                .iter()
                .filter(|(_, cell)| cell.initialized() || Arc::strong_count(cell) == 1)
                .min_by_key(|(_, cell)| cell.get().and_then(|a| a.as_ref()?.expires))
                .map(|(key, _)| key.clone())
                .ok_or(io::ErrorKind::WouldBlock)?;
            entries.remove(&victim);
        }
        let cell = Arc::new(OnceCell::new());
        entries.insert(name.to_owned(), cell.clone());
        Ok(cell)
    }

    fn discard(&self, name: &str, cell: &Lookup) {
        let mut entries = self.0.lock().unwrap();
        if entries
            .get(name)
            .is_some_and(|current| Arc::ptr_eq(current, cell))
        {
            entries.remove(name);
        }
    }
}

struct WireGuard(Arc<Tunnel>);
impl Tunnel {
    async fn interface(&self) -> io::Result<&Interface> {
        self.iface
            .get_or_try_init(|| async {
                let local = &self.config.interface;
                let mut cfg = Config {
                    interface: config::Interface {
                        address: local.address,
                        listen_port: None,
                        private_key: local.private_key.clone(),
                        mtu: local.mtu,
                    },
                    peers: self.config.peers.clone(),
                };
                let host = self
                    .server
                    .host
                    .parse()
                    .map(crate::socks::Host::Ip)
                    .unwrap_or_else(|_| crate::socks::Host::Domain(self.server.host.clone()));
                let target = Target {
                    host,
                    port: self.server.port,
                };
                let ip = resolve_ips(&target)
                    .await?
                    .into_iter()
                    .next()
                    .ok_or(io::ErrorKind::AddrNotAvailable)?;
                cfg.peers[0].endpoint = Some(SocketAddr::new(ip, target.port));
                // These are growth limits, not eager allocations. Share credit across Rill
                // WG interfaces, not just the streams of this tunnel.
                use tokio_wireguard::tcp::BufferBudget;
                static EXTRA: std::sync::LazyLock<Arc<BufferBudget>> =
                    std::sync::LazyLock::new(|| Arc::new(BufferBudget::new(16 * 1024 * 1024)));
                let mut options = tokio_wireguard::interface::Options::default();
                options.tcp.client_budget = Some(EXTRA.clone());
                options.tcp.recv_buffer_size = 192 * 1024;
                options.tcp.send_buffer_size = 64 * 1024;
                Interface::new_with(cfg, options)
            })
            .await
    }
    async fn socket(&self, dst: SocketAddr) -> io::Result<UdpSocket> {
        let iface = self.interface().await?;
        let bind = iface
            .address()
            .addresses()
            .find(|ip| ip.is_ipv4() == dst.is_ipv4())
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        UdpSocket::bind(SocketAddr::new(bind, 0), iface).await
    }
    async fn query(&self, server: IpAddr, name: &str, kind: u16) -> io::Result<DnsAnswer> {
        use crate::dns::{self, wire};
        use ring::rand::{SecureRandom, SystemRandom};
        let mut bytes = [0; 2];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| io::Error::other("DNS query ID"))?;
        let id = u16::from_be_bytes(bytes);
        let query = dns::build_query_packet(id, name, kind)?;
        let dst = SocketAddr::new(server, 53);
        let socket = self.socket(dst).await?;
        socket.send_to(&query, dst).await?;
        let mut buf = [0; wire::MAX_MESSAGE + 1];
        loop {
            let (n, from) = socket.recv_from(&mut buf[..]).await?;
            let answer = &buf[..n];
            if from != dst
                || wire::response_id(answer) != Some(id)
                || n < query.len()
                || answer[4..6] != [0, 1]
                || answer[12..query.len()] != query[12..]
            {
                continue;
            }
            let received = Instant::now();
            let (mut ips, ttl) = dns::address_answer(answer, kind)?;
            ips.retain(|ip| allowed_target(&self.config, *ip));
            if ips.is_empty() {
                return Err(io::ErrorKind::NotFound.into());
            }
            return Ok(DnsAnswer {
                ips,
                expires: (ttl != 0).then(|| received + Duration::from_secs(ttl.into())),
            });
        }
    }

    // Start in configured server / family order. A fast failure advances
    // immediately; a silent server gets a head start, not a full timeout.
    async fn resolve_uncached(&self, name: &str) -> Option<DnsAnswer> {
        let address = self.config.interface.address;
        let kinds = [
            address.v4().map(|_| crate::dns::TYPE_A),
            address.v6().map(|_| crate::dns::TYPE_AAAA),
        ];
        let mut attempts = self
            .dns
            .iter()
            .copied()
            .flat_map(|server| kinds.into_iter().flatten().map(move |kind| (server, kind)))
            .peekable();
        let mut pending = FuturesUnordered::new();
        loop {
            if let Some((server, kind)) = attempts.next() {
                pending.push(timeout(
                    Duration::from_secs(2),
                    self.query(server, name, kind),
                ));
            }
            tokio::select! {
                biased;
                result = pending.next() => {
                    if let Ok(Ok(answer)) = result? {
                        return Some(answer);
                    }
                }
                _ = sleep(DNS_STAGGER), if attempts.peek().is_some() => {}
            }
        }
    }

    // Bootstrap only the endpoint directly. A failed tunnel query never retries via the OS.
    async fn remote_lookup(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let name =
            crate::dns::normalize_domain_name(name).map_err(|_| io::ErrorKind::InvalidInput)?;
        loop {
            let cell = self.dns_cache.lookup(&name)?;
            let result = cell.get_or_init(|| self.resolve_uncached(&name)).await;
            let Some(answer) = result else {
                self.dns_cache.discard(&name, &cell);
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "WireGuard DNS returned no allowed address",
                ));
            };
            match answer.expires {
                None => self.dns_cache.discard(&name, &cell),
                Some(end) if Instant::now() >= end => continue, // delayed waiter
                _ => {}
            }
            return Ok(answer.ips.clone());
        }
    }
    async fn destination(&self, target: &Target) -> io::Result<SocketAddr> {
        let ips = match &target.host {
            crate::socks::Host::Domain(name) if !self.dns.is_empty() => {
                self.remote_lookup(name).await?
            }
            _ => resolve_ips(target).await?,
        };
        ips.into_iter()
            .find(|ip| allowed_target(&self.config, *ip))
            .map(|ip| SocketAddr::new(ip, target.port))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "target outside WireGuard AllowedIPs",
                )
            })
    }
}
impl Driver for WireGuard {
    type Connection = tokio_wireguard::TcpStream;
    async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
        let dst = self.0.destination(target).await?;
        tokio_wireguard::TcpStream::connect(dst, self.0.interface().await?).await
    }
    async fn associate(
        &self,
        control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        udp::serve_fixed(control, hint, deadline, |flow| {
            let driver = WireGuard(self.0.clone());
            async move { driver.udp_flow(flow, deadline).await }
        })
        .await
    }

    async fn udp_flow(&self, mut flow: udp::Flow, deadline: Duration) -> io::Result<()> {
        let (socket, dst) = timeout(deadline, async {
            let dst = self.0.destination(&flow.dst).await?;
            let socket = self.0.socket(dst).await?;
            Ok::<_, io::Error>((socket, dst))
        })
        .await??;
        let src = Target::from(dst);
        let mut buf = vec![0; BUFFER];
        loop {
            tokio::select! {
                _ = sleep(IDLE) => return Ok(()),
                data = flow.recv() => {
                    let Some(data) = data else { return Ok(()) };
                    timeout(IDLE, socket.send_to(&data, dst)).await??;
                }
                packet = socket.recv_from(&mut buf[..]) => {
                    let (n, from) = packet?;
                    if from == dst { flow.respond(&src, &buf[..n]).await; }
                }
            }
        }
    }
}

#[cfg(test)]
mod demand;
#[cfg(test)]
mod throughput;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::wire;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_wireguard::{TcpListener, interface::Options as InterfaceOptions};

    fn loopback() -> (WireGuard, Interface) {
        let mut options = InterfaceOptions::default();
        // The peer must progress on events, never on the idle fallback during a test.
        options.poll_interval = Duration::from_secs(60);
        options.tcp.backlog = 4;
        options.udp.send_buffer_size = 1024; // One datagram slot for the backpressure test.
        loopback_with(options)
    }

    pub(super) fn loopback_with(options: InterfaceOptions) -> (WireGuard, Interface) {
        let (a, ap) = tokio_wireguard::x25519::keypair();
        let (b, bp) = tokio_wireguard::x25519::keypair();
        let psk = STANDARD.encode([19u8; 32]);
        let (mut remote, _) = parse(
            &serde_json::from_value(serde_json::json!({
                "ip": "10.12.0.1", "pre-shared-key": psk,
                "private-key": STANDARD.encode(b.to_bytes()), "public-key": STANDARD.encode(ap.as_bytes())
            })
            ).unwrap(),
        )
        .unwrap();
        // Let the system choose: a port picked beforehand could be taken by a
        // parallel test, whose socket would then receive this tunnel's packets.
        remote.interface.listen_port = Some(0);
        let peer = Interface::new_with(remote, options).unwrap();
        let port = peer.listen_port();
        let (config, dns) = parse(
            &serde_json::from_value(serde_json::json!({
                "ip": "10.12.0.2", "pre-shared-key": psk, "dns": ["10.12.0.1"],
                "remote-dns-resolve": true, "allowed-ips": ["10.12.0.1/32"],
                "private-key": STANDARD.encode(a.to_bytes()), "public-key": STANDARD.encode(bp.as_bytes())
            })
            ).unwrap(),
        )
        .unwrap();
        let driver = WireGuard(Arc::new(Tunnel {
            config,
            dns,
            server: format!("127.0.0.1:{port}").parse().unwrap(),
            dns_cache: DnsCache::default(),
            iface: OnceCell::new(),
        }));
        (driver, peer)
    }

    #[tokio::test]
    async fn wireguard_client_tcp_budget() {
        let (driver, _) = loopback();
        let options = driver.0.interface().await.unwrap().options();
        let defaults = InterfaceOptions::default();
        assert_eq!(defaults.tcp.recv_buffer_size, 64 * 1024);
        assert_eq!(defaults.tcp.send_buffer_size, 16 * 1024);
        assert!(options.tcp.recv_buffer_size > defaults.tcp.recv_buffer_size);
        assert!(options.tcp.send_buffer_size > defaults.tcp.send_buffer_size);
        assert!(options.tcp.client_budget.is_some());
        assert_eq!(options.tcp.recv_buffer_size, 192 * 1024);
        assert_eq!(options.tcp.send_buffer_size, 64 * 1024);
        assert_eq!(options.udp.recv_buffer_size, defaults.udp.recv_buffer_size);
        assert_eq!(options.udp.send_buffer_size, defaults.udp.send_buffer_size);
    }

    #[tokio::test]
    async fn wireguard_read_reopens_full_window() {
        const WINDOW: usize = 8192;
        let mut options = InterfaceOptions::default();
        options.poll_interval = Duration::from_secs(60);
        options.tcp.backlog = 1;
        options.tcp.recv_buffer_size = WINDOW;
        let (driver, peer) = loopback_with(options);
        let addr = "10.12.0.1:8000".parse::<SocketAddr>().unwrap();
        let listener = TcpListener::bind(addr, &peer).await.unwrap();
        let mut tx = driver.open(&Target::from(addr)).await.unwrap();
        let send_capacity = tx.interface().options().tcp.send_buffer_size;
        let (mut rx, _) = listener.accept().await.unwrap();

        // Once the send queue is full, writing one more window proves that
        // the peer ACKed a full window. Only a read can now unblock it.
        tx.write_all(&vec![42; send_capacity]).await.unwrap();
        let mut buf = [0; WINDOW];
        let refill = async |tx: &mut tokio_wireguard::TcpStream| {
            timeout(Duration::from_millis(500), tx.write_all(&[42; WINDOW]))
                .await
                .expect("window update waited for a timer")
                .unwrap();
        };
        refill(&mut tx).await;
        assert_eq!(rx.try_read(&mut buf[..]).unwrap(), WINDOW);
        refill(&mut tx).await;
        rx.read_exact(&mut buf).await.unwrap();
        refill(&mut tx).await;
        rx.split().0.read_exact(&mut buf).await.unwrap();
        refill(&mut tx).await;
        assert_eq!(buf, [42; WINDOW]);
    }

    #[tokio::test]
    async fn wireguard_overlapping_tcp() {
        timeout(Duration::from_secs(5), async {
            let (driver, peer) = loopback();
            let listener = TcpListener::bind("10.12.0.1:8000", &peer).await.unwrap();
            let target = Target::from("10.12.0.1:8000".parse::<SocketAddr>().unwrap());
            let mut first = driver.open(&target).await.unwrap();
            let (mut one, _) = listener.accept().await.unwrap();
            // Keep a request outstanding across registration on both interfaces.
            first.write_all(b"a").await.unwrap();
            assert_eq!(one.read_u8().await.unwrap(), b'a');
            let mut second = driver.open(&target).await.unwrap();
            let (mut two, _) = listener.accept().await.unwrap();
            assert_ne!(first.local_addr().unwrap(), second.local_addr().unwrap());
            second.write_all(b"b").await.unwrap();
            assert_eq!(two.read_u8().await.unwrap(), b'b');
            two.write_all(b"B").await.unwrap();
            assert_eq!(one.try_write(b"A").unwrap(), 1);
            let (a, b) = tokio::join!(first.read_u8(), second.read_u8());
            assert_eq!((a.unwrap(), b.unwrap()), (b'A', b'B'));
            drop(second);
            first.write_all(b"c").await.unwrap();
            assert_eq!(one.read_u8().await.unwrap(), b'c');
        })
        .await
        .expect("overlapping WireGuard streams stalled");
    }

    #[tokio::test]
    async fn wireguard_udp_send_wakes_after_backpressure() {
        timeout(Duration::from_secs(5), async {
            let (driver, peer) = loopback();
            let dst = "10.12.0.1:8001".parse::<SocketAddr>().unwrap();
            let server = UdpSocket::bind(dst, &peer).await.unwrap();
            let client = driver.0.socket(dst).await.unwrap();
            client.send_to(b"ready", dst).await.unwrap();
            let mut buf = [0; 8];
            let (_, src) = server.recv_from(&mut buf[..]).await.unwrap();

            // On this single-thread runtime the stack cannot drain the first
            // datagram before poll_send_to registers its writable waker.
            server.try_send_to(&mut [1], src).unwrap();
            let mut blocked = false;
            std::future::poll_fn(|cx| {
                let result = server.poll_send_to(cx, &[2], src);
                blocked |= result.is_pending();
                result
            })
            .await
            .unwrap();
            assert!(blocked);
            for byte in [1, 2] {
                let (n, from) = client.recv_from(&mut buf[..]).await.unwrap();
                assert_eq!(from, dst);
                assert_eq!(&buf[..n], &[byte]);
            }
        })
        .await
        .expect("UDP writer did not resume after the queue drained");
    }

    #[test]
    fn wireguard_dns_bounded_even_with_cancelled_lookups() {
        let cache = DnsCache::default();
        let mut busy = (0..DNS_CAPACITY)
            .map(|i| cache.lookup(&format!("{i}.invalid")).unwrap())
            .collect::<Vec<_>>();
        assert!(cache.lookup("another.invalid").is_err());
        assert!(Arc::ptr_eq(&busy[0], &cache.lookup("0.invalid").unwrap()));
        busy.pop(); // abandoned initializer
        assert!(cache.lookup("another.invalid").is_ok());
        drop(busy);
        for i in 0..2 * DNS_CAPACITY {
            let cell = cache.lookup(&format!("{i}.invalid")).unwrap();
            assert!(
                cell.set(Some(DnsAnswer {
                    ips: vec![IpAddr::from([10, 12, 0, 1])],
                    expires: Some(Instant::now() + Duration::from_secs(60)),
                }))
                .is_ok()
            );
        }
        assert_eq!(cache.0.lock().unwrap().len(), DNS_CAPACITY);
    }

    async fn request(resolver: &UdpSocket, name: &str) -> (wire::DnsQuery, SocketAddr) {
        let mut buf = [0; 512];
        let (n, src) = resolver.recv_from(&mut buf[..]).await.unwrap();
        let q = wire::parse_query(&buf[..n]).unwrap();
        assert_eq!(q.qname, name);
        (q, src)
    }

    async fn reply(resolver: &UdpSocket, name: &str, ip: [u8; 4], ttl: u32) {
        let (q, src) = request(resolver, name).await;
        let packet = wire::build_a_response(&q, ip.into(), ttl);
        resolver.send_to(&packet, src).await.unwrap();
    }

    #[tokio::test]
    async fn wireguard_dns_expiry_isolation_and_failure_recovery() {
        timeout(Duration::from_secs(6), async {
            let (first, peer) = loopback();
            let (second, other_peer) = loopback();
            let resolver = UdpSocket::bind("10.12.0.1:53", &peer).await.unwrap();
            let other = UdpSocket::bind("10.12.0.1:53", &other_peer).await.unwrap();
            let name = "same.invalid";
            let ip = [10, 12, 0, 1];
            let alias = async {
                let (q, src) = request(&resolver, name).await;
                let mut packet = wire::build_empty_noerror(&q);
                packet[7] = 3;
                // same.invalid -> dst.invalid (1s), both addresses live 60s.
                packet.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 1, 0, 6]);
                let dst = packet.len() as u8;
                packet.extend_from_slice(&[3, b'd', b's', b't', 0xc0, 17]);
                for last in [3, 1] {
                    packet.extend_from_slice(&[
                        0xc0, dst, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 12, 0, last,
                    ]);
                }
                resolver.send_to(&packet, src).await.unwrap();
            };
            let (result, ()) = tokio::join!(first.0.remote_lookup(name), alias);
            assert_eq!(result.unwrap(), [IpAddr::from(ip)]);
            let cached = Target {
                host: crate::socks::Host::Domain("Same.INVALID.".into()),
                port: 1234,
            };
            assert_eq!(
                first.0.destination(&cached).await.unwrap(),
                SocketAddr::new(ip.into(), 1234)
            );

            // Same question, different tunnel: no positive hit, even for an
            // identical configuration. An out-of-policy reply cannot win.
            let (denied, ()) = tokio::join!(
                second.0.remote_lookup(name),
                reply(&other, name, [10, 12, 0, 3], 60)
            );
            assert!(denied.is_err());
            let fail = async {
                let (q, src) = request(&other, name).await;
                other
                    .send_to(&wire::build_rcode(&q, wire::RCODE_SERVFAIL), src)
                    .await
                    .unwrap();
            };
            let (a, b, ()) = tokio::join!(
                second.0.remote_lookup(name),
                second.0.remote_lookup(name),
                fail
            );
            assert!(a.is_err() && b.is_err());
            let (retry, ()) =
                tokio::join!(second.0.remote_lookup(name), reply(&other, name, ip, 60));
            assert_eq!(retry.unwrap(), [IpAddr::from(ip)]);

            sleep(Duration::from_millis(1050)).await;
            let (expired, ()) = tokio::join!(
                first.0.remote_lookup(name),
                reply(&resolver, name, [10, 12, 0, 3], 60)
            );
            assert!(expired.is_err());
        })
        .await
        .expect("DNS cache isolation or expiry failed");
    }

    #[tokio::test]
    async fn wireguard_dns_cancelled_leader_releases_waiter() {
        timeout(Duration::from_secs(4), async {
            let (driver, peer) = loopback();
            let resolver = UdpSocket::bind("10.12.0.1:53", &peer).await.unwrap();
            let name = "cancel.invalid";
            let mut leader = Box::pin(driver.0.remote_lookup(name));
            tokio::select! {
                _ = request(&resolver, name) => {}
                _ = &mut leader => panic!("unexpected DNS completion"),
            }
            let waiter = driver.0.remote_lookup(name);
            tokio::pin!(waiter);
            // A different domain can complete while this flight is blocked.
            let other = "other.invalid";
            let ip = [10, 12, 0, 1];
            tokio::select! {
                biased;
                _ = &mut waiter => panic!("waiter completed before leader"),
                _ = async {
                    let (result, ()) = tokio::join!(driver.0.remote_lookup(other), reply(&resolver, other, ip, 60));
                    result.unwrap();
                } => {}
            }
            drop(leader);
            let (result, ()) = tokio::join!(waiter, reply(&resolver, name, ip, 60));
            assert_eq!(result.unwrap(), [IpAddr::from(ip)]);
        }).await.expect("waiter stuck after DNS cancellation");
    }

    #[tokio::test]
    async fn wireguard_dns_staggers_backup() {
        let (mut driver, peer) = loopback();
        let tunnel = Arc::get_mut(&mut driver.0).unwrap();
        // Two configured slots on one controlled socket; drop the first query.
        tunnel.dns.push(tunnel.dns[0]);
        let resolver = UdpSocket::bind("10.12.0.1:53", &peer).await.unwrap();
        let name = "backup.invalid";
        let ip = [10, 12, 0, 1];
        let serve = async {
            request(&resolver, name).await;
            reply(&resolver, name, ip, 60).await;
        };
        let start = Instant::now();
        timeout(Duration::from_millis(1500), async {
            let (result, ()) = tokio::join!(tunnel.remote_lookup(name), serve);
            assert_eq!(result.unwrap(), [IpAddr::from(ip)]);
        })
        .await
        .expect("backup waited for the full primary timeout");
        assert!(start.elapsed() >= DNS_STAGGER);
        eprintln!("backup: 2 requests, {:?}", start.elapsed());
    }

    #[tokio::test]
    async fn wireguard_dns_slow_loopback() {
        use futures_util::future::join_all;

        timeout(Duration::from_secs(8), async {
            let (driver, peer) = loopback();
            let resolver = UdpSocket::bind("10.12.0.1:53", &peer).await.unwrap();
            let mut buf = [0; 512];
            let mut replies = FuturesUnordered::new();
            for (name, count, parallel) in [
                ("warmup.invalid", 1, false),
                ("repeat.invalid", 8, false),
                ("parallel.invalid", 8, true),
            ] {
                let target = Target {
                    host: crate::socks::Host::Domain(name.into()),
                    port: 8080,
                };
                let lookup = async || {
                    let dst = driver.0.destination(&target).await.unwrap();
                    assert_eq!(dst, "10.12.0.1:8080".parse().unwrap());
                };
                let batch = async {
                    if parallel {
                        join_all((0..count).map(|_| lookup())).await;
                    } else {
                        for _ in 0..count {
                            lookup().await;
                        }
                    }
                };
                tokio::pin!(batch);
                let mut requests = 0;
                let start = Instant::now();
                loop {
                    tokio::select! {
                        _ = &mut batch => break,
                        packet = resolver.recv_from(&mut buf[..]) => {
                            let (n, src) = packet.unwrap();
                            let q = wire::parse_query(&buf[..n]).unwrap();
                            assert_eq!(q.qname, name);
                            requests += 1;
                            // Independent latency per request, not a serial server bottleneck.
                            replies.push(async move {
                                sleep(Duration::from_millis(80)).await;
                                (wire::build_a_response(&q, [10, 12, 0, 1].into(), 60), src)
                            });
                        }
                        Some((response, src)) = replies.next(), if !replies.is_empty() => {
                            resolver.send_to(&response, src).await.unwrap();
                        }
                    }
                }
                eprintln!(
                    "{name}: {count} lookups, {requests} requests, {:?}",
                    start.elapsed()
                );
                assert_eq!(requests, 1);
                assert!(replies.is_empty());
            }
        })
        .await
        .expect("slow DNS loopback timed out");
    }

    #[tokio::test]
    async fn wireguard_loopback() {
        timeout(Duration::from_secs(10), async {
            let (driver, peer) = loopback();
            let listener = TcpListener::bind("10.12.0.1:8000", &peer).await.unwrap();
            let denied = Target::from("10.12.0.3:8000".parse::<SocketAddr>().unwrap());
            assert!(driver.0.destination(&denied).await.is_err());
            let resolver = UdpSocket::bind("10.12.0.1:53", &peer).await.unwrap();
            let domain = Target {
                host: crate::socks::Host::Domain("only-in-tunnel.invalid".into()),
                port: 8000,
            };
            let answer = async || {
                let mut buf = [0; 512];
                let (n, src) = resolver.recv_from(&mut buf[..]).await.unwrap();
                let q = crate::dns::wire::parse_query(&buf[..n]).unwrap();
                assert_eq!(q.qname, "only-in-tunnel.invalid");
                let response = crate::dns::wire::build_a_response(&q, [10, 12, 0, 1].into(), 0);
                resolver.send_to(&response, src).await.unwrap();
            };
            let (result, ()) = tokio::join!(driver.open(&domain), answer());
            let mut client = result.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            client.write_all(b"abc").await.unwrap();
            let mut buf = [0; 3];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"abc");

            // Keep both UDP sockets live while each lookup creates a fresh one.
            let dst: SocketAddr = "10.12.0.1:8001".parse().unwrap();
            let receiver = UdpSocket::bind(dst, &peer).await.unwrap();
            let sender = UdpSocket::bind("10.12.0.2:8002", driver.0.interface().await.unwrap())
                .await
                .unwrap();
            for i in 0..6 {
                let (resolved, ()) = tokio::join!(driver.0.destination(&domain), answer());
                assert_eq!(resolved.unwrap(), client.peer_addr().unwrap());
                let mut data = [i, 1, 2];
                match i % 3 {
                    0 => sender.send_to(&data, dst).await.unwrap(),
                    1 => sender.try_send_to(&mut data, dst).unwrap(),
                    _ => std::future::poll_fn(|cx| sender.poll_send_to(cx, &data, dst))
                        .await
                        .unwrap(),
                };
                let (n, src) = receiver.recv_from(&mut buf[..]).await.unwrap();
                assert_eq!(src, sender.local_addr().unwrap());
                assert_eq!(&buf[..n], &data);
                receiver.send_to(&buf, src).await.unwrap();
                let (n, from) = sender.recv_from(&mut buf[..]).await.unwrap();
                assert_eq!(from, dst);
                assert_eq!(&buf[..n], &data);
            }
        })
        .await
        .expect("WireGuard loopback timed out");
    }
}
