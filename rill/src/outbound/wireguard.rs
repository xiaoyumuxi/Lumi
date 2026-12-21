//! Single-peer userspace WireGuard. Never fall back to a direct data socket.
use super::{Outbound, Parameters, direct::resolve_ips};
use crate::{
    dispatch::Driver,
    socks::Target,
    udp::{self, BUFFER, IDLE},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::OnceCell,
    time::{sleep, timeout},
};
use tokio_wireguard::{
    Config, Interface, UdpSocket, config,
    x25519::{PublicKey, StaticSecret},
};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Options {
    ip: Option<String>,
    ipv6: Option<String>,
    private_key: String,
    pre_shared_key: Option<String>,
    dns: Option<Vec<IpAddr>>,
    remote_dns_resolve: Option<bool>,
    public_key: String,
    allowed_ips: Option<Vec<String>>,
    mtu: Option<usize>,
    persistent_keepalive: Option<u16>,
}
fn key(s: &str) -> Option<[u8; 32]> {
    let bytes = STANDARD.decode(s).ok()?.try_into().ok()?;
    (bytes != [0; 32]).then_some(bytes)
}
fn parse(raw: &str) -> Option<(Config, Vec<IpAddr>)> {
    let o: Options = serde_json::from_str(raw).ok()?;
    let mut addresses = Vec::new();
    let mut defaults = Vec::new();
    for (s, v4) in [(o.ip, true), (o.ipv6, false)] {
        let Some(s) = s else { continue };
        let ip: IpAddr = s.split('/').next()?.parse().ok()?;
        if ip.is_ipv4() != v4 || ip.is_unspecified() || s.contains(',') {
            return None;
        }
        addresses.push(if s.contains('/') {
            s
        } else {
            format!("{ip}/{}", if v4 { 32 } else { 128 })
        });
        defaults.push(if v4 {
            "0.0.0.0/0".to_owned()
        } else {
            "::/0".to_owned()
        });
    }
    let allowed = o.allowed_ips.unwrap_or(defaults);
    if addresses.is_empty()
        || allowed.is_empty()
        || allowed.len() > 256
        || o.mtu.is_some_and(|m| !(1280..=9000).contains(&m))
    {
        return None;
    }
    let private_key = StaticSecret::from(key(&o.private_key)?);
    let public_key = PublicKey::from(key(&o.public_key)?);
    if public_key == PublicKey::from(&private_key) {
        return None;
    }
    let dns = o.dns.unwrap_or_default();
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
            preshared_key: match o.pre_shared_key {
                Some(s) => Some(key(&s)?),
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
pub fn valid_options(raw: &str) -> bool {
    parse(raw).is_some()
}
pub(super) fn factory(p: &mut Parameters) -> Result<Outbound, &'static str> {
    let server = p.server()?;
    let (config, dns) = super::credential("RILL_WG_CONFIG")
        .and_then(|s| parse(&s))
        .ok_or("invalid WireGuard configuration")?;
    Ok(Outbound::new(WireGuard(Arc::new(Tunnel {
        server,
        dns,
        config,
        iface: OnceCell::new(),
    }))))
}
struct Tunnel {
    server: crate::model::Server,
    config: Config,
    dns: Vec<IpAddr>,
    iface: OnceCell<Interface>,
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
                Interface::new(cfg)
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
    async fn query(&self, server: IpAddr, name: &str, kind: u16) -> io::Result<Vec<IpAddr>> {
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
            if answer[2] & 0xfa != 0x80 || answer[3] & 15 != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return dns::extract_addresses(answer, kind);
        }
    }
    // Bootstrap only the endpoint directly. A failed tunnel query never retries via the OS.
    async fn remote_lookup(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let address = self.config.interface.address;
        for &server in &self.dns {
            for (enabled, kind) in [
                (address.v4().is_some(), crate::dns::TYPE_A),
                (address.v6().is_some(), crate::dns::TYPE_AAAA),
            ] {
                if enabled
                    && let Ok(Ok(ips)) =
                        timeout(Duration::from_secs(2), self.query(server, name, kind)).await
                    && ips.iter().any(|ip| allowed_target(&self.config, *ip))
                {
                    return Ok(ips);
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "WireGuard DNS returned no allowed address",
        ))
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
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn wireguard_loopback() {
        timeout(Duration::from_secs(10),async {
            let (a,ap)=tokio_wireguard::x25519::keypair();
            let (b,bp)=tokio_wireguard::x25519::keypair();
            let port=std::net::UdpSocket::bind("[::1]:0").unwrap().local_addr().unwrap().port();
            let psk=STANDARD.encode([19u8;32]);
            let (mut remote,_)=parse(&serde_json::json!({"ip":"10.12.0.1","pre-shared-key":psk,"private-key":STANDARD.encode(b.to_bytes()),"public-key":STANDARD.encode(ap.as_bytes())}).to_string()).unwrap();
            remote.interface.listen_port=Some(port);
            let peer=Interface::new(remote).unwrap();
            let listener=tokio_wireguard::TcpListener::bind("10.12.0.1:8000",&peer).await.unwrap();
            let (config,dns)=parse(&serde_json::json!({"ip":"10.12.0.2","pre-shared-key":psk,"dns":["10.12.0.1"],"remote-dns-resolve":true,"private-key":STANDARD.encode(a.to_bytes()),"public-key":STANDARD.encode(bp.as_bytes()),"allowed-ips":["10.12.0.1/32"]}).to_string()).unwrap();
            let driver=WireGuard(Arc::new(Tunnel{config,dns,server:format!("127.0.0.1:{port}").parse().unwrap(),iface:OnceCell::new()}));
            let target=|s:&str|Target::from(s.parse::<SocketAddr>().unwrap());
            assert!(driver.0.destination(&target("10.12.0.3:8000")).await.is_err());
            let resolver=UdpSocket::bind("10.12.0.1:53",&peer).await.unwrap();
            let answer=async {
                let mut buf=[0;512];
                let (n,src)=resolver.recv_from(&mut buf[..]).await.unwrap();
                let q=crate::dns::wire::parse_query(&buf[..n]).unwrap();
                assert_eq!(q.qname, "only-in-tunnel.invalid");
                let response=crate::dns::wire::build_a_response(&q,[10,12,0,1].into(),60);
                resolver.send_to(&response,src).await.unwrap();
            };
            let domain=Target{host:crate::socks::Host::Domain("only-in-tunnel.invalid".into()),port:8000};
            let (result,())=tokio::join!(driver.open(&domain),answer);
            let mut client=result.unwrap();
            let (mut server,_)=listener.accept().await.unwrap();
            client.write_all(b"abc").await.unwrap();
            let mut buf=[0;3];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf,b"abc");
            let receiver=UdpSocket::bind("10.12.0.1:8001",&peer).await.unwrap();
            let sender=UdpSocket::bind("10.12.0.2:0",driver.0.interface().await.unwrap()).await.unwrap();
            sender.send_to(b"xyz","10.12.0.1:8001").await.unwrap();
            receiver.recv_from(&mut buf[..]).await.unwrap();
            assert_eq!(&buf,b"xyz");
        }).await.expect("WireGuard loopback timed out");
    }
}
