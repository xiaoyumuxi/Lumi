//! Single-peer userspace WireGuard. Never fall back to a direct data socket.
use super::{Outbound, Parameters, direct::resolve_ips};
use crate::{
    dispatch::Driver,
    socks::Target,
    udp::{self, BUFFER, IDLE, respond},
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
    public_key: String,
    allowed_ips: Option<Vec<String>>,
    mtu: Option<usize>,
    persistent_keepalive: Option<u16>,
}
fn key(s: &str) -> Option<[u8; 32]> {
    let bytes = STANDARD.decode(s).ok()?.try_into().ok()?;
    (bytes != [0; 32]).then_some(bytes)
}
fn parse(raw: &str) -> Option<Config> {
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
    Some(Config {
        interface: config::Interface {
            address: addresses.join(",").parse().ok()?,
            private_key,
            listen_port: None,
            mtu: o.mtu,
        },
        peers: vec![config::Peer {
            endpoint: None,
            public_key,
            allowed_ips: allowed
                .iter()
                .map(|s| s.parse())
                .collect::<Result<_, _>>()
                .ok()?,
            persistent_keepalive: o.persistent_keepalive.filter(|n| *n != 0),
        }],
    })
}
pub fn valid_options(raw: &str) -> bool {
    parse(raw).is_some()
}
pub(super) fn factory(p: &mut Parameters) -> Result<Outbound, &'static str> {
    let server = p.server()?;
    let config = super::credential("RILL_WG_CONFIG")
        .and_then(|s| parse(&s))
        .ok_or("invalid WireGuard configuration")?;
    Ok(Outbound::new(WireGuard(Arc::new(Tunnel {
        server,
        config,
        iface: OnceCell::new(),
    }))))
}
struct Tunnel {
    server: crate::model::Server,
    config: Config,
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
    async fn destination(&self, target: &Target) -> io::Result<SocketAddr> {
        let address = &self.config.interface.address;
        resolve_ips(target)
            .await?
            .into_iter()
            .find(|ip| {
                address
                    .addresses()
                    .any(|local| local.is_ipv4() == ip.is_ipv4())
                    && self.config.peers[0]
                        .allowed_ips
                        .iter()
                        .any(|net| net.contains(ip))
            })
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
        let tunnel = self.0.clone();
        udp::serve_fixed(control,hint,deadline,move |mut flow|{
            let tunnel=tunnel.clone();
            async move {
                let (socket,dst)=timeout(deadline,async {
                    let dst=tunnel.destination(&flow.dst).await?;
                    let iface=tunnel.interface().await?;
                    let bind=iface.address().addresses().find(|ip|ip.is_ipv4()==dst.is_ipv4()).ok_or(io::ErrorKind::AddrNotAvailable)?;
                    let socket=UdpSocket::bind(SocketAddr::new(bind,0),iface).await?;
                    Ok::<_,io::Error>((socket,dst))
                }).await??;
                let src=Target::from(dst);
                let mut buf=vec![0;BUFFER];
                loop {tokio::select!{
                    _=sleep(IDLE)=>return Ok(()),
                    data=flow.queue.recv()=>{let Some(data)=data else{return Ok(())};timeout(IDLE,socket.send_to(&data,dst)).await??;},
                    packet=socket.recv_from(&mut buf[..])=>{let (n,from)=packet?;if from==dst {respond(&flow.relay,flow.client,&src,&buf[..n]).await;}}
                }}
            }
        }).await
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
            let mut remote=parse(&serde_json::json!({"ip":"10.12.0.1","private-key":STANDARD.encode(b.to_bytes()),"public-key":STANDARD.encode(ap.as_bytes())}).to_string()).unwrap();
            remote.interface.listen_port=Some(port);
            let peer=Interface::new(remote).unwrap();
            let listener=tokio_wireguard::TcpListener::bind("10.12.0.1:8000",&peer).await.unwrap();
            let config=parse(&serde_json::json!({"ip":"10.12.0.2","private-key":STANDARD.encode(a.to_bytes()),"public-key":STANDARD.encode(bp.as_bytes()),"allowed-ips":["10.12.0.1/32"]}).to_string()).unwrap();
            let driver=WireGuard(Arc::new(Tunnel{config,server:format!("127.0.0.1:{port}").parse().unwrap(),iface:OnceCell::new()}));
            let target=|s:&str|Target::from(s.parse::<SocketAddr>().unwrap());
            assert!(driver.0.destination(&target("10.12.0.3:8000")).await.is_err());
            let mut client=driver.open(&target("10.12.0.1:8000")).await.unwrap();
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
