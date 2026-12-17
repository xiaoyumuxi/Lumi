use crate::{
    builtin::{Outbound, Parameters, Stream, trust},
    dispatch::Driver,
    model::{Proxy, Secret, Server, Tls},
    socks::{Host, Target},
    udp::{self, IDLE, respond},
};
use std::{
    env, io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy, split};
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, pki_types::ServerName},
};
use uuid::Uuid;
pub(crate) fn factory(p: &mut Parameters) -> Result<Outbound, &'static str> {
    let server = p.server()?;
    let tls = if p.args.contains("--plain") {
        None
    } else {
        Some(p.tls()?)
    };
    let uuid = env::var("RILL_VLESS_UUID")
        .ok()
        .and_then(|v| Uuid::parse_str(&v).ok())
        .ok_or("missing or invalid RILL_VLESS_UUID")?;
    let ws = WsEndpoint::parse(&mut p.args)?;
    let proxy = Proxy::Vless {
        uuid: Secret::new(uuid),
    };
    super::build_node(p.remote_node(server, tls, proxy), ws)
}

mod ws;
pub(super) use ws::WsEndpoint;
#[derive(Clone)]
struct Vless<C> {
    server: String,
    id: Uuid,
    connect: C,
    udp: bool,
}
pub(super) fn build(
    server: Server,
    tls: Option<Tls>,
    id: Uuid,
    ws: Option<WsEndpoint>,
) -> Result<Outbound, &'static str> {
    let Server { host, port } = server;
    let server = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let Some(tls) = tls else {
        if ws.is_some() {
            return Err("WSS requires TLS");
        }
        return Ok(Outbound::new(Vless {
            udp: true,
            server,
            id,
            connect: |tcp| std::future::ready(Ok(tcp)),
        }));
    };
    let name = tls.sni.unwrap_or(host);
    let (roots, _) = trust(tls.ca)?;
    let peer = ServerName::try_from(name).map_err(|_| "invalid server name")?;
    #[allow(deprecated)] // Share rsteria2's ring backend; no post-quantum KEX.
    let cfg = ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring supports TLS 1.3")
    .with_root_certificates(roots)
    .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(cfg));
    if let Some(ws) = ws {
        return Ok(Outbound::new(Vless {
            server,
            id,
            udp: false,
            connect: move |tcp| {
                let tls = connector.connect(peer.clone(), tcp);
                let ws = ws.clone();
                async move { ws.upgrade(tls.await?).await }
            },
        }));
    }
    Ok(Outbound::new(Vless {
        server,
        id,
        udp: true,
        connect: move |tcp| connector.connect(peer.clone(), tcp),
    }))
}
impl<C, F, S> Vless<C>
where
    C: Fn(TcpStream) -> F,
    F: Future<Output = io::Result<S>>,
    S: Stream,
{
    async fn dial(&self, header: Vec<u8>, nodelay: bool) -> io::Result<S> {
        let tcp = TcpStream::connect(&self.server).await?;
        if nodelay {
            tcp.set_nodelay(true)?;
        }
        let mut stream = (self.connect)(tcp).await?;
        stream.write_all(&header).await?;
        stream.flush().await?;
        Ok(stream)
    }
}
impl<C, F, S> Driver for Vless<C>
where
    C: Fn(TcpStream) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = io::Result<S>> + Send,
    S: Stream,
{
    type Connection = S;
    async fn open(&self, target: &Target) -> io::Result<S> {
        self.dial(request(self.id, target), false).await
    }
    async fn relay(&self, local: TcpStream, remote: S) -> io::Result<()> {
        relay(local, remote).await
    }
    async fn associate(
        &self,
        mut control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        if !self.udp {
            return crate::socks::reply(&mut control, 7).await;
        }
        udp::serve_fixed(control, hint, deadline, |flow| {
            let driver = self.clone();
            async move {
                let stream = timeout(
                    deadline,
                    driver.dial(udp_request(driver.id, &flow.dst), true),
                )
                .await??;
                framed(
                    stream,
                    flow.relay,
                    flow.client,
                    flow.dst,
                    flow.queue,
                    deadline,
                )
                .await
            }
        })
        .await
    }
}
async fn framed(
    stream: impl Stream,
    relay: Arc<UdpSocket>,
    client: SocketAddr,
    dst: Target,
    mut queue: mpsc::Receiver<Vec<u8>>,
    deadline: Duration,
) -> io::Result<()> {
    let (mut rx, mut tx) = split(stream);
    let mut first = true;
    loop {
        // read_exact is not cancellation safe. Keep the same read alive
        // across uploads, including while waiting for the response header.
        let read = async {
            if first {
                response(&mut rx).await?;
                first = false;
            }
            read_packet(&mut rx).await
        };
        tokio::pin!(read);
        let packet = loop {
            tokio::select! {
                _ = sleep(IDLE) => return Ok(()),
                result = &mut read => break result?,
                data = queue.recv() => {
                    let Some(data) = data else { return Ok(()) };
                    timeout(deadline, write_packet(&mut tx, &data)).await??;
                }
            }
        };
        respond(&relay, client, &dst, &packet).await;
    }
}

pub fn request(id: Uuid, target: &Target) -> Vec<u8> {
    header(id, target, 1)
}

pub fn udp_request(id: Uuid, target: &Target) -> Vec<u8> {
    header(id, target, 2)
}

fn header(id: Uuid, target: &Target, command: u8) -> Vec<u8> {
    let mut header = vec![0];
    header.extend_from_slice(id.as_bytes());
    header.extend_from_slice(&[0, command]); // No addons
    header.extend_from_slice(&target.port.to_be_bytes());
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            header.push(1);
            header.extend_from_slice(&ip.octets());
        }
        Host::Domain(name) => {
            header.extend_from_slice(&[2, name.len() as u8]);
            header.extend_from_slice(name.as_bytes());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            header.push(3);
            header.extend_from_slice(&ip.octets());
        }
    }
    header
}

pub async fn response(rx: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    if rx.read_u8().await? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let len = rx.read_u8().await? as usize;
    rx.read_exact(&mut [0; 255][..len]).await?;
    Ok(())
}

// Standard fixed-destination UDP: only a big-endian length precedes each payload.
pub async fn write_packet(tx: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    tx.write_u16(len).await?;
    tx.write_all(data).await?;
    tx.flush().await
}

pub async fn read_packet(rx: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut data = vec![0; rx.read_u16().await? as usize];
    rx.read_exact(&mut data).await?;
    Ok(data)
}

// A VLESS peer may not send its header until the target sends data.
// Upload must proceed independently, including the client's first payload.
pub async fn relay(local: impl Stream, remote: impl Stream) -> io::Result<()> {
    let (mut src, mut dst) = split(local);
    let (mut rx, mut tx) = split(remote);
    tokio::try_join!(
        async {
            copy(&mut src, &mut tx).await?;
            tx.shutdown().await
        },
        async {
            response(&mut rx).await?;
            copy(&mut rx, &mut dst).await?;
            dst.shutdown().await
        }
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vless;
    #[tokio::test]
    async fn uploads_during_partial_vless_response() {
        let limit = Duration::from_secs(3);
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = Target::from_address("dns.example:53").unwrap();
        let (stream, mut peer) = tokio::io::duplex(1);
        let (tx, rx) = mpsc::channel(1);
        let worker = framed(
            stream,
            relay,
            client.local_addr().unwrap(),
            dst.clone(),
            rx,
            limit,
        );
        let exercise = async {
            tx.send(vec![1]).await.unwrap();
            assert_eq!(vless::read_packet(&mut peer).await.unwrap(), [1]);
            // Capacity one forces the reader to consume part of the header
            // before the second upload and part of the frame before the third.
            peer.write_all(&[0, 1]).await.unwrap();
            tx.send(vec![2]).await.unwrap();
            assert_eq!(vless::read_packet(&mut peer).await.unwrap(), [2]);
            peer.write_all(&[9, 0, 2, 7]).await.unwrap();
            tx.send(vec![3]).await.unwrap();
            assert_eq!(vless::read_packet(&mut peer).await.unwrap(), [3]);
            peer.write_all(&[8]).await.unwrap();
            let mut packet = [0; 64];
            let (n, _) = client.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..n], dst.packet([0; 3], &[7, 8]));
            drop(tx);
        };
        timeout(limit, async { tokio::join!(worker, exercise).0 })
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn fixed_udp_and_tcp_differ_only_in_command() {
        let target = Target::from_address("a.test:443").unwrap();
        let mut expected = vec![0; 18];
        expected.extend_from_slice(b"\x02\x01\xbb\x02\x06a.test");
        assert_eq!(udp_request(Uuid::nil(), &target), expected);
        expected[18] = 1;
        assert_eq!(request(Uuid::nil(), &target), expected);
    }

    #[tokio::test]
    async fn packet_boundaries_after_response_addons() {
        let mut wire = vec![0, 2, 9, 8];
        write_packet(&mut wire, &[7; 258]).await.unwrap();
        write_packet(&mut wire, b"end").await.unwrap();
        assert_eq!(&wire[4..6], &[1, 2]);
        assert_eq!(&wire[264..], b"\x00\x03end");
        let mut rx = wire.as_slice();
        response(&mut rx).await.unwrap();
        assert_eq!(read_packet(&mut rx).await.unwrap(), [7; 258]);
        assert_eq!(read_packet(&mut rx).await.unwrap(), b"end");
        assert!(rx.is_empty());
        assert!(response(&mut &b"\x01\x00"[..]).await.is_err());
        assert!(read_packet(&mut &b"\x00\x02a"[..]).await.is_err());
        assert!(write_packet(&mut wire, &vec![0; 65536]).await.is_err());
    }
}
