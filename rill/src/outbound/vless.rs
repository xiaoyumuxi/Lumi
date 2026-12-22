use super::grpc::GrpcEndpoint;
use crate::{
    builtin::{Outbound, Stream},
    dispatch::Driver,
    model::{Reality, Server, Tls, Transport},
    socks::{Host, Target},
    udp::{self, IDLE},
};
use std::{io, net::IpAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::{
    net::TcpStream,
    time::{sleep, timeout},
};
use uuid::Uuid;

pub(super) mod reality;
mod ws;
pub(super) use ws::WsEndpoint;
#[derive(Clone)]
struct Vless<C> {
    server: String,
    id: Uuid,
    codec: Codec,
    flow: Option<String>,
    connect: C,
    udp: bool,
}
pub(super) fn build(
    server: Server,
    tls: Option<Tls>,
    id: Uuid,
    transport: Option<Transport>,
    reality: Option<Reality>,
    flow: Option<String>,
    module_dir: Option<PathBuf>,
) -> Result<Outbound, &'static str> {
    if flow.is_some() && module_dir.is_some() {
        return Err("VLESS flow requires static VLESS");
    }
    let (ws, grpc) = super::endpoints(transport, WsEndpoint::new)?;
    let load = || match module_dir {
        Some(dir) => rill_loader::load_vless(&dir)
            .map(|module| Codec::Native(Arc::new(module)))
            .map_err(|_| "cannot load vless module"),
        #[cfg(feature = "static-vless")]
        None => Ok(Codec::Static),
        #[cfg(not(feature = "static-vless"))]
        None => Err("static VLESS not compiled"),
    };
    build_with(server, tls, id, ws, grpc, reality, flow, load)
}

#[cfg(test)]
pub(super) fn build_in_process(
    server: Server,
    tls: Option<Tls>,
    id: Uuid,
) -> Result<Outbound, &'static str> {
    build_with(server, tls, id, None, None, None, None, || {
        Ok(Codec::Static)
    })
}

// Loading executes module code, so defer it until transport validation succeeds.
#[allow(clippy::too_many_arguments)]
fn build_with(
    server: Server,
    tls: Option<Tls>,
    id: Uuid,
    ws: Option<WsEndpoint>,
    grpc: Option<GrpcEndpoint>,
    reality: Option<Reality>,
    flow: Option<String>,
    load: impl FnOnce() -> Result<Codec, &'static str>,
) -> Result<Outbound, &'static str> {
    let Server { host, port } = server;
    let server = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    if ws.is_some() && grpc.is_some() {
        return Err("WS conflicts with gRPC");
    }
    if reality.is_some() && ws.is_some() {
        return Err("REALITY does not support WebSocket");
    }
    if flow.is_some() && (ws.is_some() || grpc.is_some()) {
        return Err("VLESS flow does not support WebSocket or gRPC");
    }

    let Some(tls) = tls else {
        if ws.is_some() {
            return Err("WSS requires TLS");
        }
        if reality.is_some() {
            return Err("REALITY requires TLS");
        }
        if flow.is_some() {
            return Err("VLESS flow requires TLS");
        }
        if let Some(grpc) = grpc {
            let codec = load()?;
            let authority = host;
            return Ok(Outbound::new(Vless {
                server,
                id,
                codec,
                flow,
                udp: false,
                connect: move |tcp| {
                    let grpc = grpc.clone();
                    let authority = authority.clone();
                    async move { grpc.upgrade(tcp, &authority, false).await }
                },
            }));
        }
        return Ok(Outbound::new(Vless {
            codec: load()?,
            udp: true,
            server,
            id,
            flow,
            connect: |tcp| std::future::ready(Ok(tcp)),
        }));
    };

    if let Some(reality) = reality {
        if tls.ca.is_some() {
            return Err("reality conflicts with --ca");
        }
        let name = tls.sni.ok_or("REALITY requires --sni")?;
        let codec = load()?;
        if let Some(grpc) = grpc {
            return Ok(Outbound::new(Vless {
                server,
                id,
                codec,
                flow,
                udp: false,
                connect: move |tcp| {
                    let name = name.clone();
                    let grpc = grpc.clone();
                    let reality = reality::RealityConfig::new(reality.public_key, reality.short_id);
                    async move {
                        let stream = reality::connect(tcp, &name, &reality).await?;
                        grpc.upgrade(stream, &name, true).await
                    }
                },
            }));
        }
        return Ok(Outbound::new(Vless {
            server,
            id,
            codec,
            flow,
            udp: true,
            connect: move |tcp| {
                let name = name.clone();
                let reality = reality::RealityConfig::new(reality.public_key, reality.short_id);
                async move { reality::connect(tcp, &name, &reality).await }
            },
        }));
    }

    let authority = tls.sni.clone().unwrap_or_else(|| host.clone());
    let alpn: &[&[u8]] = if grpc.is_some() { &[b"h2"] } else { &[] };
    let (connector, peer) = super::tls_client_alpn(&tls, &host, alpn)?;
    let codec = load()?;
    if let Some(ws) = ws {
        return Ok(Outbound::new(Vless {
            server,
            id,
            codec,
            flow,
            udp: false,
            connect: move |tcp| {
                let tls = connector.connect(peer.clone(), tcp);
                let ws = ws.clone();
                async move { ws.upgrade(tls.await?).await }
            },
        }));
    }
    if let Some(grpc) = grpc {
        return Ok(Outbound::new(Vless {
            server,
            id,
            codec,
            flow,
            udp: false,
            connect: move |tcp| {
                let tls = connector.connect(peer.clone(), tcp);
                let grpc = grpc.clone();
                let authority = authority.clone();
                async move { grpc.upgrade(tls.await?, &authority, true).await }
            },
        }));
    }
    Ok(Outbound::new(Vless {
        server,
        id,
        codec,
        flow,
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
        self.dial(
            self.codec
                .header(self.id, target, 1, self.flow.as_deref())?,
            true,
        )
        .await
    }
    async fn relay(&self, local: TcpStream, remote: S) -> io::Result<()> {
        relay(&self.codec, local, remote).await
    }
    fn relay_stream<L: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        local: L,
        remote: S,
    ) -> impl Future<Output = io::Result<()>> + Send {
        relay(&self.codec, local, remote)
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
            async move { driver.udp_flow(flow, deadline).await }
        })
        .await
    }

    async fn udp_flow(&self, flow: udp::Flow, deadline: Duration) -> io::Result<()> {
        if !self.udp {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let stream = timeout(
            deadline,
            self.dial(
                self.codec
                    .header(self.id, &flow.dst, 2, self.flow.as_deref())?,
                true,
            ),
        )
        .await??;
        framed(&self.codec, stream, flow, deadline).await
    }
}
async fn framed(
    codec: &Codec,
    stream: impl Stream,
    mut flow: udp::Flow,
    deadline: Duration,
) -> io::Result<()> {
    let (mut rx, mut tx) = split(stream);
    let mut first = true;
    loop {
        // read_exact is not cancellation safe. Keep the same read alive
        // across uploads, including while waiting for the response header.
        let read = async {
            if first {
                response(codec, &mut rx).await?;
                first = false;
            }
            read_packet(&mut rx).await
        };
        tokio::pin!(read);
        let packet = loop {
            tokio::select! {
                _ = sleep(IDLE) => return Ok(()),
                result = &mut read => break result?,
                data = flow.recv() => {
                    let Some(data) = data else { return Ok(()) };
                    timeout(deadline, write_packet(&mut tx, &data)).await??;
                }
            }
        };
        flow.respond(&flow.dst, &packet).await;
    }
}

#[derive(Clone)]
enum Codec {
    #[cfg(any(feature = "static-vless", test))]
    Static,
    Native(Arc<rill_loader::VlessModule>),
}

impl Codec {
    fn header(
        &self,
        id: Uuid,
        target: &Target,
        command: u8,
        flow: Option<&str>,
    ) -> io::Result<Vec<u8>> {
        let (kind, address): (u8, &[u8]) = match &target.host {
            Host::Ip(IpAddr::V4(ip)) => (1, &ip.octets()),
            Host::Domain(name) => (2, name.as_bytes()),
            Host::Ip(IpAddr::V6(ip)) => (3, &ip.octets()),
        };
        match self {
            Self::Native(module) => {
                if flow.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "flow requires static VLESS",
                    ));
                }
                module.header(id.as_bytes(), command, target.port, kind, address)
            }
            #[cfg(any(feature = "static-vless", test))]
            Self::Static => {
                let mut header = vec![0];
                header.extend_from_slice(id.as_bytes());
                match flow {
                    Some(flow) => {
                        let value = flow.as_bytes();
                        let len =
                            u8::try_from(value.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
                        // VLESS Addons protobuf: field 1 (flow) = tag 0x0a, length, string.
                        header.push(2 + len);
                        header.push(0x0a);
                        header.push(len);
                        header.extend_from_slice(value);
                    }
                    None => header.push(0),
                }
                header.push(command);
                header.extend_from_slice(&target.port.to_be_bytes());
                header.push(kind);
                if kind == 2 {
                    header.push(
                        u8::try_from(address.len()).map_err(|_| io::ErrorKind::InvalidInput)?,
                    );
                }
                header.extend_from_slice(address);
                Ok(header)
            }
        }
    }
}

async fn response(codec: &Codec, rx: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut prefix = [0; 2];
    rx.read_exact(&mut prefix).await?;
    let len = match codec {
        Codec::Native(module) => module.response(prefix)?,
        #[cfg(any(feature = "static-vless", test))]
        Codec::Static => {
            if prefix[0] != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            usize::from(prefix[1])
        }
    };
    let mut addons = [0; 255];
    rx.read_exact(addons.get_mut(..len).ok_or(io::ErrorKind::InvalidData)?)
        .await?;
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
async fn relay(
    codec: &Codec,
    local: impl AsyncRead + AsyncWrite + Unpin + Send,
    remote: impl AsyncRead + AsyncWrite + Unpin + Send,
) -> io::Result<()> {
    let (src, dst) = split(local);
    let (mut rx, tx) = split(remote);
    tokio::try_join!(rill_relay::pump(src, tx), async {
        response(codec, &mut rx).await?;
        rill_relay::pump(rx, dst).await
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vless;

    #[cfg(not(feature = "static-vless"))]
    #[test]
    fn typed_build_never_falls_back_to_a_module() {
        let server = "127.0.0.1:443".parse().unwrap();
        assert!(matches!(
            build(server, None, Uuid::from_u128(1), None, None, None, None),
            Err("static VLESS not compiled")
        ));
    }

    #[test]
    fn transport_errors_precede_module_execution() {
        let server = || "127.0.0.1:443".parse().unwrap();
        let id = Uuid::from_u128(1);
        let load = || panic!("module loaded before transport validation");
        let ws = Some(WsEndpoint::new("example.test", "/").unwrap());
        assert!(matches!(
            build_with(server(), None, id, ws, None, None, None, load),
            Err("WSS requires TLS")
        ));
        let dir = tempfile::tempdir().unwrap();
        let tls = Tls {
            sni: None,
            ca: Some(dir.path().join("missing.pem")),
            insecure: false,
        };
        assert!(matches!(
            build_with(server(), Some(tls), id, None, None, None, None, load),
            Err("invalid CA file")
        ));
    }

    #[tokio::test]
    async fn uploads_during_partial_vless_response() {
        use tokio::{net::UdpSocket, sync::mpsc};
        let limit = Duration::from_secs(3);
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = Target::from_address("dns.example:53").unwrap();
        let (stream, mut peer) = tokio::io::duplex(1);
        let (tx, rx) = mpsc::channel(1);
        let worker = framed(
            &Codec::Static,
            stream,
            udp::Flow {
                output: udp::Output::Socks(relay, client.local_addr().unwrap()),
                dst: dst.clone(),
                queue: rx,
            },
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
        assert_eq!(
            Codec::Static.header(Uuid::nil(), &target, 2, None).unwrap(),
            expected
        );
        expected[18] = 1;
        assert_eq!(
            Codec::Static.header(Uuid::nil(), &target, 1, None).unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn packet_boundaries_after_response_addons() {
        let mut wire = vec![0, 2, 9, 8];
        write_packet(&mut wire, &[7; 258]).await.unwrap();
        write_packet(&mut wire, b"end").await.unwrap();
        assert_eq!(&wire[4..6], &[1, 2]);
        assert_eq!(&wire[264..], b"\x00\x03end");
        let mut rx = wire.as_slice();
        response(&Codec::Static, &mut rx).await.unwrap();
        assert_eq!(read_packet(&mut rx).await.unwrap(), [7; 258]);
        assert_eq!(read_packet(&mut rx).await.unwrap(), b"end");
        assert!(rx.is_empty());
        assert!(
            response(&Codec::Static, &mut &b"\x01\x00"[..])
                .await
                .is_err()
        );
        assert!(read_packet(&mut &b"\x00\x02a"[..]).await.is_err());
        assert!(write_packet(&mut wire, &vec![0; 65536]).await.is_err());
    }
}
