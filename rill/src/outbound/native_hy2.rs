use super::{Outbound, Parameters, trust};
use crate::{
    dispatch::Driver,
    model::{Proxy, Secret},
    socks::Target,
    udp::{self, BUFFER, IDLE, accept, respond},
};
use std::{
    env, io,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Instant, sleep, timeout},
};

pub(super) fn factory(p: &mut Parameters) -> Result<Outbound, &'static str> {
    let invalid = "invalid arguments";
    // Reject missing values before pico_args can consume another flag as a value.
    let args = p.args.clone().finish();
    if args.chunks(2).any(|pair| {
        pair.len() != 2 || pair[1].is_empty() || pair[1].as_encoded_bytes().starts_with(b"--")
    }) {
        return Err(invalid);
    }
    let server = p.server()?;
    let tls = p.tls()?;
    let auth =
        Secret::new(env::var("RILL_HY2_AUTH").map_err(|_| "missing or invalid RILL_HY2_AUTH")?);
    let up_mbps = p
        .args
        .opt_value_from_str("--up-mbps")
        .map_err(|_| invalid)?;
    let down_mbps = p
        .args
        .opt_value_from_str("--down-mbps")
        .map_err(|_| invalid)?;
    let rest = std::mem::replace(&mut p.args, pico_args::Arguments::from_vec(Vec::new())).finish();
    let [flag, dir] = rest.as_slice() else {
        return Err(invalid);
    };
    if flag != "--module-dir" {
        return Err(invalid);
    }
    let proxy = Proxy::Hy2 {
        auth: auth.clone(),
        up_mbps,
        down_mbps,
    };
    p.remote_node(server.clone(), Some(tls.clone()), proxy)
        .validate()?;
    let (_, ca_pem) = trust(tls.ca)?;
    let rate = |mbps: Option<u32>| u64::from(mbps.unwrap_or_default()) * 125_000;
    let (initial, maximum) = rill_relay::limits_kib();
    let config = serde_json::json!({
        "buffer_kib": initial, "buffer_max_kib": maximum,
        "server_addr": format!("{}:{}", server.host, server.port),
        "server_name": tls.sni.unwrap_or(server.host),
        "auth": auth.expose(),
        "ca_pem": ca_pem,
        "tx_bps": rate(up_mbps),
        "rx_bps": rate(down_mbps),
    })
    .to_string();
    let module = rill_loader::load_hy2(Path::new(dir)).map_err(|_| "cannot load HY2 module")?;
    // SAFETY: the loaded API borrows the JSON bytes only for this call.
    let ctx = unsafe { (module.api().create)(config.as_ptr(), config.len()) };
    if ctx == 0 {
        return Err("cannot create HY2 client");
    }
    Ok(Outbound::new(Native(Arc::new(Client { module, ctx }))))
}

struct Client {
    module: rill_loader::Hy2Module,
    ctx: usize,
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: last owner of a successful create, before unloading the module.
        unsafe { (self.module.api().destroy)(self.ctx) }
    }
}

async fn pair() -> io::Result<(TcpStream, std::net::TcpStream)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let host = TcpStream::connect(addr).await?;
    let local = host.local_addr()?;
    if host.peer_addr()? != addr || local.ip() != addr.ip() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    loop {
        let (peer, from) = listener.accept().await?;
        if from != local || peer.peer_addr()? != local || peer.local_addr()? != addr {
            continue;
        }
        drop(listener);
        host.set_nodelay(true)?;
        peer.set_nodelay(true)?;
        // Tokio's into_std preserves nonblocking mode.
        return Ok((host, peer.into_std()?));
    }
}

impl Client {
    async fn connect(&self, target: &str, kind: u8) -> io::Result<TcpStream> {
        let (mut host, peer) = pair().await?;
        let open = self.module.api().open;
        #[cfg(unix)]
        let raw = i64::from(std::os::fd::IntoRawFd::into_raw_fd(peer));
        #[cfg(windows)]
        let raw = std::os::windows::io::IntoRawSocket::into_raw_socket(peer) as i64;
        // SAFETY: self keeps the context and API alive. open borrows target for
        // this call and takes ownership of the socket even on enqueue failure.
        let result = unsafe { open(self.ctx, raw, target.as_ptr(), target.len(), kind) };
        if result != 0 || host.read_u8().await? != 0 {
            return Err(io::Error::other("HY2 open failed"));
        }
        Ok(host)
    }

    async fn udp(
        &self,
        relay: UdpSocket,
        mut client: SocketAddr,
        deadline: Duration,
    ) -> io::Result<()> {
        let mut buf = vec![0; BUFFER];
        'association: loop {
            let (n, from) = relay.recv_from(&mut buf).await?;
            let Some((dst, data)) = accept(&mut client, from, &buf[..n]) else {
                continue;
            };
            let Ok(Ok(mut stream)) = timeout(deadline, self.connect("", 2)).await else {
                continue;
            };
            let (mut reader, mut writer) = stream.split();
            if send(&mut writer, dst, data, deadline).await.is_err() {
                continue;
            }
            let idle = sleep(IDLE);
            tokio::pin!(idle);
            loop {
                // Keep one read future across outgoing packets: read_exact may
                // already have consumed part of a frame when recv_from wins.
                let frame = receive(&mut reader);
                tokio::pin!(frame);
                loop {
                    tokio::select! {
                        _ = &mut idle => continue 'association,
                        packet = relay.recv_from(&mut buf) => {
                            let (n, from) = packet?;
                            let Some((dst, data)) = accept(&mut client, from, &buf[..n]) else { continue };
                            if send(&mut writer, dst, data, deadline).await.is_err() {
                                continue 'association;
                            }
                            idle.as_mut().reset(Instant::now() + IDLE);
                        }
                        packet = &mut frame => {
                            let Ok((src, data)) = packet else { continue 'association };
                            if let Some(src) = src {
                                respond(&relay, client, &src, &data).await;
                                idle.as_mut().reset(Instant::now() + IDLE);
                            }
                            break;
                        }
                    }
                }
            }
        }
    }
}

async fn send(
    writer: &mut (impl AsyncWrite + Unpin),
    dst: Target,
    data: &[u8],
    deadline: Duration,
) -> io::Result<()> {
    let addr = dst.address();
    let len = |n| u16::try_from(n).map_err(|_| io::ErrorKind::InvalidInput);
    let mut frame = Vec::with_capacity(4 + addr.len() + data.len());
    frame.extend(len(addr.len())?.to_be_bytes());
    frame.extend(len(data.len())?.to_be_bytes());
    frame.extend(addr.as_bytes());
    frame.extend(data);
    // A partial write invalidates the session; never retry it on this stream.
    timeout(deadline, writer.write_all(&frame)).await?
}

async fn receive(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<(Option<Target>, Vec<u8>)> {
    let mut addr = vec![0; reader.read_u16().await? as usize];
    let mut data = vec![0; reader.read_u16().await? as usize];
    reader.read_exact(&mut addr).await?;
    reader.read_exact(&mut data).await?;
    let src = std::str::from_utf8(&addr)
        .ok()
        .and_then(Target::from_address);
    Ok((src, data))
}

struct Native(Arc<Client>);

impl Driver for Native {
    type Connection = Connection;

    async fn open(&self, target: &Target) -> io::Result<Connection> {
        let stream = self.0.connect(&target.address(), 1).await?;
        Ok(Connection {
            stream,
            _client: self.0.clone(),
        })
    }

    async fn associate(
        &self,
        control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        udp::serve(
            control,
            hint,
            |relay, client| self.0.udp(relay, client, deadline),
            deadline,
        )
        .await
    }
}

// An opened stream may outlive the driver. Close it before releasing the client.
struct Connection {
    stream: TcpStream,
    _client: Arc<Client>,
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn loopback_pair_and_udp_frames() -> io::Result<()> {
        let deadline = Duration::from_secs(3);
        timeout(deadline, async {
            let (mut host, peer) = pair().await?;
            assert_eq!(host.local_addr()?, peer.peer_addr()?);
            assert_eq!(host.peer_addr()?, peer.local_addr()?);
            assert!(host.nodelay()? && peer.nodelay()?);
            let mut peer = TcpStream::from_std(peer)?;
            peer.write_all(&[0, 5, 0, 2, b'a']).await?;
            host.readable().await?;
            let (mut reader, mut writer) = host.split();
            let mut frame = Box::pin(receive(&mut reader));
            tokio::select! {
                biased;
                _ = &mut frame => panic!("incomplete frame"),
                _ = std::future::ready(()) => {}
            }
            let dst = Target::from_address("[::1]:53").unwrap();
            send(&mut writer, dst, b"\0\xff", deadline).await?;
            let mut bytes = [0; 14];
            peer.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"\0\x08\0\x02[::1]:53\0\xff");
            peer.write_all(b":443\0\xff\0\x04\0\0b:53").await?;
            let (src, data) = frame.await?;
            assert_eq!(src.unwrap().address(), "a:443");
            assert_eq!(data, [0, 255]);
            let (src, data) = receive(&mut reader).await?;
            assert_eq!(src.unwrap().address(), "b:53");
            assert!(data.is_empty());
            Ok(())
        })
        .await?
    }
}
