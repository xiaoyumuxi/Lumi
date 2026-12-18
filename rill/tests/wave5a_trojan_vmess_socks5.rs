#![allow(clippy::too_many_arguments)]

use futures_util::{Sink, Stream};
use rill::pool::{OutboundPool, protocol_info};
use ring::{
    aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
};
use std::{
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    process::Stdio,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, Command},
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, pki_types::PrivatePkcs8KeyDer},
};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async,
    tungstenite::{
        Bytes, Message,
        handshake::server::{ErrorResponse, Request, Response},
    },
};
use uuid::Uuid;

const LOCAL: &str = "127.0.0.1:0";
const LIMIT: Duration = Duration::from_secs(25);
const TROJAN_PASSWORD: &str = "trojan-secret";
const TROJAN_HASH: &str = "7303ad4bbf936a4e63dd6af3216c0043de0e5679dd23227326837dbc";
const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rill"));
    cmd.kill_on_drop(true)
        .env("RILL_TROJAN_PASSWORD", TROJAN_PASSWORD)
        .env("RILL_VMESS_UUID", TEST_UUID)
        .env_remove("RILL_WS_PATH");
    cmd
}

async fn start(args: &[&str]) -> (Child, SocketAddr) {
    start_command(command(), "SOCKS5", args).await
}

async fn start_command(mut cmd: Command, label: &str, args: &[&str]) -> (Child, SocketAddr) {
    cmd.args(["--listen", LOCAL]).args(args);
    let mut child = cmd.stderr(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .await
        .unwrap();
    let addr = line
        .trim()
        .strip_prefix(&format!("{label} listening on "))
        .unwrap_or_else(|| panic!("unexpected startup line: {line:?}"))
        .parse()
        .unwrap();
    (child, addr)
}

async fn socks_open(proxy: SocketAddr, host: &str, port: u16) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting != [5, 0] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 greeting rejected",
        ));
    }
    let mut req = vec![5, 1, 0];
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        req.push(1);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        req.push(4);
        req.extend_from_slice(&v6.octets());
    } else {
        let len = u8::try_from(host.len()).unwrap();
        req.push(3);
        req.push(len);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 request failed: {:?}", head),
        ));
    }
    match head[3] {
        1 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        4 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        3 => {
            let len = stream.read_u8().await? as usize;
            let mut rest = vec![0u8; len + 2];
            stream.read_exact(&mut rest).await?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 bind address",
            ));
        }
    }
    Ok(stream)
}

async fn associate(proxy: SocketAddr) -> (TcpStream, SocketAddr, UdpSocket) {
    let mut control = TcpStream::connect(proxy).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut selected = [0u8; 2];
    control.read_exact(&mut selected).await.unwrap();
    assert_eq!(selected, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut head = [0u8; 4];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, &[5, 0, 0, 1]);
    let mut rest = [0u8; 6];
    control.read_exact(&mut rest).await.unwrap();
    let relay = SocketAddr::from((
        [rest[0], rest[1], rest[2], rest[3]],
        u16::from_be_bytes([rest[4], rest[5]]),
    ));
    let udp = UdpSocket::bind(LOCAL).await.unwrap();
    udp.connect(relay).await.unwrap();
    (control, relay, udp)
}

fn udp_packet(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0];
    match target {
        SocketAddr::V4(addr) => {
            out.push(1);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        SocketAddr::V6(addr) => {
            out.push(4);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

async fn udp_roundtrip(udp: &UdpSocket, target: SocketAddr, payload: &[u8]) {
    udp.send(&udp_packet(target, payload)).await.unwrap();
    let mut buf = vec![0u8; 65536];
    let n = timeout(Duration::from_secs(5), udp.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let packet = &buf[..n];
    let header_len = match packet {
        [_, _, _, 1, ..] => 10,
        [_, _, _, 4, ..] => 22,
        _ => panic!(
            "unexpected reply header: {:?}",
            &packet[..packet.len().min(16)]
        ),
    };
    assert!(n >= header_len);
    assert_eq!(&packet[header_len..], payload);
}

fn certificate(host: &str) -> (rustls::ServerConfig, NamedTempFile) {
    let key = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(key.cert.pem().as_bytes()).unwrap();
    #[allow(deprecated)]
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![key.cert.der().clone()],
        PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
    )
    .unwrap();
    (cfg, file)
}

async fn spawn_probe_https(cfg: rustls::ServerConfig) -> SocketAddr {
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(LOCAL).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let mut request = Vec::new();
                loop {
                    let Ok(n) = tls.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..n]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n")
                        || request.len() > 8192
                    {
                        break;
                    }
                }
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// WebSocket byte-stream adapter used by the mock WSS servers.
// ---------------------------------------------------------------------------

struct WsStream<S> {
    ws: WebSocketStream<S>,
    remaining: Bytes,
    pending_write: bool,
    closed: bool,
}

impl<S> WsStream<S> {
    fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            remaining: Bytes::new(),
            pending_write: false,
            closed: false,
        }
    }
}

fn ws_error(error: tokio_tungstenite::tungstenite::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.remaining.is_empty() {
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            if self.pending_write {
                ready!(self.as_mut().poll_flush(cx))?;
            }
            match ready!(Pin::new(&mut self.ws).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => self.remaining = data,
                Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
                Some(Ok(Message::Close(_))) => {
                    self.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Some(Ok(_)) => return Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
                Some(Err(error)) => return Poll::Ready(Err(ws_error(error))),
                None => {
                    self.closed = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        let n = dst.remaining().min(self.remaining.len());
        dst.put_slice(&self.remaining.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.pending_write {
            ready!(self.as_mut().poll_flush(cx))?;
        }
        ready!(Pin::new(&mut self.ws).poll_ready(cx)).map_err(ws_error)?;
        let n = data.len().min(16 * 1024);
        Pin::new(&mut self.ws)
            .start_send(Message::Binary(Bytes::copy_from_slice(&data[..n])))
            .map_err(ws_error)?;
        self.pending_write = true;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.ws).poll_flush(cx)).map_err(ws_error)?;
        self.pending_write = false;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.ws).poll_close(cx)).map_err(ws_error)?;
        self.closed = true;
        Poll::Ready(Ok(()))
    }
}

async fn accept_ws<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    expected_path: &'static str,
    expected_host: &'static str,
) -> io::Result<WsStream<S>> {
    let ws = accept_hdr_async(
        stream,
        move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
            let host = req
                .headers()
                .get("host")
                .and_then(|value| value.to_str().ok());
            if req.uri().path() != expected_path || host != Some(expected_host) {
                return Err(tokio_tungstenite::tungstenite::http::Response::builder()
                    .status(400)
                    .body(None)
                    .unwrap());
            }
            Ok(resp)
        },
    )
    .await
    .map_err(ws_error)?;
    Ok(WsStream::new(ws))
}

// ---------------------------------------------------------------------------
// Shared address helpers for Trojan/SOCKS5 mock servers.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum MockHost {
    V4([u8; 4]),
    V6([u8; 16]),
    Domain(String),
}

async fn read_target<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(Vec<u8>, MockHost, u16)> {
    let atyp = r.read_u8().await?;
    let mut raw = vec![atyp];
    let host = match atyp {
        1 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            raw.extend_from_slice(&ip);
            MockHost::V4(ip)
        }
        4 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            raw.extend_from_slice(&ip);
            MockHost::V6(ip)
        }
        3 => {
            let len = r.read_u8().await? as usize;
            raw.push(len as u8);
            let mut name = vec![0u8; len];
            r.read_exact(&mut name).await?;
            raw.extend_from_slice(&name);
            MockHost::Domain(String::from_utf8_lossy(&name).into_owned())
        }
        _ => return Err(io::Error::from(io::ErrorKind::InvalidData)),
    };
    let mut port = [0u8; 2];
    r.read_exact(&mut port).await?;
    raw.extend_from_slice(&port);
    Ok((raw, host, u16::from_be_bytes(port)))
}

// ---------------------------------------------------------------------------
// Mock Trojan server (TLS, optional WSS, optional TCP forwarding).
// ---------------------------------------------------------------------------

async fn trojan_conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    expected_hash: &str,
    forward: Option<SocketAddr>,
) -> io::Result<()> {
    let mut hash = [0u8; 56];
    stream.read_exact(&mut hash).await?;
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" || hash != *expected_hash.as_bytes() {
        return Ok(());
    }
    let command = stream.read_u8().await?;
    let (_, _, _) = read_target(&mut stream).await?;
    stream.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    match command {
        1 => {
            if let Some(target) = forward {
                let mut upstream = TcpStream::connect(target).await?;
                tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
            } else {
                let (mut rx, mut tx) = tokio::io::split(stream);
                tokio::io::copy(&mut rx, &mut tx).await?;
            }
        }
        3 => loop {
            let result = read_target(&mut stream).await;
            let Ok((addr, _, _)) = result else {
                return Ok(());
            };
            let len = stream.read_u16().await? as usize;
            let mut crlf = [0u8; 2];
            stream.read_exact(&mut crlf).await?;
            if crlf != *b"\r\n" {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            let mut payload = vec![0u8; len];
            stream.read_exact(&mut payload).await?;
            let mut out = addr;
            out.extend_from_slice(&(len as u16).to_be_bytes());
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(&payload);
            stream.write_all(&out).await?;
            stream.flush().await?;
        },
        _ => return Err(io::Error::from(io::ErrorKind::InvalidData)),
    }
    Ok(())
}

async fn trojan_dispatch<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    ws: Option<(&'static str, &'static str)>,
    expected_hash: &'static str,
    forward: Option<SocketAddr>,
) -> io::Result<()> {
    match ws {
        Some((path, host)) => {
            let stream = accept_ws(stream, path, host).await?;
            trojan_conn(stream, expected_hash, forward).await
        }
        None => trojan_conn(stream, expected_hash, forward).await,
    }
}

async fn spawn_trojan_server(
    cfg: rustls::ServerConfig,
    expected_hash: &'static str,
    forward: Option<SocketAddr>,
    ws: Option<(&'static str, &'static str)>,
) -> SocketAddr {
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(LOCAL).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let _ = trojan_dispatch(tls, ws, expected_hash, forward).await;
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// Mock VMess AEAD server.
// ---------------------------------------------------------------------------

fn sha256(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().unwrap()
}

fn md5(data: &[u8]) -> [u8; 16] {
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());
    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    for block in message.as_chunks::<64>().0 {
        let mut words = [0u32; 16];
        for (index, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            words[index] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = a
                .wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(words[g])
                .rotate_left(S[i])
                .wrapping_add(b);
            a = d;
            d = c;
            c = b;
            b = sum;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn vm_kdf(key: &[u8], path: &[&[u8]]) -> Vec<u8> {
    let mut keys: Vec<&[u8]> = Vec::with_capacity(path.len() + 1);
    keys.push(b"VMess AEAD KDF");
    keys.extend_from_slice(path);
    nested_hash(&keys, keys.len(), key)
}

fn vm_kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    vm_kdf(key, path)[..16].try_into().unwrap()
}

fn nested_hash(keys: &[&[u8]], level: usize, msg: &[u8]) -> Vec<u8> {
    if level == 0 {
        return sha256(msg).to_vec();
    }
    let parent = |input: &[u8]| nested_hash(keys, level - 1, input);
    hmac_with(&parent, keys[level - 1], msg)
}

fn hmac_with(parent: &dyn Fn(&[u8]) -> Vec<u8>, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut normalized = [0u8; 64];
    if key.len() > 64 {
        let hashed = parent(key);
        let n = hashed.len().min(64);
        normalized[..n].copy_from_slice(&hashed[..n]);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= normalized[i];
        opad[i] ^= normalized[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = parent(&inner);
    let mut outer = Vec::with_capacity(64 + inner_hash.len());
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    parent(&outer)
}

// Minimal SHAKE128 clone for VMess chunk masking/global padding.
struct VmShake {
    state: [u64; 25],
    pos: usize,
}

impl VmShake {
    fn new(seed: &[u8]) -> Self {
        let mut shake = Self {
            state: [0u64; 25],
            pos: 0,
        };
        for &byte in seed {
            shake.state[shake.pos / 8] ^= (byte as u64) << ((shake.pos % 8) * 8);
            shake.pos += 1;
            if shake.pos == 168 {
                keccak_f(&mut shake.state);
                shake.pos = 0;
            }
        }
        shake.state[shake.pos / 8] ^= 0x1f_u64 << ((shake.pos % 8) * 8);
        shake.state[167 / 8] ^= 0x80_u64 << ((167 % 8) * 8);
        keccak_f(&mut shake.state);
        shake.pos = 0;
        shake
    }

    fn byte(&mut self) -> u8 {
        if self.pos == 168 {
            keccak_f(&mut self.state);
            self.pos = 0;
        }
        let byte = (self.state[self.pos / 8] >> ((self.pos % 8) * 8)) as u8;
        self.pos += 1;
        byte
    }

    fn u16(&mut self) -> u16 {
        let hi = self.byte();
        let lo = self.byte();
        u16::from_be_bytes([hi, lo])
    }
}

fn keccak_f(state: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const RHO: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        b[0] = state[0];
        let mut x = 1usize;
        let mut y = 0usize;
        for &rho in &RHO {
            let nx = y;
            let ny = (2 * x + 3 * y) % 5;
            b[nx + 5 * ny] = state[x + 5 * y].rotate_left(rho);
            x = nx;
            y = ny;
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= rc;
    }
}

fn aes_gcm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).unwrap());
    let mut out = plain.to_vec();
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut out,
        )
        .unwrap();
    out.extend_from_slice(tag.as_ref());
    out
}

fn aes_gcm_open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> io::Result<Vec<u8>> {
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_128_GCM, key)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
    );
    let mut buf = ct.to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    Ok(plain.to_vec())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VmAlg {
    Aes,
    Chacha,
    None,
}

impl VmAlg {
    fn from_security(value: u8) -> io::Result<Self> {
        match value {
            3 => Ok(Self::Aes),
            4 => Ok(Self::Chacha),
            5 => Ok(Self::None),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

struct VmCipher {
    key: Option<LessSafeKey>,
}

impl VmCipher {
    fn new(alg: VmAlg, key: &[u8; 16]) -> io::Result<Self> {
        match alg {
            VmAlg::None => Ok(Self { key: None }),
            VmAlg::Aes => Ok(Self {
                key: Some(LessSafeKey::new(
                    UnboundKey::new(&AES_128_GCM, key).map_err(|_| io::ErrorKind::InvalidData)?,
                )),
            }),
            VmAlg::Chacha => {
                let first = md5(key);
                let second = md5(&first);
                let mut expanded = [0u8; 32];
                expanded[..16].copy_from_slice(&first);
                expanded[16..].copy_from_slice(&second);
                Ok(Self {
                    key: Some(LessSafeKey::new(
                        UnboundKey::new(&CHACHA20_POLY1305, &expanded)
                            .map_err(|_| io::ErrorKind::InvalidData)?,
                    )),
                })
            }
        }
    }

    fn nonce(count: u16, iv: &[u8; 16]) -> Nonce {
        let mut bytes = [0u8; 12];
        bytes[..2].copy_from_slice(&count.to_be_bytes());
        bytes[2..].copy_from_slice(&iv[2..12]);
        Nonce::assume_unique_for_key(bytes)
    }

    fn seal(&self, count: u16, iv: &[u8; 16], data: &[u8]) -> io::Result<Vec<u8>> {
        match &self.key {
            None => Ok(data.to_vec()),
            Some(key) => {
                let mut out = data.to_vec();
                let tag = key
                    .seal_in_place_separate_tag(Self::nonce(count, iv), Aad::empty(), &mut out)
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                out.extend_from_slice(tag.as_ref());
                Ok(out)
            }
        }
    }

    fn open(&self, count: u16, iv: &[u8; 16], data: &[u8]) -> io::Result<Vec<u8>> {
        match &self.key {
            None => Ok(data.to_vec()),
            Some(key) => {
                let mut buf = data.to_vec();
                let plain = key
                    .open_in_place(Self::nonce(count, iv), Aad::empty(), &mut buf)
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                Ok(plain.to_vec())
            }
        }
    }
}

struct ChunkCodec {
    cipher: VmCipher,
    iv: [u8; 16],
    count: u16,
    masking: bool,
    padding: bool,
    shake: Option<VmShake>,
}

impl ChunkCodec {
    fn new(alg: VmAlg, key: &[u8; 16], iv: &[u8; 16], option: u8) -> io::Result<Self> {
        let masking = option & 0x04 != 0;
        let padding = option & 0x08 != 0;
        Ok(Self {
            cipher: VmCipher::new(alg, key)?,
            iv: *iv,
            count: 0,
            masking,
            padding,
            shake: (masking || padding).then(|| VmShake::new(iv)),
        })
    }

    fn encode(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        let pad = if self.padding {
            (self.shake.as_mut().unwrap().u16() % 64) as usize
        } else {
            0
        };
        let mut body = self.cipher.seal(self.count, &self.iv, data)?;
        let total = body.len() + pad;
        let mut len = u16::try_from(total).unwrap();
        if self.masking {
            len ^= self.shake.as_mut().unwrap().u16();
        }
        let mut frame = Vec::with_capacity(2 + total);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.append(&mut body);
        frame.resize(2 + total, 0);
        self.count = self.count.wrapping_add(1);
        Ok(frame)
    }

    async fn decode<R: AsyncRead + Unpin>(&mut self, rx: &mut R) -> io::Result<Option<Vec<u8>>> {
        let mut head = [0u8; 2];
        rx.read_exact(&mut head).await?;
        let mut len = u16::from_be_bytes(head) as usize;
        let pad = if self.padding {
            (self.shake.as_mut().unwrap().u16() % 64) as usize
        } else {
            0
        };
        if self.masking {
            len ^= self.shake.as_mut().unwrap().u16() as usize;
        }
        if len < pad {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut frame = vec![0u8; len];
        rx.read_exact(&mut frame).await?;
        let cipher_len = len - pad;
        let plain = self
            .cipher
            .open(self.count, &self.iv, &frame[..cipher_len])?;
        self.count = self.count.wrapping_add(1);
        if plain.is_empty() {
            Ok(None)
        } else {
            Ok(Some(plain))
        }
    }
}

struct VmRequest {
    body_key: [u8; 16],
    body_iv: [u8; 16],
    resp_auth: u8,
    option: u8,
    security: u8,
    cmd: u8,
}

fn cmd_key_for(uuid: Uuid) -> [u8; 16] {
    let mut material = [0u8; 16 + 36];
    material[..16].copy_from_slice(uuid.as_bytes());
    material[16..].copy_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    md5(&material)
}

async fn vmess_handshake<S: AsyncRead + Unpin>(
    stream: &mut S,
    uuid: Uuid,
) -> io::Result<VmRequest> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let cmd_key = cmd_key_for(uuid);
    let mut auth_id = [0u8; 16];
    stream.read_exact(&mut auth_id).await?;
    let mut len_ct = [0u8; 18];
    stream.read_exact(&mut len_ct).await?;
    let mut conn_nonce = [0u8; 8];
    stream.read_exact(&mut conn_nonce).await?;
    let len_key = vm_kdf16(
        &cmd_key,
        &[
            b"VMess Header AEAD Key_Length",
            auth_id.as_slice(),
            conn_nonce.as_slice(),
        ],
    );
    let len_nonce_vec = vm_kdf(
        &cmd_key,
        &[
            b"VMess Header AEAD Nonce_Length",
            auth_id.as_slice(),
            conn_nonce.as_slice(),
        ],
    );
    let len_nonce: [u8; 12] = len_nonce_vec[..12].try_into().unwrap();
    let len_plain = aes_gcm_open(&len_key, &len_nonce, &auth_id, &len_ct)?;
    let [a, b] = len_plain[..] else {
        return Err(invalid());
    };
    let header_len = u16::from_be_bytes([a, b]) as usize;
    let mut header_ct = vec![0u8; header_len + 16];
    stream.read_exact(&mut header_ct).await?;
    let header_key = vm_kdf16(
        &cmd_key,
        &[
            b"VMess Header AEAD Key",
            auth_id.as_slice(),
            conn_nonce.as_slice(),
        ],
    );
    let header_nonce_vec = vm_kdf(
        &cmd_key,
        &[
            b"VMess Header AEAD Nonce",
            auth_id.as_slice(),
            conn_nonce.as_slice(),
        ],
    );
    let header_nonce: [u8; 12] = header_nonce_vec[..12].try_into().unwrap();
    let header = aes_gcm_open(&header_key, &header_nonce, &auth_id, &header_ct)?;
    if header.len() < 40 || header[0] != 1 {
        return Err(invalid());
    }
    let mut body_iv = [0u8; 16];
    body_iv.copy_from_slice(&header[1..17]);
    let mut body_key = [0u8; 16];
    body_key.copy_from_slice(&header[17..33]);
    let resp_auth = header[33];
    let option = header[34];
    let security = header[35] & 0x0f;
    let cmd = header[37];
    Ok(VmRequest {
        body_key,
        body_iv,
        resp_auth,
        option,
        security,
        cmd,
    })
}

async fn vmess_handle<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    uuid: Uuid,
) -> io::Result<()> {
    let req = vmess_handshake(&mut stream, uuid).await?;
    let alg = VmAlg::from_security(req.security)?;
    let resp_key: [u8; 16] = sha256(&req.body_key)[..16].try_into().unwrap();
    let resp_iv: [u8; 16] = sha256(&req.body_iv)[..16].try_into().unwrap();

    let len_key = vm_kdf16(&resp_key, &[b"AEAD Resp Header Len Key"]);
    let len_nonce_vec = vm_kdf(&resp_iv, &[b"AEAD Resp Header Len IV"]);
    let len_nonce: [u8; 12] = len_nonce_vec[..12].try_into().unwrap();
    let len_ct = aes_gcm_seal(&len_key, &len_nonce, &[], &4u16.to_be_bytes());
    let header_key = vm_kdf16(&resp_key, &[b"AEAD Resp Header Key"]);
    let header_nonce_vec = vm_kdf(&resp_iv, &[b"AEAD Resp Header IV"]);
    let header_nonce: [u8; 12] = header_nonce_vec[..12].try_into().unwrap();
    let header_ct = aes_gcm_seal(
        &header_key,
        &header_nonce,
        &[],
        &[req.resp_auth, req.option, 0, 0],
    );
    let mut response_header = Vec::with_capacity(len_ct.len() + header_ct.len());
    response_header.extend_from_slice(&len_ct);
    response_header.extend_from_slice(&header_ct);
    stream.write_all(&response_header).await?;
    stream.flush().await?;

    if req.option & 0x01 == 0 {
        if alg != VmAlg::None || req.cmd != 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            stream.write_all(&buf[..n]).await?;
            stream.flush().await?;
        }
    }

    let mut input = ChunkCodec::new(alg, &req.body_key, &req.body_iv, req.option)?;
    let mut output = ChunkCodec::new(alg, &resp_key, &resp_iv, req.option)?;
    loop {
        let Some(data) = input.decode(&mut stream).await? else {
            return Ok(());
        };
        let frame = output.encode(&data)?;
        stream.write_all(&frame).await?;
        stream.flush().await?;
    }
}

async fn vmess_dispatch<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    ws: Option<(&'static str, &'static str)>,
    uuid: Uuid,
) -> io::Result<()> {
    match ws {
        Some((path, host)) => {
            let stream = accept_ws(stream, path, host).await?;
            vmess_handle(stream, uuid).await
        }
        None => vmess_handle(stream, uuid).await,
    }
}

async fn spawn_vmess_server(
    tls: Option<rustls::ServerConfig>,
    ws: Option<(&'static str, &'static str)>,
    uuid: Uuid,
) -> SocketAddr {
    let acceptor = tls.map(|cfg| TlsAcceptor::from(Arc::new(cfg)));
    let listener = TcpListener::bind(LOCAL).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Some(acceptor) = acceptor {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let _ = vmess_dispatch(tls, ws, uuid).await;
                } else {
                    let _ = vmess_dispatch(tcp, ws, uuid).await;
                }
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// Mock SOCKS5 upstream.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct SeenTarget {
    host: MockHost,
    port: u16,
}

async fn spawn_socks5_upstream(seen: Arc<Mutex<Vec<SeenTarget>>>) -> SocketAddr {
    let listener = TcpListener::bind(LOCAL).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if stream.read_exact(&mut greeting).await.is_err() || greeting[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                stream.read_exact(&mut methods).await.unwrap();
                stream.write_all(&[5, 0]).await.unwrap();
                let mut head = [0u8; 3];
                stream.read_exact(&mut head).await.unwrap();
                if head != [5, 1, 0] {
                    return;
                }
                let (_, host, port) = match read_target(&mut stream).await {
                    Ok(value) => value,
                    Err(_) => return,
                };
                seen.lock().unwrap().push(SeenTarget {
                    host: host.clone(),
                    port,
                });
                if matches!(host, MockHost::Domain(ref name) if name == "deny.test") {
                    stream
                        .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    return;
                }
                stream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let (mut rx, mut tx) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut rx, &mut tx).await;
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn trojan_tcp_udp_tls_ws_and_failures() {
    timeout(LIMIT, async {
        let (cfg, ca) = certificate("localhost");
        let ca_path = ca.path().to_str().unwrap().to_owned();
        let server = spawn_trojan_server(cfg.clone(), TROJAN_HASH, None, None).await;

        // Verified TLS TCP echo with a large payload.
        let (child, local) = start(&[
            "trojan",
            "--server",
            &server.to_string(),
            "--sni",
            "localhost",
            "--ca",
            &ca_path,
        ])
        .await;
        let mut stream = socks_open(local, "127.0.0.1", 443).await.unwrap();
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        stream.write_all(&payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        drop(stream);

        // Trojan UDP-over-TLS framing.
        let (_control, _relay, udp) = associate(local).await;
        let target = SocketAddr::from(([127, 0, 0, 1], 53001));
        udp_roundtrip(&udp, target, b"ping").await;
        udp_roundtrip(&udp, target, &vec![7u8; 512]).await;
        udp_roundtrip(&udp, target, &vec![9u8; 4000]).await;
        drop(child);

        // WSS transport with required Host/path checks.
        let wss = spawn_trojan_server(
            cfg.clone(),
            TROJAN_HASH,
            None,
            Some(("/trojan", "edge.test")),
        )
        .await;
        let (child, local) = start(&[
            "trojan",
            "--server",
            &wss.to_string(),
            "--sni",
            "localhost",
            "--ca",
            &ca_path,
            "--ws-host",
            "edge.test",
            "--ws-path",
            "/trojan",
        ])
        .await;
        let mut stream = socks_open(local, "127.0.0.1", 443).await.unwrap();
        let body = vec![0x5au8; 40_000];
        stream.write_all(&body).await.unwrap();
        let mut echoed = vec![0u8; body.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, body);
        drop(child);

        // --insecure explicitly allows the self-signed certificate.
        let (child, local) =
            start(&["trojan", "--server", &server.to_string(), "--insecure"]).await;
        let mut stream = socks_open(local, "127.0.0.1", 443).await.unwrap();
        stream.write_all(b"insecure").await.unwrap();
        let mut buf = [0u8; 8];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"insecure");
        drop(child);

        // Default verification rejects the untrusted certificate.
        let (child, local) = start(&[
            "trojan",
            "--server",
            &server.to_string(),
            "--sni",
            "localhost",
        ])
        .await;
        assert!(socks_open(local, "127.0.0.1", 443).await.is_err());
        drop(child);

        // Wrong password is closed by the server.
        let mut cmd = command();
        cmd.env("RILL_TROJAN_PASSWORD", "wrong-password");
        let (child, local) = start_command(
            cmd,
            "SOCKS5",
            &[
                "trojan",
                "--server",
                &server.to_string(),
                "--sni",
                "localhost",
                "--ca",
                &ca_path,
            ],
        )
        .await;
        let rejected = match socks_open(local, "127.0.0.1", 443).await {
            Err(_) => true,
            Ok(mut stream) => {
                let _ = stream.write_all(b"secret").await;
                let mut buf = [0u8; 6];
                match timeout(Duration::from_secs(5), stream.read_exact(&mut buf)).await {
                    Ok(Ok(_)) => &buf != b"secret",
                    _ => true,
                }
            }
        };
        assert!(rejected, "wrong password was not rejected");
        drop(child);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn trojan_vmess_socks5_cli_validation() {
    timeout(LIMIT, async {
        // Missing/invalid credentials and conflicting TLS options.
        let mut missing = command();
        missing.env_remove("RILL_TROJAN_PASSWORD");
        assert_eq!(
            missing
                .args(["trojan", "--server", "127.0.0.1:443"])
                .output()
                .await
                .unwrap()
                .status
                .code(),
            Some(2)
        );
        let (_, ca) = certificate("localhost");
        let ca_path = ca.path().to_str().unwrap().to_owned();
        assert_eq!(
            command()
                .args([
                    "trojan",
                    "--server",
                    "127.0.0.1:443",
                    "--insecure",
                    "--ca",
                    &ca_path,
                ])
                .output()
                .await
                .unwrap()
                .status
                .code(),
            Some(2)
        );
        let mut missing_uuid = command();
        missing_uuid.env_remove("RILL_VMESS_UUID");
        assert_eq!(
            missing_uuid
                .args(["vmess", "--server", "127.0.0.1:443"])
                .output()
                .await
                .unwrap()
                .status
                .code(),
            Some(2)
        );
        let mut bad_uuid = command();
        bad_uuid.env("RILL_VMESS_UUID", "not-a-uuid");
        assert_eq!(
            bad_uuid
                .args(["vmess", "--server", "127.0.0.1:443"])
                .output()
                .await
                .unwrap()
                .status
                .code(),
            Some(2)
        );
        assert_eq!(
            command()
                .args(["vmess", "--server", "127.0.0.1:443", "--cipher", "rc4"])
                .output()
                .await
                .unwrap()
                .status
                .code(),
            Some(2)
        );
        assert_eq!(
            command()
                .args([
                    "vmess",
                    "--server",
                    "127.0.0.1:443",
                    "--sni",
                    "example.test"
                ])
                .output()
                .await
                .unwrap()
                .status
                .code(),
            Some(2)
        );
        // Trojan never reads the password from the command line.
        assert_eq!(
            command()
                .args([
                    "trojan",
                    "--server",
                    "127.0.0.1:443",
                    "--password",
                    TROJAN_PASSWORD,
                ])
                .output()
                .await
                .unwrap()
                .status
                .code(),
            Some(2)
        );
        // SOCKS5 outbound must be a loopback IP (including alias).
        for mode in ["socks5", "tailscale"] {
            for server in ["100.64.0.1:1080", "192.168.1.2:1080", "example.com:1080"] {
                assert_eq!(
                    command()
                        .args([mode, "--server", server])
                        .output()
                        .await
                        .unwrap()
                        .status
                        .code(),
                    Some(2),
                    "{mode} {server}"
                );
            }
            assert_eq!(
                command()
                    .args([mode, "--server", "127.0.0.1:1080", "--sni", "x.test"])
                    .output()
                    .await
                    .unwrap()
                    .status
                    .code(),
                Some(2)
            );
        }
        assert_eq!(protocol_info(&["trojan".into()]), ("Trojan", true));
        assert_eq!(
            protocol_info(&["trojan".into(), "--ws-host".into(), "edge.test".into()]),
            ("Trojan", false)
        );
        assert_eq!(protocol_info(&["vmess".into()]), ("VMess", true));
        assert_eq!(
            protocol_info(&["vmess".into(), "--ws-host".into(), "edge.test".into()]),
            ("VMess", false)
        );
        assert_eq!(protocol_info(&["socks5".into()]), ("Tailscale", false));
        assert_eq!(protocol_info(&["tailscale".into()]), ("Tailscale", false));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vmess_tcp_udp_ciphers_tls_ws_and_failures() {
    timeout(LIMIT, async {
        let uuid = Uuid::parse_str(TEST_UUID).unwrap();
        let server = spawn_vmess_server(None, None, uuid).await;
        for cipher in ["aes-128-gcm", "chacha20-poly1305", "none"] {
            let (child, local) =
                start(&["vmess", "--server", &server.to_string(), "--cipher", cipher]).await;
            let mut stream = socks_open(local, "93.184.216.34", 443).await.unwrap();
            let payload: Vec<u8> = (0..200_000u32)
                .map(|i| ((i * 37 + cipher.len() as u32) % 253) as u8)
                .collect();
            stream.write_all(&payload).await.unwrap();
            let mut echoed = vec![0u8; payload.len()];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload, "{cipher} TCP");
            drop(stream);

            let (_control, _relay, udp) = associate(local).await;
            let target = SocketAddr::from(([127, 0, 0, 1], 53002));
            udp_roundtrip(&udp, target, b"ping").await;
            udp_roundtrip(&udp, target, &vec![3u8; 512]).await;
            udp_roundtrip(&udp, target, &vec![5u8; 4000]).await;
            drop(child);
        }

        // TLS transport.
        let (cfg, ca) = certificate("localhost");
        let ca_path = ca.path().to_str().unwrap().to_owned();
        let tls_server = spawn_vmess_server(Some(cfg.clone()), None, uuid).await;
        let (child, local) = start(&[
            "vmess",
            "--server",
            &tls_server.to_string(),
            "--tls",
            "--sni",
            "localhost",
            "--ca",
            &ca_path,
            "--cipher",
            "aes-128-gcm",
        ])
        .await;
        let mut stream = socks_open(local, "example.test", 443).await.unwrap();
        let body = vec![0x33u8; 50_000];
        stream.write_all(&body).await.unwrap();
        let mut echoed = vec![0u8; body.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, body);
        drop(child);

        // Plain WS transport with Host/path checks.
        let ws_server = spawn_vmess_server(None, Some(("/vmess", "edge.test")), uuid).await;
        let (child, local) = start(&[
            "vmess",
            "--server",
            &ws_server.to_string(),
            "--cipher",
            "aes-128-gcm",
            "--ws-host",
            "edge.test",
            "--ws-path",
            "/vmess",
        ])
        .await;
        let mut stream = socks_open(local, "example.test", 443).await.unwrap();
        let body = vec![0x44u8; 40_000];
        stream.write_all(&body).await.unwrap();
        let mut echoed = vec![0u8; body.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, body);
        drop(child);

        // WSS transport.
        let wss_server = spawn_vmess_server(Some(cfg), Some(("/vmess", "edge.test")), uuid).await;
        let (child, local) = start(&[
            "vmess",
            "--server",
            &wss_server.to_string(),
            "--tls",
            "--sni",
            "localhost",
            "--ca",
            &ca_path,
            "--ws-host",
            "edge.test",
            "--ws-path",
            "/vmess",
            "--cipher",
            "chacha20-poly1305",
        ])
        .await;
        let mut stream = socks_open(local, "example.test", 443).await.unwrap();
        let body = vec![0x55u8; 40_000];
        stream.write_all(&body).await.unwrap();
        let mut echoed = vec![0u8; body.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, body);
        drop(child);

        // Wrong UUID fails the AEAD handshake.
        let mut wrong = command();
        wrong.env("RILL_VMESS_UUID", "11111111-1111-1111-1111-111111111111");
        let (child, local) = start_command(
            wrong,
            "SOCKS5",
            &[
                "vmess",
                "--server",
                &server.to_string(),
                "--cipher",
                "aes-128-gcm",
            ],
        )
        .await;
        if let Ok(mut stream) = socks_open(local, "example.test", 443).await {
            let _ = stream.write_all(b"nope").await;
            let mut buf = [0u8; 4];
            let result = timeout(Duration::from_secs(5), stream.read_exact(&mut buf)).await;
            assert!(result.is_err() || result.unwrap().is_err());
        }
        drop(child);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks5_loopback_outbound_domain_ipv4_and_alias() {
    timeout(LIMIT, async {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let upstream = spawn_socks5_upstream(seen.clone()).await;
        for (mode, host, expected) in [
            (
                "socks5",
                "my-nas.tailnet.ts.net",
                SeenTarget {
                    host: MockHost::Domain("my-nas.tailnet.ts.net".into()),
                    port: 8080,
                },
            ),
            (
                "tailscale",
                "100.64.0.5",
                SeenTarget {
                    host: MockHost::V4([100, 64, 0, 5]),
                    port: 8080,
                },
            ),
        ] {
            let (child, local) = start(&[mode, "--server", &upstream.to_string()]).await;
            let mut stream = socks_open(local, host, 8080).await.unwrap();
            let payload = vec![0x77u8; 32_000];
            stream.write_all(&payload).await.unwrap();
            let mut echoed = vec![0u8; payload.len()];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload, "{mode}");
            let recorded = seen.lock().unwrap().clone();
            assert!(
                recorded.contains(&expected),
                "{mode} missing target: {recorded:?}"
            );
            drop(child);
            seen.lock().unwrap().clear();
        }

        // An upstream SOCKS5 failure propagates as a failed CONNECT.
        let (child, local) = start(&["socks5", "--server", &upstream.to_string()]).await;
        assert!(socks_open(local, "deny.test", 8080).await.is_err());
        drop(child);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_pool_direct_probe_goes_through_trojan() {
    timeout(LIMIT, async {
        let (probe_cfg, probe_ca) = certificate("probe.test");
        let https = spawn_probe_https(probe_cfg).await;
        let (cfg, ca) = certificate("localhost");
        let server = spawn_trojan_server(cfg, TROJAN_HASH, Some(https), None).await;
        let ca_path = ca.path().to_str().unwrap().to_owned();
        let spec_json = serde_json::json!({
            "primary": "Trojan",
            "nodes": [{
                "name": "Trojan",
                "args": [
                    "trojan",
                    "--server", server.to_string(),
                    "--sni", "localhost",
                    "--ca", ca_path
                ],
                "env": [["RILL_TROJAN_PASSWORD", TROJAN_PASSWORD]]
            }]
        });
        let pool: Arc<OutboundPool> =
            OutboundPool::from_json(&spec_json.to_string()).expect("pool with trojan node");
        assert_eq!(pool.primary_protocol(), "Trojan");
        assert!(pool.primary_udp());
        let result = pool
            .probe_delay_with_policy(
                "Trojan",
                "https://probe.test:8443/probe",
                5000,
                true,
                Some(probe_ca.path()),
            )
            .await
            .unwrap();
        assert_eq!(result["ok"], serde_json::Value::Bool(true), "{result}");
        assert_eq!(result["httpStatus"], serde_json::json!(204), "{result}");
        assert!(result["delayMs"].as_u64().is_some());
        assert_eq!(result["error"], serde_json::Value::Null);
    })
    .await
    .unwrap();
}
