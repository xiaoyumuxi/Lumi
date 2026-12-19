//! VMess AEAD client driver (AEAD header, AES-128-GCM / ChaCha20-Poly1305 / none).
use super::{
    Outbound, Parameters,
    grpc::{GrpcEndpoint, GrpcStream},
    ws::WsEndpoint,
};
use crate::{
    dispatch::Driver,
    model::{Proxy, Secret, Server, Tls, VmessCipher},
    socks::{Host, Target},
    udp::{self, IDLE, respond},
};
use ring::{
    aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, split},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream, rustls::pki_types::ServerName};
use uuid::Uuid;

const VERSION: u8 = 1;
const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;
const OPT_CHUNK_STREAM: u8 = 0x01;
const OPT_CHUNK_MASKING: u8 = 0x04;
const OPT_GLOBAL_PADDING: u8 = 0x08;
const SEC_AES_128_GCM: u8 = 3;
const SEC_CHACHA20_POLY1305: u8 = 4;
const SEC_NONE: u8 = 5;
const CIPHER_OVERHEAD: usize = 16;
const MAX_WRITE_CHUNK: usize = 15000;

pub(crate) fn factory(p: &mut Parameters) -> Result<Outbound, &'static str> {
    let args = p.args.clone().finish();
    for pair in args.windows(2) {
        if matches!(
            pair[0].to_str(),
            Some(
                "--module-dir"
                    | "--server"
                    | "--sni"
                    | "--ca"
                    | "--cipher"
                    | "--ws-host"
                    | "--ws-path"
                    | "--grpc-service"
                    | "--grpc-authority"
            )
        ) && pair[1].as_encoded_bytes().starts_with(b"--")
        {
            return Err("invalid arguments");
        }
    }
    let server = p.server()?;
    let use_tls = p.args.contains("--tls");
    if !use_tls
        && p.args
            .clone()
            .finish()
            .iter()
            .any(|a| matches!(a.to_str(), Some("--sni" | "--ca" | "--insecure")))
    {
        return Err("TLS options require --tls");
    }
    let tls = if use_tls { Some(p.tls()?) } else { None };
    let uuid = super::credential("RILL_VMESS_UUID")
        .and_then(|value| Uuid::parse_str(&value).ok())
        .filter(|uuid| !uuid.is_nil())
        .ok_or("missing or invalid RILL_VMESS_UUID")?;
    let cipher = match p
        .args
        .opt_value_from_str::<_, String>("--cipher")
        .map_err(|_| "invalid arguments")?
    {
        Some(value) => value.parse::<VmessCipher>()?,
        None => VmessCipher::Auto,
    };
    let ws = WsEndpoint::parse(&mut p.args)?;
    let grpc = GrpcEndpoint::parse(&mut p.args)?;
    if ws.is_some() && grpc.is_some() {
        return Err("WS conflicts with gRPC");
    }
    let node = p.remote_node(
        server.clone(),
        tls.clone(),
        Proxy::Vmess {
            uuid: Secret::new(uuid),
            cipher,
        },
    );
    node.validate()?;
    build(server, tls, uuid, cipher, ws, grpc)
}

pub(crate) fn build(
    server: Server,
    tls: Option<Tls>,
    uuid: Uuid,
    cipher: VmessCipher,
    ws: Option<WsEndpoint>,
    grpc: Option<GrpcEndpoint>,
) -> Result<Outbound, &'static str> {
    if uuid.is_nil() {
        return Err("invalid VMess UUID");
    }
    if ws.is_some() && grpc.is_some() {
        return Err("WS conflicts with gRPC");
    }
    let Server { host, port } = server;
    let address = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let authority = tls
        .as_ref()
        .and_then(|t| t.sni.clone())
        .unwrap_or_else(|| host.clone());
    let alpn: &[&[u8]] = if grpc.is_some() { &[b"h2"] } else { &[] };
    let tls = match tls {
        Some(tls) => Some(super::tls_client_alpn(&tls, &host, alpn)?),
        None => None,
    };
    let mut material = [0u8; 16 + 36];
    material[..16].copy_from_slice(uuid.as_bytes());
    material[16..].copy_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let cmd_key = md5(&material);
    let cipher = match cipher {
        VmessCipher::Auto => VmessCipher::Aes128Gcm,
        other => other,
    };
    Ok(Outbound::new(Vmess {
        address,
        authority,
        cmd_key,
        cipher,
        tls,
        ws,
        grpc,
    }))
}

#[derive(Clone)]
struct Vmess {
    address: String,
    authority: String,
    cmd_key: [u8; 16],
    cipher: VmessCipher,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    ws: Option<WsEndpoint>,
    grpc: Option<GrpcEndpoint>,
}

struct Established {
    conn: VmessConn,
    option: u8,
    resp_auth: u8,
    body_key: [u8; 16],
    body_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
}

impl Vmess {
    fn security_byte(&self) -> u8 {
        match self.cipher {
            VmessCipher::Auto | VmessCipher::Aes128Gcm => SEC_AES_128_GCM,
            VmessCipher::Chacha20Poly1305 => SEC_CHACHA20_POLY1305,
            VmessCipher::None => SEC_NONE,
        }
    }

    async fn dial(&self) -> io::Result<VmessConn> {
        let tcp = TcpStream::connect(&self.address).await?;
        let _ = tcp.set_nodelay(true);
        match (&self.tls, &self.ws, &self.grpc) {
            (Some((connector, peer)), Some(ws), None) => {
                let tls = connector.connect(peer.clone(), tcp).await?;
                Ok(VmessConn::Wss(ws.clone().upgrade(tls, true).await?))
            }
            (Some((connector, peer)), None, Some(grpc)) => {
                let tls = connector.connect(peer.clone(), tcp).await?;
                Ok(VmessConn::Grpc(
                    grpc.clone().upgrade(tls, &self.authority, true).await?,
                ))
            }
            (Some((connector, peer)), None, None) => {
                Ok(VmessConn::Tls(connector.connect(peer.clone(), tcp).await?))
            }
            (None, Some(ws), None) => Ok(VmessConn::Ws(ws.clone().upgrade(tcp, false).await?)),
            (None, None, Some(grpc)) => Ok(VmessConn::Grpc(
                grpc.clone().upgrade(tcp, &self.authority, false).await?,
            )),
            (None, None, None) => Ok(VmessConn::Tcp(tcp)),
            (_, Some(_), Some(_)) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WS conflicts with gRPC",
            )),
        }
    }

    async fn establish(&self, target: &Target, command: u8) -> io::Result<Established> {
        let mut conn = self.dial().await?;
        let rng = SystemRandom::new();
        let mut body_key = [0u8; 16];
        let mut body_iv = [0u8; 16];
        rng.fill(&mut body_key)
            .map_err(|_| io::Error::other("rng failed"))?;
        rng.fill(&mut body_iv)
            .map_err(|_| io::Error::other("rng failed"))?;
        let mut one = [0u8; 1];
        rng.fill(&mut one)
            .map_err(|_| io::Error::other("rng failed"))?;
        let resp_auth = one[0];
        let security = self.security_byte();
        let option = if security == SEC_NONE {
            if command == CMD_UDP {
                OPT_CHUNK_STREAM
            } else {
                0
            }
        } else {
            OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING
        };
        let request = build_request(
            &self.cmd_key,
            security,
            option,
            command,
            target,
            &body_key,
            &body_iv,
            resp_auth,
            &rng,
        )?;
        conn.write_all(&request).await?;
        conn.flush().await?;
        let resp_key = sha256(&body_key)[..16].try_into().expect("sixteen bytes");
        let resp_iv = sha256(&body_iv)[..16].try_into().expect("sixteen bytes");
        Ok(Established {
            conn,
            option,
            resp_auth,
            body_key,
            body_iv,
            resp_key,
            resp_iv,
        })
    }

    fn stream(&self, est: Established) -> io::Result<VmessStream> {
        let option = est.option;
        let masked = option & OPT_CHUNK_MASKING != 0;
        let padded = option & OPT_GLOBAL_PADDING != 0;
        let chunked = option & OPT_CHUNK_STREAM != 0;
        let w_cipher = BodyCipher::new(self.cipher, &est.body_key)?;
        let r_cipher = BodyCipher::new(self.cipher, &est.resp_key)?;
        let w_shake = if masked || padded {
            Some(Shake128::new(&est.body_iv))
        } else {
            None
        };
        let r_shake = if masked || padded {
            Some(Shake128::new(&est.resp_iv))
        } else {
            None
        };
        Ok(VmessStream {
            conn: est.conn,
            chunked,
            masking: masked,
            padding: padded,
            resp_auth: est.resp_auth,
            resp_key: est.resp_key,
            resp_iv: est.resp_iv,
            state: ReadState::HeaderLen,
            raw: Vec::new(),
            raw_pos: 0,
            plain: Vec::new(),
            plain_pos: 0,
            r_shake,
            r_cipher,
            r_iv: est.resp_iv,
            r_nonce: 0,
            pending_len: None,
            wbuf: Vec::new(),
            wpos: 0,
            w_shake,
            w_cipher,
            w_iv: est.body_iv,
            w_nonce: 0,
        })
    }
}

impl Driver for Vmess {
    type Connection = VmessStream;

    async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
        let est = self.establish(target, CMD_TCP).await?;
        self.stream(est)
    }

    async fn associate(
        &self,
        mut control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        if self.ws.is_some() {
            return crate::socks::reply(&mut control, 7).await;
        }
        udp::serve_fixed(control, hint, deadline, |flow| {
            let driver = self.clone();
            async move {
                let est = timeout(deadline, driver.establish(&flow.dst, CMD_UDP)).await??;
                let masked = est.option & OPT_CHUNK_MASKING != 0;
                let padded = est.option & OPT_GLOBAL_PADDING != 0;
                let w_cipher = BodyCipher::new(driver.cipher, &est.body_key)?;
                let r_cipher = BodyCipher::new(driver.cipher, &est.resp_key)?;
                let mut w_shake = if masked || padded {
                    Some(Shake128::new(&est.body_iv))
                } else {
                    None
                };
                let mut r_shake = if masked || padded {
                    Some(Shake128::new(&est.resp_iv))
                } else {
                    None
                };
                let mut w_nonce = 0u16;
                let r_nonce = 0u16;
                frame_udp(
                    est.conn,
                    UdpState {
                        resp_auth: est.resp_auth,
                        resp_key: est.resp_key,
                        resp_iv: est.resp_iv,
                        r_cipher,
                        r_iv: est.resp_iv,
                        w_cipher,
                        w_iv: est.body_iv,
                        masking: masked,
                        padding: padded,
                    },
                    &mut w_nonce,
                    r_nonce,
                    &mut w_shake,
                    &mut r_shake,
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

struct UdpState {
    resp_auth: u8,
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    r_cipher: BodyCipher,
    r_iv: [u8; 16],
    w_cipher: BodyCipher,
    w_iv: [u8; 16],
    masking: bool,
    padding: bool,
}

#[allow(clippy::too_many_arguments)]
async fn frame_udp(
    conn: VmessConn,
    state: UdpState,
    w_nonce: &mut u16,
    r_nonce: u16,
    w_shake: &mut Option<Shake128>,
    r_shake: &mut Option<Shake128>,
    relay: Arc<UdpSocket>,
    client: std::net::SocketAddr,
    dst: Target,
    mut queue: mpsc::Receiver<Vec<u8>>,
    deadline: Duration,
) -> io::Result<()> {
    let (mut rx, mut tx) = split(conn);
    let (packet_tx, mut packet_rx) = mpsc::channel::<Vec<u8>>(64);
    let mut r_shake = r_shake.take();
    let mut r_nonce = r_nonce;
    let reader = tokio::spawn(async move {
        if read_response_header(&mut rx, &state.resp_key, &state.resp_iv, state.resp_auth)
            .await
            .is_err()
        {
            return;
        }
        loop {
            match read_chunk_async(
                &mut rx,
                &state.r_cipher,
                &state.r_iv,
                &mut r_nonce,
                state.padding,
                state.masking,
                &mut r_shake,
            )
            .await
            {
                Ok(Some(packet)) => {
                    if packet_tx.send(packet).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    });
    let result = async {
        loop {
            tokio::select! {
                _ = sleep(IDLE) => return Ok(()),
                packet = packet_rx.recv() => {
                    let Some(data) = packet else { return Ok(()) };
                    respond(&relay, client, &dst, &data).await;
                }
                data = queue.recv() => {
                    let Some(data) = data else { return Ok(()) };
                    let mut frame = Vec::with_capacity(data.len() + CIPHER_OVERHEAD + 80);
                    encode_chunk(
                        &mut frame,
                        &data,
                        &state.w_cipher,
                        *w_nonce,
                        &state.w_iv,
                        state.padding,
                        state.masking,
                        w_shake,
                    )?;
                    *w_nonce = w_nonce.wrapping_add(1);
                    timeout(deadline, async {
                        tx.write_all(&frame).await?;
                        tx.flush().await
                    }).await??;
                }
            }
        }
    }
    .await;
    reader.abort();
    result
}

#[allow(clippy::large_enum_variant)]
#[allow(clippy::large_enum_variant)]
enum VmessConn {
    Tcp(TcpStream),
    Tls(TlsStream<TcpStream>),
    Ws(super::ws::Binary<TcpStream>),
    Wss(super::ws::Binary<TlsStream<TcpStream>>),
    Grpc(GrpcStream),
}

impl AsyncRead for VmessConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            VmessConn::Tcp(inner) => Pin::new(inner).poll_read(cx, buf),
            VmessConn::Tls(inner) => Pin::new(inner).poll_read(cx, buf),
            VmessConn::Ws(inner) => Pin::new(inner).poll_read(cx, buf),
            VmessConn::Wss(inner) => Pin::new(inner).poll_read(cx, buf),
            VmessConn::Grpc(inner) => Pin::new(inner).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for VmessConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            VmessConn::Tcp(inner) => Pin::new(inner).poll_write(cx, buf),
            VmessConn::Tls(inner) => Pin::new(inner).poll_write(cx, buf),
            VmessConn::Ws(inner) => Pin::new(inner).poll_write(cx, buf),
            VmessConn::Wss(inner) => Pin::new(inner).poll_write(cx, buf),
            VmessConn::Grpc(inner) => Pin::new(inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            VmessConn::Tcp(inner) => Pin::new(inner).poll_flush(cx),
            VmessConn::Tls(inner) => Pin::new(inner).poll_flush(cx),
            VmessConn::Ws(inner) => Pin::new(inner).poll_flush(cx),
            VmessConn::Wss(inner) => Pin::new(inner).poll_flush(cx),
            VmessConn::Grpc(inner) => Pin::new(inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            VmessConn::Tcp(inner) => Pin::new(inner).poll_shutdown(cx),
            VmessConn::Tls(inner) => Pin::new(inner).poll_shutdown(cx),
            VmessConn::Ws(inner) => Pin::new(inner).poll_shutdown(cx),
            VmessConn::Wss(inner) => Pin::new(inner).poll_shutdown(cx),
            VmessConn::Grpc(inner) => Pin::new(inner).poll_shutdown(cx),
        }
    }
}

enum ReadState {
    HeaderLen,
    HeaderBody { len: usize },
    Body,
    Done,
}

struct VmessStream {
    conn: VmessConn,
    chunked: bool,
    masking: bool,
    padding: bool,
    resp_auth: u8,
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    state: ReadState,
    raw: Vec<u8>,
    raw_pos: usize,
    plain: Vec<u8>,
    plain_pos: usize,
    r_shake: Option<Shake128>,
    r_cipher: BodyCipher,
    r_iv: [u8; 16],
    r_nonce: u16,
    pending_len: Option<(usize, usize)>,
    wbuf: Vec<u8>,
    wpos: usize,
    w_shake: Option<Shake128>,
    w_cipher: BodyCipher,
    w_iv: [u8; 16],
    w_nonce: u16,
}

fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}

fn available(raw: &[u8], pos: usize) -> usize {
    raw.len().saturating_sub(pos)
}

fn consume(raw: &mut Vec<u8>, pos: &mut usize, n: usize) -> Vec<u8> {
    let data = raw[*pos..*pos + n].to_vec();
    *pos += n;
    if *pos == raw.len() {
        raw.clear();
        *pos = 0;
    }
    data
}

fn poll_fill(
    conn: &mut VmessConn,
    raw: &mut Vec<u8>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<usize>> {
    let mut tmp = [0u8; 16 * 1024];
    let mut buf = ReadBuf::new(&mut tmp);
    match Pin::new(conn).poll_read(cx, &mut buf) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        Poll::Ready(Ok(())) => {
            let n = buf.filled().len();
            if n > 0 {
                raw.extend_from_slice(buf.filled());
            }
            Poll::Ready(Ok(n))
        }
    }
}

fn poll_drain(
    conn: &mut VmessConn,
    buf: &mut Vec<u8>,
    pos: &mut usize,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while *pos < buf.len() {
        match Pin::new(&mut *conn).poll_write(cx, &buf[*pos..]) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            Poll::Ready(Ok(n)) => *pos += n,
        }
    }
    buf.clear();
    *pos = 0;
    Poll::Ready(Ok(()))
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if this.plain_pos < this.plain.len() {
                if dst.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                let n = dst.remaining().min(this.plain.len() - this.plain_pos);
                dst.put_slice(&this.plain[this.plain_pos..this.plain_pos + n]);
                this.plain_pos += n;
                if this.plain_pos >= this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match this.state {
                ReadState::Done => return Poll::Ready(Ok(())),
                ReadState::HeaderLen => {
                    if available(&this.raw, this.raw_pos) < 18 {
                        match poll_fill(&mut this.conn, &mut this.raw, cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                            }
                            Poll::Ready(Ok(_)) => continue,
                        }
                    }
                    let bytes = consume(&mut this.raw, &mut this.raw_pos, 18);
                    match open_response_len(&this.resp_key, &this.resp_iv, &bytes) {
                        Ok(len) => this.state = ReadState::HeaderBody { len },
                        Err(error) => return Poll::Ready(Err(error)),
                    }
                }
                ReadState::HeaderBody { len } => {
                    let Some(need) = len.checked_add(CIPHER_OVERHEAD) else {
                        return Poll::Ready(Err(invalid()));
                    };
                    if available(&this.raw, this.raw_pos) < need {
                        match poll_fill(&mut this.conn, &mut this.raw, cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                            }
                            Poll::Ready(Ok(_)) => continue,
                        }
                    }
                    let bytes = consume(&mut this.raw, &mut this.raw_pos, need);
                    match open_response_header(&this.resp_key, &this.resp_iv, &bytes) {
                        Ok(plain) => {
                            if plain.first() != Some(&this.resp_auth) {
                                return Poll::Ready(Err(invalid()));
                            }
                            this.state = ReadState::Body;
                        }
                        Err(error) => return Poll::Ready(Err(error)),
                    }
                }
                ReadState::Body => {
                    if !this.chunked {
                        if this.raw_pos < this.raw.len() {
                            if dst.remaining() == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            let n = dst
                                .remaining()
                                .min(this.raw.len().saturating_sub(this.raw_pos));
                            dst.put_slice(&this.raw[this.raw_pos..this.raw_pos + n]);
                            this.raw_pos += n;
                            if this.raw_pos >= this.raw.len() {
                                this.raw.clear();
                                this.raw_pos = 0;
                            }
                            return Poll::Ready(Ok(()));
                        }
                        let mut tmp = [0u8; 8192];
                        let mut buf = ReadBuf::new(&mut tmp);
                        match Pin::new(&mut this.conn).poll_read(cx, &mut buf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) => {
                                dst.put_slice(buf.filled());
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                    if let Some((total, cipher_len)) = this.pending_len {
                        if available(&this.raw, this.raw_pos) < total {
                            match poll_fill(&mut this.conn, &mut this.raw, cx) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                                }
                                Poll::Ready(Ok(_)) => continue,
                            }
                        }
                        let frame = consume(&mut this.raw, &mut this.raw_pos, total);
                        this.pending_len = None;
                        let plain =
                            match this
                                .r_cipher
                                .open(this.r_nonce, &this.r_iv, &frame[..cipher_len])
                            {
                                Ok(plain) => plain,
                                Err(error) => return Poll::Ready(Err(error)),
                            };
                        this.r_nonce = this.r_nonce.wrapping_add(1);
                        if plain.is_empty() {
                            this.state = ReadState::Done;
                            continue;
                        }
                        this.plain = plain;
                        this.plain_pos = 0;
                        continue;
                    }
                    if available(&this.raw, this.raw_pos) < 2 {
                        match poll_fill(&mut this.conn, &mut this.raw, cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(0)) => {
                                if available(&this.raw, this.raw_pos) == 0 {
                                    this.state = ReadState::Done;
                                    continue;
                                }
                                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                            }
                            Poll::Ready(Ok(_)) => continue,
                        }
                    }
                    let head = consume(&mut this.raw, &mut this.raw_pos, 2);
                    let mut len = u16::from_be_bytes([head[0], head[1]]) as usize;
                    let padding_len = if this.padding {
                        (shake_u16(this.r_shake.as_mut().ok_or_else(invalid)?) % 64) as usize
                    } else {
                        0
                    };
                    if this.masking {
                        len ^= shake_u16(this.r_shake.as_mut().ok_or_else(invalid)?) as usize;
                    }
                    if len < padding_len {
                        return Poll::Ready(Err(invalid()));
                    }
                    let cipher_len = len - padding_len;
                    let overhead = this.r_cipher.overhead();
                    if cipher_len < overhead {
                        return Poll::Ready(Err(invalid()));
                    }
                    if cipher_len == overhead {
                        this.state = ReadState::Done;
                        continue;
                    }
                    this.pending_len = Some((len, cipher_len));
                    continue;
                }
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.wpos < this.wbuf.len() {
            ready!(poll_drain(
                &mut this.conn,
                &mut this.wbuf,
                &mut this.wpos,
                cx
            ))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.chunked {
            return Pin::new(&mut this.conn).poll_write(cx, buf);
        }
        let n = buf.len().min(MAX_WRITE_CHUNK);
        if let Err(error) = encode_chunk(
            &mut this.wbuf,
            &buf[..n],
            &this.w_cipher,
            this.w_nonce,
            &this.w_iv,
            this.padding,
            this.masking,
            &mut this.w_shake,
        ) {
            return Poll::Ready(Err(error));
        }
        this.w_nonce = this.w_nonce.wrapping_add(1);
        match poll_drain(&mut this.conn, &mut this.wbuf, &mut this.wpos, cx) {
            Poll::Pending => (),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => (),
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.wpos < this.wbuf.len() {
            ready!(poll_drain(
                &mut this.conn,
                &mut this.wbuf,
                &mut this.wpos,
                cx
            ))?;
        }
        Pin::new(&mut this.conn).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.wpos < this.wbuf.len() {
            ready!(poll_drain(
                &mut this.conn,
                &mut this.wbuf,
                &mut this.wpos,
                cx
            ))?;
        }
        Pin::new(&mut this.conn).poll_shutdown(cx)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_request(
    cmd_key: &[u8; 16],
    security: u8,
    option: u8,
    command: u8,
    target: &Target,
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
    resp_auth: u8,
    rng: &SystemRandom,
) -> io::Result<Vec<u8>> {
    let mut pad_len = [0u8; 1];
    rng.fill(&mut pad_len)
        .map_err(|_| io::Error::other("rng failed"))?;
    let padding_len = (pad_len[0] & 0x0f) as usize;

    let mut header = Vec::with_capacity(64 + padding_len + 32);
    header.push(VERSION);
    header.extend_from_slice(body_iv);
    header.extend_from_slice(body_key);
    header.push(resp_auth);
    header.push(option);
    header.push((padding_len as u8) << 4 | (security & 0x0f));
    header.push(0);
    header.push(command);
    header.extend_from_slice(&target.port.to_be_bytes());
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            header.push(1);
            header.extend_from_slice(&ip.octets());
        }
        Host::Domain(name) => {
            let len = u8::try_from(name.len())
                .ok()
                .filter(|len| *len > 0)
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            header.push(2);
            header.push(len);
            header.extend_from_slice(name.as_bytes());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            header.push(3);
            header.extend_from_slice(&ip.octets());
        }
    }
    if padding_len > 0 {
        let start = header.len();
        header.resize(start + padding_len, 0);
        rng.fill(&mut header[start..])
            .map_err(|_| io::Error::other("rng failed"))?;
    }
    let checksum = fnv1a32(&header);
    header.extend_from_slice(&checksum.to_be_bytes());

    // Auth ID: AES-128-ECB(KDF16(cmdKey, "AES Auth ID Encryption"), ts || rand || crc32).
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::other("clock error"))?
        .as_secs();
    let mut auth_plain = [0u8; 16];
    auth_plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    rng.fill(&mut auth_plain[8..12])
        .map_err(|_| io::Error::other("rng failed"))?;
    let crc = crc32_ieee(&auth_plain[..12]);
    auth_plain[12..].copy_from_slice(&crc.to_be_bytes());
    let auth_key = kdf16(cmd_key, &[b"AES Auth ID Encryption"]);
    let auth_id = aes128_encrypt_block(&auth_key, &auth_plain);

    let mut conn_nonce = [0u8; 8];
    rng.fill(&mut conn_nonce)
        .map_err(|_| io::Error::other("rng failed"))?;

    let header_len =
        u16::try_from(header.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let len_key = kdf16(
        cmd_key,
        &[
            b"VMess Header AEAD Key_Length",
            auth_id.as_slice(),
            conn_nonce.as_slice(),
        ],
    );
    let len_nonce = kdf(
        cmd_key,
        &[
            b"VMess Header AEAD Nonce_Length",
            auth_id.as_slice(),
            conn_nonce.as_slice(),
        ],
    );
    let len_ct = aes_gcm_seal(
        &len_key,
        &len_nonce[..12],
        &auth_id,
        &header_len.to_be_bytes(),
    );
    let header_key = kdf16(
        cmd_key,
        &[
            b"VMess Header AEAD Key",
            auth_id.as_slice(),
            conn_nonce.as_slice(),
        ],
    );
    let header_nonce = kdf(
        cmd_key,
        &[
            b"VMess Header AEAD Nonce",
            auth_id.as_slice(),
            conn_nonce.as_slice(),
        ],
    );
    let header_ct = aes_gcm_seal(&header_key, &header_nonce[..12], &auth_id, &header);

    let mut out = Vec::with_capacity(16 + len_ct.len() + 8 + header_ct.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&len_ct);
    out.extend_from_slice(&conn_nonce);
    out.extend_from_slice(&header_ct);
    Ok(out)
}

fn open_response_len(resp_key: &[u8; 16], resp_iv: &[u8; 16], ct: &[u8]) -> io::Result<usize> {
    let key = kdf16(resp_key, &[b"AEAD Resp Header Len Key"]);
    let nonce = kdf(resp_iv, &[b"AEAD Resp Header Len IV"]);
    let plain = aes_gcm_open(&key, &nonce[..12], &[], ct)?;
    let [a, b] = plain[..] else {
        return Err(invalid());
    };
    Ok(u16::from_be_bytes([a, b]) as usize)
}

fn open_response_header(resp_key: &[u8; 16], resp_iv: &[u8; 16], ct: &[u8]) -> io::Result<Vec<u8>> {
    let key = kdf16(resp_key, &[b"AEAD Resp Header Key"]);
    let nonce = kdf(resp_iv, &[b"AEAD Resp Header IV"]);
    aes_gcm_open(&key, &nonce[..12], &[], ct)
}

async fn read_response_header(
    rx: &mut (impl AsyncRead + Unpin),
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
    resp_auth: u8,
) -> io::Result<()> {
    let mut len_ct = [0u8; 2 + CIPHER_OVERHEAD];
    rx.read_exact(&mut len_ct).await?;
    let len = open_response_len(resp_key, resp_iv, &len_ct)?;
    let need = len.checked_add(CIPHER_OVERHEAD).ok_or_else(invalid)?;
    let mut ct = vec![0u8; need];
    rx.read_exact(&mut ct).await?;
    let plain = open_response_header(resp_key, resp_iv, &ct)?;
    if plain.first() != Some(&resp_auth) {
        return Err(invalid());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encode_chunk(
    out: &mut Vec<u8>,
    payload: &[u8],
    cipher: &BodyCipher,
    nonce: u16,
    iv: &[u8; 16],
    padding: bool,
    masking: bool,
    shake: &mut Option<Shake128>,
) -> io::Result<()> {
    let padding_len = if padding {
        (shake_u16(shake.as_mut().ok_or_else(invalid)?) % 64) as usize
    } else {
        0
    };
    let data_len = payload.len() + cipher.overhead() + padding_len;
    let data_len =
        u16::try_from(data_len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let masked = if masking {
        data_len ^ shake_u16(shake.as_mut().ok_or_else(invalid)?)
    } else {
        data_len
    };
    out.extend_from_slice(&masked.to_be_bytes());
    cipher.seal(nonce, iv, payload, out)?;
    if padding_len > 0 {
        let start = out.len();
        out.resize(start + padding_len, 0);
        let rng = SystemRandom::new();
        rng.fill(&mut out[start..])
            .map_err(|_| io::Error::other("rng failed"))?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn read_chunk_async(
    rx: &mut (impl AsyncRead + Unpin),
    cipher: &BodyCipher,
    iv: &[u8; 16],
    nonce: &mut u16,
    padding: bool,
    masking: bool,
    shake: &mut Option<Shake128>,
) -> io::Result<Option<Vec<u8>>> {
    let mut head = [0u8; 2];
    match rx.read_exact(&mut head).await {
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut len = u16::from_be_bytes(head) as usize;
    let padding_len = if padding {
        (shake_u16(shake.as_mut().ok_or_else(invalid)?) % 64) as usize
    } else {
        0
    };
    if masking {
        len ^= shake_u16(shake.as_mut().ok_or_else(invalid)?) as usize;
    }
    if len < padding_len + cipher.overhead() {
        return Err(invalid());
    }
    let cipher_len = len - padding_len;
    if cipher_len == cipher.overhead() {
        return Ok(None);
    }
    let mut frame = vec![0u8; len];
    rx.read_exact(&mut frame).await?;
    let plain = cipher.open(*nonce, iv, &frame[..cipher_len])?;
    *nonce = nonce.wrapping_add(1);
    if plain.is_empty() {
        Ok(None)
    } else {
        Ok(Some(plain))
    }
}

#[derive(Clone)]
enum BodyCipher {
    AesGcm(LessSafeKey),
    Chacha(LessSafeKey),
    None,
}

impl BodyCipher {
    fn new(cipher: VmessCipher, key: &[u8; 16]) -> io::Result<Self> {
        match cipher {
            VmessCipher::Auto | VmessCipher::Aes128Gcm => Ok(Self::AesGcm(LessSafeKey::new(
                UnboundKey::new(&AES_128_GCM, key).map_err(|_| invalid())?,
            ))),
            VmessCipher::Chacha20Poly1305 => Ok(Self::Chacha(LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &chacha_key(key)).map_err(|_| invalid())?,
            ))),
            VmessCipher::None => Ok(Self::None),
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::None => 0,
            _ => CIPHER_OVERHEAD,
        }
    }

    fn seal(&self, count: u16, iv: &[u8; 16], data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::None => {
                out.extend_from_slice(data);
                Ok(())
            }
            Self::AesGcm(key) | Self::Chacha(key) => {
                let start = out.len();
                out.extend_from_slice(data);
                let tag = key
                    .seal_in_place_separate_tag(nonce(count, iv), Aad::empty(), &mut out[start..])
                    .map_err(|_| invalid())?;
                out.extend_from_slice(tag.as_ref());
                Ok(())
            }
        }
    }

    fn open(&self, count: u16, iv: &[u8; 16], data: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::None => Ok(data.to_vec()),
            Self::AesGcm(key) | Self::Chacha(key) => {
                let mut buf = data.to_vec();
                let plain = key
                    .open_in_place(nonce(count, iv), Aad::empty(), &mut buf)
                    .map_err(|_| invalid())?;
                Ok(plain.to_vec())
            }
        }
    }
}

fn nonce(count: u16, iv: &[u8; 16]) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[..2].copy_from_slice(&count.to_be_bytes());
    bytes[2..].copy_from_slice(&iv[2..12]);
    Nonce::assume_unique_for_key(bytes)
}

fn chacha_key(key: &[u8; 16]) -> [u8; 32] {
    let first = md5(key);
    let second = md5(&first);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

fn aes_gcm_seal(key: &[u8; 16], nonce: &[u8], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).expect("valid AES key"));
    let mut bytes = [0u8; 12];
    bytes.copy_from_slice(&nonce[..12]);
    let mut out = plain.to_vec();
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(bytes),
            Aad::from(aad),
            &mut out,
        )
        .expect("AES-GCM seal");
    out.extend_from_slice(tag.as_ref());
    out
}

fn aes_gcm_open(key: &[u8; 16], nonce: &[u8], aad: &[u8], ct: &[u8]) -> io::Result<Vec<u8>> {
    if ct.len() < CIPHER_OVERHEAD {
        return Err(invalid());
    }
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).map_err(|_| invalid())?);
    let mut bytes = [0u8; 12];
    bytes.copy_from_slice(&nonce[..12]);
    let mut buf = ct.to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(bytes),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| invalid())?;
    Ok(plain.to_vec())
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = digest(&SHA256, data);
    digest.as_ref().try_into().expect("sha256 length")
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    kdf(key, path)[..16].try_into().expect("kdf length")
}

fn kdf(key: &[u8], path: &[&[u8]]) -> Vec<u8> {
    let mut keys: Vec<&[u8]> = Vec::with_capacity(path.len() + 1);
    keys.push(b"VMess AEAD KDF");
    keys.extend_from_slice(path);
    nested_hash(&keys, keys.len(), key)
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

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for &byte in data {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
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
    let mut message = Vec::with_capacity((data.len() + 9 + 63) & !63);
    message.extend_from_slice(data);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0 = 0x6745_2301u32;
    let mut b0 = 0xefcd_ab89u32;
    let mut c0 = 0x98ba_dcfeu32;
    let mut d0 = 0x1032_5476u32;
    for block in message.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(*word);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..16 => ((b & c) | (!b & d), i),
                16..32 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..48 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (chunk, word) in [a0, b0, c0, d0].iter().enumerate() {
        out[chunk * 4..chunk * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

// Minimal AES-128 single-block encryption for the Auth ID.
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    fn xtime(x: u8) -> u8 {
        (x << 1) ^ (if x & 0x80 != 0 { 0x1b } else { 0 })
    }
    let mut w = [0u32; 44];
    for i in 0..4 {
        w[i] = u32::from_be_bytes(key[i * 4..i * 4 + 4].try_into().expect("four bytes"));
    }
    const RCON: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    for i in 4..44 {
        let mut temp = w[i - 1];
        if i % 4 == 0 {
            temp = temp.rotate_left(8);
            temp = u32::from_be_bytes([
                SBOX[(temp >> 24) as usize & 0xff],
                SBOX[(temp >> 16) as usize & 0xff],
                SBOX[(temp >> 8) as usize & 0xff],
                SBOX[temp as usize & 0xff],
            ]);
            temp ^= RCON[i / 4 - 1] << 24;
        }
        w[i] = w[i - 4] ^ temp;
    }
    let mut state = *block;
    let add_round = |state: &mut [u8; 16], round: usize| {
        for c in 0..4 {
            let word = w[round * 4 + c].to_be_bytes();
            for r in 0..4 {
                state[c * 4 + r] ^= word[r];
            }
        }
    };
    add_round(&mut state, 0);
    for round in 1..=10 {
        for byte in &mut state {
            *byte = SBOX[*byte as usize];
        }
        // ShiftRows (state is column-major: index = column * 4 + row).
        let mut shifted = [0u8; 16];
        for c in 0..4 {
            for r in 0..4 {
                shifted[c * 4 + r] = state[((c + r) % 4) * 4 + r];
            }
        }
        state = shifted;
        if round != 10 {
            for c in 0..4 {
                let a0 = state[c * 4];
                let a1 = state[c * 4 + 1];
                let a2 = state[c * 4 + 2];
                let a3 = state[c * 4 + 3];
                let t = a0 ^ a1 ^ a2 ^ a3;
                state[c * 4] = a0 ^ t ^ xtime(a0 ^ a1);
                state[c * 4 + 1] = a1 ^ t ^ xtime(a1 ^ a2);
                state[c * 4 + 2] = a2 ^ t ^ xtime(a2 ^ a3);
                state[c * 4 + 3] = a3 ^ t ^ xtime(a3 ^ a0);
            }
        }
        add_round(&mut state, round);
    }
    state
}

// SHAKE128 (Keccak-f[1600], rate 168, domain separator 0x1F).
struct Shake128 {
    state: [u64; 25],
    pos: usize,
    squeezing: bool,
}

impl Shake128 {
    fn new(seed: &[u8]) -> Self {
        let mut shake = Self {
            state: [0u64; 25],
            pos: 0,
            squeezing: false,
        };
        shake.absorb(seed);
        shake.finalize();
        shake
    }

    fn absorb(&mut self, data: &[u8]) {
        for &byte in data {
            self.state[self.pos / 8] ^= (byte as u64) << ((self.pos % 8) * 8);
            self.pos += 1;
            if self.pos == 168 {
                keccak_f(&mut self.state);
                self.pos = 0;
            }
        }
    }

    fn finalize(&mut self) {
        self.state[self.pos / 8] ^= 0x1f_u64 << ((self.pos % 8) * 8);
        self.state[167 / 8] ^= 0x80_u64 << ((167 % 8) * 8);
        keccak_f(&mut self.state);
        self.pos = 0;
        self.squeezing = true;
    }

    fn squeeze_byte(&mut self) -> u8 {
        debug_assert!(self.squeezing);
        if self.pos == 168 {
            keccak_f(&mut self.state);
            self.pos = 0;
        }
        let byte = (self.state[self.pos / 8] >> ((self.pos % 8) * 8)) as u8;
        self.pos += 1;
        byte
    }
}

fn shake_u16(shake: &mut Shake128) -> u16 {
    let hi = shake.squeeze_byte();
    let lo = shake.squeeze_byte();
    u16::from_be_bytes([hi, lo])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_primitives() {
        assert_eq!(
            md5(b"abc")
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
        assert_eq!(fnv1a32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c_292c);
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let block: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let ciphertext: [u8; 16] = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        assert_eq!(aes128_encrypt_block(&key, &block), ciphertext);
    }

    #[test]
    fn shake128_standard_vectors() {
        let mut shake = Shake128::new(b"");
        let mut out = Vec::new();
        for _ in 0..32 {
            out.push(shake.squeeze_byte());
        }
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
    }

    #[test]
    fn cipher_roundtrip_and_kdf_is_deterministic() {
        let key = [7u8; 16];
        for cipher in [
            VmessCipher::Aes128Gcm,
            VmessCipher::Chacha20Poly1305,
            VmessCipher::None,
        ] {
            let state = BodyCipher::new(cipher, &key).unwrap();
            let iv = [9u8; 16];
            let mut ct = Vec::new();
            state.seal(3, &iv, b"hello vmess", &mut ct).unwrap();
            let pt = state.open(3, &iv, &ct).unwrap();
            assert_eq!(pt, b"hello vmess");
        }
        let a = kdf(&key, &[b"test", b"path"]);
        let b = kdf(&key, &[b"test", b"path"]);
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
        assert_eq!(kdf16(&key, &[b"test"]).len(), 16);
    }

    #[test]
    fn kdf_matches_reference_vectors() {
        let hex = |v: Vec<u8>| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(kdf(b"demo-key", &[b"AES Auth ID Encryption"])),
            "8f7dc5380c130336383985b94d2380d4654190ba44400ba1c42111a25a2686c8"
        );
        assert_eq!(
            hex(kdf(
                b"demo-key",
                &[b"VMess Header AEAD Key", b"0123456789abcdef", b"12345678"]
            )),
            "a2733b754076861f1d512f4ef297a27aa9752f4f8a54ab60deb7be884df08579"
        );
        assert_eq!(
            hex(kdf(b"demo-key", &[b"AEAD Resp Header Len Key"])),
            "b974a5ebf614260f4189f189c65e9e98f8bce6c4f047f7a52c937da79086abb4"
        );
    }
}
