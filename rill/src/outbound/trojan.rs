//! Trojan client driver: SHA-224 password preamble over TLS (TCP and UDP).
use super::{
    Outbound, Parameters,
    grpc::{GrpcEndpoint, GrpcStream},
    ws::WsEndpoint,
};
use crate::{
    dispatch::Driver,
    model::{Proxy, Secret, Server, Tls},
    socks::{Host, Target},
    udp::{self, IDLE, respond},
};
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, split},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream, rustls::pki_types::ServerName};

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
                    | "--ws-host"
                    | "--ws-path"
                    | "--grpc-service"
                    | "--grpc-authority",
            )
        ) && pair[1].as_encoded_bytes().starts_with(b"--")
        {
            return Err("invalid arguments");
        }
    }
    let server = p.server()?;
    let tls = p.tls()?;
    let password = super::credential("RILL_TROJAN_PASSWORD")
        .filter(|value| valid_password(value))
        .ok_or("missing or invalid RILL_TROJAN_PASSWORD")?;
    let ws = WsEndpoint::parse(&mut p.args)?;
    let grpc = GrpcEndpoint::parse(&mut p.args)?;
    if ws.is_some() && grpc.is_some() {
        return Err("WS conflicts with gRPC");
    }
    let node = p.remote_node(
        server.clone(),
        Some(tls.clone()),
        Proxy::Trojan {
            password: Secret::new(password.clone()),
        },
    );
    node.validate()?;
    build(server, tls, password, ws, grpc)
}

fn valid_password(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

pub(crate) fn build(
    server: Server,
    tls: Tls,
    password: String,
    ws: Option<WsEndpoint>,
    grpc: Option<GrpcEndpoint>,
) -> Result<Outbound, &'static str> {
    if !valid_password(&password) {
        return Err("invalid Trojan password");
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
    let authority = tls.sni.clone().unwrap_or_else(|| host.clone());
    let alpn: &[&[u8]] = if grpc.is_some() { &[b"h2"] } else { &[] };
    let (connector, peer) = super::tls_client_alpn(&tls, &host, alpn)?;
    let hash = hex_lower(&sha224(password.as_bytes()));
    Ok(Outbound::new(Trojan {
        address,
        authority,
        hash,
        connector,
        peer,
        ws,
        grpc,
    }))
}

#[derive(Clone)]
struct Trojan {
    address: String,
    authority: String,
    hash: String,
    connector: TlsConnector,
    peer: ServerName<'static>,
    ws: Option<WsEndpoint>,
    grpc: Option<GrpcEndpoint>,
}

impl Trojan {
    async fn dial(&self) -> io::Result<Conn> {
        let tcp = TcpStream::connect(&self.address).await?;
        let _ = tcp.set_nodelay(true);
        let tls = self.connector.connect(self.peer.clone(), tcp).await?;
        match (&self.ws, &self.grpc) {
            (Some(ws), None) => Ok(Conn::Ws(ws.clone().upgrade(tls, true).await?)),
            (None, Some(grpc)) => Ok(Conn::Grpc(
                grpc.clone().upgrade(tls, &self.authority, true).await?,
            )),
            (None, None) => Ok(Conn::Tls(tls)),
            (Some(_), Some(_)) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WS conflicts with gRPC",
            )),
        }
    }

    fn header(&self, command: u8, target: &Target) -> io::Result<Vec<u8>> {
        let mut header = Vec::with_capacity(128);
        header.extend_from_slice(self.hash.as_bytes());
        header.extend_from_slice(b"\r\n");
        header.push(command);
        encode_addr(target, &mut header)?;
        header.extend_from_slice(b"\r\n");
        Ok(header)
    }
}

impl Driver for Trojan {
    type Connection = Conn;

    async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
        let mut conn = self.dial().await?;
        let header = self.header(0x01, target)?;
        conn.write_all(&header).await?;
        conn.flush().await?;
        Ok(conn)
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
                let stream = timeout(deadline, async {
                    let mut stream = driver.dial().await?;
                    let header = driver.header(0x03, &flow.dst)?;
                    stream.write_all(&header).await?;
                    stream.flush().await?;
                    Ok::<_, io::Error>(stream)
                })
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

#[allow(clippy::large_enum_variant)]
enum Conn {
    Tls(TlsStream<TcpStream>),
    Ws(super::ws::Binary<TlsStream<TcpStream>>),
    Grpc(GrpcStream),
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tls(inner) => Pin::new(inner).poll_read(cx, buf),
            Conn::Ws(inner) => Pin::new(inner).poll_read(cx, buf),
            Conn::Grpc(inner) => Pin::new(inner).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Conn::Tls(inner) => Pin::new(inner).poll_write(cx, buf),
            Conn::Ws(inner) => Pin::new(inner).poll_write(cx, buf),
            Conn::Grpc(inner) => Pin::new(inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tls(inner) => Pin::new(inner).poll_flush(cx),
            Conn::Ws(inner) => Pin::new(inner).poll_flush(cx),
            Conn::Grpc(inner) => Pin::new(inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Tls(inner) => Pin::new(inner).poll_shutdown(cx),
            Conn::Ws(inner) => Pin::new(inner).poll_shutdown(cx),
            Conn::Grpc(inner) => Pin::new(inner).poll_shutdown(cx),
        }
    }
}

async fn framed(
    stream: Conn,
    relay: Arc<UdpSocket>,
    client: std::net::SocketAddr,
    dst: Target,
    mut queue: mpsc::Receiver<Vec<u8>>,
    deadline: Duration,
) -> io::Result<()> {
    let (mut rx, mut tx) = split(stream);
    let (packet_tx, mut packet_rx) = mpsc::channel::<Vec<u8>>(64);
    let reader = tokio::spawn(async move {
        while let Ok(packet) = read_packet(&mut rx).await {
            if packet_tx.send(packet).await.is_err() {
                break;
            }
        }
    });
    let result = async {
        loop {
            tokio::select! {
                _ = sleep(IDLE) => return Ok(()),
                packet = packet_rx.recv() => {
                    let Some(packet) = packet else { return Ok(()) };
                    respond(&relay, client, &dst, &packet).await;
                }
                data = queue.recv() => {
                    let Some(data) = data else { return Ok(()) };
                    timeout(deadline, write_packet(&mut tx, &dst, &data)).await??;
                }
            }
        }
    }
    .await;
    reader.abort();
    result
}

async fn read_packet(rx: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let atyp = rx.read_u8().await?;
    match atyp {
        1 => {
            let mut ip = [0; 4];
            rx.read_exact(&mut ip).await?;
        }
        4 => {
            let mut ip = [0; 16];
            rx.read_exact(&mut ip).await?;
        }
        3 => {
            let len = rx.read_u8().await? as usize;
            let mut name = vec![0; len];
            rx.read_exact(&mut name).await?;
        }
        _ => return Err(invalid()),
    }
    let _port = rx.read_u16().await?;
    let len = rx.read_u16().await? as usize;
    let mut crlf = [0; 2];
    rx.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        return Err(invalid());
    }
    let mut data = vec![0; len];
    rx.read_exact(&mut data).await?;
    Ok(data)
}

async fn write_packet(
    tx: &mut (impl AsyncWrite + Unpin),
    target: &Target,
    data: &[u8],
) -> io::Result<()> {
    let len =
        u16::try_from(data.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut frame = encode_addr_bytes(target)?;
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(data);
    tx.write_all(&frame).await?;
    tx.flush().await
}

fn encode_addr(target: &Target, out: &mut Vec<u8>) -> io::Result<()> {
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        Host::Domain(name) => {
            let len = u8::try_from(name.len())
                .ok()
                .filter(|len| *len > 0)
                .ok_or(io::Error::from(io::ErrorKind::InvalidInput))?;
            out.push(3);
            out.push(len);
            out.extend_from_slice(name.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}

fn encode_addr_bytes(target: &Target) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(24);
    encode_addr(target, &mut out)?;
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

// SHA-224 used by Trojan's password preamble.
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha224(data: &[u8]) -> [u8; 28] {
    let mut h: [u32; 8] = [
        0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7,
        0xbefa4fa4,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = Vec::with_capacity((data.len() + 9 + 63) & !63);
    message.extend_from_slice(data);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    for block in message.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 28];
    for (i, word) in h[..7].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha224_standard_vectors() {
        assert_eq!(
            hex_lower(&sha224(b"")),
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
        assert_eq!(
            hex_lower(&sha224(b"abc")),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            hex_lower(&sha224(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525"
        );
    }

    #[test]
    fn address_encoding_matches_socks_format() {
        let ipv4 = Target {
            host: Host::Ip("1.2.3.4".parse().unwrap()),
            port: 443,
        };
        let mut out = Vec::new();
        encode_addr(&ipv4, &mut out).unwrap();
        assert_eq!(out, [1, 1, 2, 3, 4, 0x01, 0xbb]);

        let domain = Target {
            host: Host::Domain("example.com".into()),
            port: 80,
        };
        let mut out = Vec::new();
        encode_addr(&domain, &mut out).unwrap();
        assert_eq!(&out[..2], &[3, 11]);
        assert_eq!(out.len(), 2 + 11 + 2);
    }
}
