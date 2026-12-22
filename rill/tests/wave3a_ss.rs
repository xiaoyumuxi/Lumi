#![cfg(feature = "static-ss")]

use rill::pool::OutboundPool;
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{self, HKDF_SHA1_FOR_LEGACY_USE_ONLY},
    rand::{SecureRandom, SystemRandom},
};
use std::{
    io,
    io::Write,
    net::{IpAddr, SocketAddr},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket, lookup_host},
    process::{Child, Command},
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, pki_types::PrivatePkcs8KeyDer},
};

const LOCAL: &str = "127.0.0.1:0";
const LIMIT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy)]
struct Spec {
    name: &'static str,
    alg: &'static aead::Algorithm,
    len: usize,
}

const AES256: Spec = Spec {
    name: "aes-256-gcm",
    alg: &aead::AES_256_GCM,
    len: 32,
};
const AES128: Spec = Spec {
    name: "aes-128-gcm",
    alg: &aead::AES_128_GCM,
    len: 16,
};
const CHACHA: Spec = Spec {
    name: "chacha20-poly1305",
    alg: &aead::CHACHA20_POLY1305,
    len: 32,
};
const SPECS: [Spec; 3] = [AES256, AES128, CHACHA];

fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "bad shadowsocks frame")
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
    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());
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

fn evp_bytes_to_key(password: &[u8], length: usize) -> Vec<u8> {
    let mut material = Vec::new();
    let mut previous: Vec<u8> = Vec::new();
    while material.len() < length {
        let mut input = previous;
        input.extend_from_slice(password);
        previous = md5(&input).to_vec();
        material.extend_from_slice(&previous);
    }
    material.truncate(length);
    material
}

struct KeyLen(usize);

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn derive(spec: Spec, master: &[u8], salt: &[u8]) -> LessSafeKey {
    let salt = hkdf::Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let prk = salt.extract(master);
    let okm = prk.expand(&[b"ss-subkey"], KeyLen(spec.len)).unwrap();
    let mut key = [0u8; 32];
    okm.fill(&mut key[..spec.len]).unwrap();
    let key = UnboundKey::new(spec.alg, &key[..spec.len]).unwrap();
    LessSafeKey::new(key)
}

fn bump(nonce: &mut [u8; 12]) -> io::Result<()> {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return Ok(());
        }
    }
    Err(bad())
}

fn seal_frame(key: &LessSafeKey, nonce: &mut [u8; 12], plaintext: &[u8]) -> io::Result<Vec<u8>> {
    let mut length = (plaintext.len() as u16).to_be_bytes();
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::empty(),
            &mut length,
        )
        .map_err(|_| bad())?;
    let mut out = Vec::with_capacity(2 + 16 + plaintext.len() + 16);
    out.extend_from_slice(&length);
    out.extend_from_slice(tag.as_ref());
    bump(nonce)?;
    let start = out.len();
    out.extend_from_slice(plaintext);
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::empty(),
            &mut out[start..],
        )
        .map_err(|_| bad())?;
    out.extend_from_slice(tag.as_ref());
    bump(nonce)?;
    Ok(out)
}

async fn read_full_or_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> io::Result<bool> {
    let mut offset = 0;
    while offset < buf.len() {
        let n = reader.read(&mut buf[offset..]).await?;
        if n == 0 {
            return if offset == 0 {
                Ok(false)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        offset += n;
    }
    Ok(true)
}

async fn read_decrypted_chunk<R: AsyncRead + Unpin>(
    reader: &mut R,
    key: &LessSafeKey,
    nonce: &mut [u8; 12],
) -> io::Result<Option<Vec<u8>>> {
    let mut length_ct = [0u8; 18];
    if !read_full_or_eof(reader, &mut length_ct).await? {
        return Ok(None);
    }
    let length = {
        let opened = key
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut length_ct,
            )
            .map_err(|_| bad())?;
        if opened.len() != 2 {
            return Err(bad());
        }
        let length = u16::from_be_bytes([opened[0], opened[1]]) as usize;
        bump(nonce)?;
        length
    };
    if length == 0 || length > 0x3FFF {
        return Err(bad());
    }
    let mut payload = vec![0u8; length + 16];
    reader.read_exact(&mut payload).await?;
    let opened = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::empty(),
            &mut payload,
        )
        .map_err(|_| bad())?;
    let plain = opened.to_vec();
    bump(nonce)?;
    Ok(Some(plain))
}

#[derive(Clone)]
enum SsTarget {
    Socket(SocketAddr),
    Domain(String, u16),
}

fn parse_ss_target(data: &[u8]) -> io::Result<(SsTarget, &[u8])> {
    let (&atyp, rest) = data.split_first().ok_or_else(bad)?;
    enum Address<'a> {
        Ip(IpAddr),
        Domain(&'a str),
    }
    let (address, rest) = match atyp {
        1 => {
            let (ip, rest) = rest.split_first_chunk::<4>().ok_or_else(bad)?;
            (Address::Ip(IpAddr::V4((*ip).into())), rest)
        }
        3 => {
            let (&length, after) = rest.split_first().ok_or_else(bad)?;
            if length == 0 {
                return Err(bad());
            }
            let (name, rest) = after.split_at_checked(length as usize).ok_or_else(bad)?;
            (
                Address::Domain(std::str::from_utf8(name).map_err(|_| bad())?),
                rest,
            )
        }
        4 => {
            let (ip, rest) = rest.split_first_chunk::<16>().ok_or_else(bad)?;
            (Address::Ip(IpAddr::V6((*ip).into())), rest)
        }
        _ => return Err(bad()),
    };
    let (port, rest) = rest.split_first_chunk::<2>().ok_or_else(bad)?;
    let port = u16::from_be_bytes(*port);
    if port == 0 {
        return Err(bad());
    }
    let target = match address {
        Address::Ip(ip) => SsTarget::Socket(SocketAddr::new(ip, port)),
        Address::Domain(name) => SsTarget::Domain(name.to_owned(), port),
    };
    Ok((target, rest))
}

fn encode_ss_target(target: &SsTarget) -> Vec<u8> {
    let mut out = Vec::new();
    match target {
        SsTarget::Socket(addr) => {
            match addr.ip() {
                IpAddr::V4(ip) => {
                    out.push(1);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(4);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        SsTarget::Domain(name, port) => {
            out.push(3);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out
}

#[derive(Default)]
struct SsStats {
    connections: AtomicUsize,
    decoded_bytes: AtomicUsize,
    tampered_hosts: std::sync::Mutex<Vec<String>>,
}

struct SsServer {
    addr: SocketAddr,
    stats: Arc<SsStats>,
    tcp: tokio::task::JoinHandle<()>,
    udp: tokio::task::JoinHandle<()>,
}

impl SsServer {
    async fn stop(self) {
        self.tcp.abort();
        self.udp.abort();
        let _ = self.tcp.await;
        let _ = self.udp.await;
    }
}

async fn spawn_ss_server(
    spec: Spec,
    password: &str,
    override_target: Option<SocketAddr>,
    tamper_response: bool,
) -> SsServer {
    // Windows reserves port ranges per protocol: a free UDP port may still be
    // refused for TCP, so try other ports before giving up.
    let mut attempts = 0;
    let (udp_socket, tcp_listener) = loop {
        let udp = UdpSocket::bind(LOCAL).await.unwrap();
        match TcpListener::bind(udp.local_addr().unwrap()).await {
            Ok(tcp) => break (udp, tcp),
            Err(e) if attempts == 32 => panic!("no port free for both protocols: {e}"),
            Err(_) => attempts += 1,
        }
    };
    let addr = udp_socket.local_addr().unwrap();
    let master = Arc::new(evp_bytes_to_key(password.as_bytes(), spec.len));
    let stats = Arc::new(SsStats::default());

    let udp_master = master.clone();
    let udp = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = udp_socket.recv_from(&mut buf).await {
            let Ok((target, payload)) = decode_udp(spec, &udp_master, &buf[..n]) else {
                continue;
            };
            let target_addr = match &target {
                SsTarget::Socket(addr) => *addr,
                SsTarget::Domain(name, port) => match lookup_host((name.as_str(), *port)).await {
                    Ok(mut addrs) => match addrs.next() {
                        Some(addr) => addr,
                        None => continue,
                    },
                    Err(_) => continue,
                },
            };
            let Ok(upstream) = UdpSocket::bind(LOCAL).await else {
                continue;
            };
            if upstream.connect(target_addr).await.is_err()
                || upstream.send(&payload).await.is_err()
            {
                continue;
            }
            let mut reply = vec![0u8; 65536];
            let Ok(Ok(n)) = timeout(Duration::from_secs(2), upstream.recv(&mut reply)).await else {
                continue;
            };
            if let Ok(encoded) = encode_udp(spec, &udp_master, &target, &reply[..n]) {
                let _ = udp_socket.send_to(&encoded, from).await;
            }
        }
    });

    let tcp_stats = stats.clone();
    let tcp = tokio::spawn(async move {
        while let Ok((socket, _)) = tcp_listener.accept().await {
            tcp_stats.connections.fetch_add(1, Ordering::SeqCst);
            let master = master.clone();
            let stats = tcp_stats.clone();
            tokio::spawn(async move {
                let _ = handle_tcp(
                    socket,
                    spec,
                    master,
                    override_target,
                    tamper_response,
                    stats,
                )
                .await;
            });
        }
    });

    SsServer {
        addr,
        stats,
        tcp,
        udp,
    }
}

async fn handle_tcp(
    socket: TcpStream,
    spec: Spec,
    master: Arc<Vec<u8>>,
    override_target: Option<SocketAddr>,
    tamper_response: bool,
    stats: Arc<SsStats>,
) -> io::Result<()> {
    let (mut cr, mut cw) = socket.into_split();
    let mut salt = vec![0u8; spec.len];
    cr.read_exact(&mut salt).await?;
    let key = derive(spec, &master, &salt);
    let mut nonce = [0u8; 12];
    let first = read_decrypted_chunk(&mut cr, &key, &mut nonce)
        .await?
        .ok_or_else(bad)?;
    let (target, initial) = parse_ss_target(&first)?;
    let initial = initial.to_vec();
    let target_addr = match override_target {
        Some(addr) => addr,
        None => match &target {
            SsTarget::Socket(addr) => *addr,
            SsTarget::Domain(name, port) => lookup_host((name.as_str(), *port))
                .await?
                .next()
                .ok_or_else(bad)?,
        },
    };
    if override_target.is_some() {
        let label = match &target {
            SsTarget::Socket(addr) => addr.to_string(),
            SsTarget::Domain(name, port) => format!("{name}:{port}"),
        };
        stats.tampered_hosts.lock().unwrap().push(label);
    }
    let upstream = TcpStream::connect(target_addr).await?;
    let (mut ur, mut uw) = upstream.into_split();
    if !initial.is_empty() {
        uw.write_all(&initial).await?;
        stats
            .decoded_bytes
            .fetch_add(initial.len(), Ordering::SeqCst);
    }

    let client_to_upstream = async move {
        loop {
            match read_decrypted_chunk(&mut cr, &key, &mut nonce).await? {
                Some(chunk) => {
                    stats.decoded_bytes.fetch_add(chunk.len(), Ordering::SeqCst);
                    uw.write_all(&chunk).await?;
                }
                None => {
                    let _ = uw.shutdown().await;
                    return Ok::<(), io::Error>(());
                }
            }
        }
    };
    let upstream_to_client = async move {
        let mut salt2 = vec![0u8; spec.len];
        SystemRandom::new()
            .fill(&mut salt2)
            .map_err(|_| io::Error::other("rng"))?;
        let key2 = derive(spec, &master, &salt2);
        let mut nonce2 = [0u8; 12];
        let mut sent_salt = salt2;
        if tamper_response {
            sent_salt[0] ^= 1;
        }
        cw.write_all(&sent_salt).await?;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = ur.read(&mut buf).await?;
            if n == 0 {
                let _ = cw.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            for chunk in buf[..n].chunks(0x3FFF) {
                let sealed = seal_frame(&key2, &mut nonce2, chunk)?;
                cw.write_all(&sealed).await?;
            }
        }
    };
    tokio::try_join!(client_to_upstream, upstream_to_client)?;
    Ok(())
}

fn decode_udp(spec: Spec, master: &[u8], packet: &[u8]) -> io::Result<(SsTarget, Vec<u8>)> {
    if packet.len() < spec.len + 16 + 1 {
        return Err(bad());
    }
    let key = derive(spec, master, &packet[..spec.len]);
    let mut ciphertext = packet[spec.len..].to_vec();
    let opened = key
        .open_in_place(
            Nonce::assume_unique_for_key([0u8; 12]),
            Aad::empty(),
            &mut ciphertext,
        )
        .map_err(|_| bad())?;
    let (target, payload) = parse_ss_target(opened)?;
    Ok((target, payload.to_vec()))
}

fn encode_udp(spec: Spec, master: &[u8], target: &SsTarget, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut salt = vec![0u8; spec.len];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| io::Error::other("rng"))?;
    let key = derive(spec, master, &salt);
    let mut plain = encode_ss_target(target);
    plain.extend_from_slice(payload);
    let mut ciphertext = plain.clone();
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key([0u8; 12]),
            Aad::empty(),
            &mut ciphertext,
        )
        .map_err(|_| bad())?;
    let mut out = salt;
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(tag.as_ref());
    Ok(out)
}

async fn spawn_echo_tcp() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(LOCAL).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) => {
                            let _ = socket.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn spawn_echo_udp() -> SocketAddr {
    let socket = UdpSocket::bind(LOCAL).await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    addr
}

fn rill_command(password: Option<&str>) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rill"));
    cmd.kill_on_drop(true)
        .env_remove("RILL_SS_PASSWORD")
        .env_remove("RILL_VLESS_UUID")
        .env_remove("RILL_HY2_AUTH")
        .stdout(Stdio::null());
    if let Some(password) = password {
        cmd.env("RILL_SS_PASSWORD", password);
    }
    cmd
}

async fn launch(args: &[String], password: Option<&str>) -> (Child, SocketAddr) {
    let mut cmd = rill_command(password);
    cmd.args(args).stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut line = String::new();
    timeout(
        Duration::from_secs(10),
        BufReader::new(child.stderr.take().unwrap()).read_line(&mut line),
    )
    .await
    .unwrap()
    .unwrap();
    let addr = line
        .trim()
        .split_once(" listening on ")
        .unwrap_or_else(|| panic!("unexpected startup output: {line}"))
        .1
        .parse()
        .unwrap();
    (child, addr)
}

async fn stop(mut child: Child) {
    let _ = child.kill().await;
    let _ = child.wait().await;
}

async fn socks_connect(addr: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await.unwrap();
    assert_eq!(selection, [5, 0]);
    let mut request = vec![5, 1, 0];
    match target.ip() {
        IpAddr::V4(ip) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    stream
}

async fn http_connect(addr: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut header = Vec::new();
    let mut byte = [0u8; 1];
    while !header.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        header.push(byte[0]);
    }
    assert!(
        header.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&header)
    );
    stream
}

async fn exchange_large(stream: TcpStream, payload: Vec<u8>) {
    let expected = payload.clone();
    let (mut reader, mut writer) = stream.into_split();
    let sender = tokio::spawn(async move {
        writer.write_all(&payload).await?;
        writer.shutdown().await?;
        Ok::<(), io::Error>(())
    });
    let capacity = expected.len();
    let receiver = async move {
        let mut received = Vec::with_capacity(capacity);
        reader.read_to_end(&mut received).await?;
        Ok::<Vec<u8>, io::Error>(received)
    };
    let (sent, received) = timeout(Duration::from_secs(15), async {
        tokio::join!(sender, receiver)
    })
    .await
    .expect("large exchange timed out");
    sent.unwrap().unwrap();
    assert_eq!(received.unwrap(), expected);
}

fn launch_args(server: SocketAddr, cipher: &str, inbound: &str) -> Vec<String> {
    vec![
        "--listen".to_string(),
        LOCAL.to_string(),
        "--inbound".to_string(),
        inbound.to_string(),
        "ss".to_string(),
        "--server".to_string(),
        server.to_string(),
        "--cipher".to_string(),
        cipher.to_string(),
    ]
}

async fn associate(addr: SocketAddr) -> (TcpStream, UdpSocket) {
    let udp = UdpSocket::bind(LOCAL).await.unwrap();
    let mut request = vec![5, 3, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&udp.local_addr().unwrap().port().to_be_bytes());
    let mut control = TcpStream::connect(addr).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut selection = [0u8; 2];
    control.read_exact(&mut selection).await.unwrap();
    assert_eq!(selection, [5, 0]);
    control.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let relay = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]])));
    udp.connect(relay).await.unwrap();
    (control, udp)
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
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn three_ciphers_tcp_large_payload_through_socks_and_http() {
    timeout(Duration::from_secs(60), async {
        let payload: Vec<u8> = (0..96 * 1024 + 37)
            .map(|index: usize| (index.wrapping_mul(31) ^ (index >> 5)) as u8)
            .collect();
        for spec in SPECS {
            for inbound in ["socks5", "http"] {
                let (echo_addr, echo_task) = spawn_echo_tcp().await;
                let server = spawn_ss_server(spec, "wave3a-secret", None, false).await;
                let args = launch_args(server.addr, spec.name, inbound);
                let (child, addr) = launch(&args, Some("wave3a-secret")).await;
                let stream = if inbound == "socks5" {
                    socks_connect(addr, echo_addr).await
                } else {
                    http_connect(addr, echo_addr).await
                };
                exchange_large(stream, payload.clone()).await;
                assert!(server.stats.connections.load(Ordering::SeqCst) >= 1);
                assert!(server.stats.decoded_bytes.load(Ordering::SeqCst) >= payload.len());
                stop(child).await;
                server.stop().await;
                echo_task.abort();
                let _ = echo_task.await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_roundtrip_through_socks_for_all_ciphers() {
    timeout(LIMIT, async {
        for spec in SPECS {
            let echo = spawn_echo_udp().await;
            let server = spawn_ss_server(spec, "udp-secret", None, false).await;
            let args = launch_args(server.addr, spec.name, "socks5");
            let (child, addr) = launch(&args, Some("udp-secret")).await;
            let (control, udp) = associate(addr).await;
            let mut frame = vec![0, 0, 0, 1, 127, 0, 0, 1];
            frame.extend_from_slice(&echo.port().to_be_bytes());
            frame.extend_from_slice(b"hello shadowsocks udp");
            udp.send(&frame).await.unwrap();
            let mut buf = [0u8; 512];
            let n = timeout(Duration::from_secs(5), udp.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], frame.as_slice());
            drop(control);
            stop(child).await;
            server.stop().await;
        }
    })
    .await
    .unwrap();
}

async fn check_empty_response(stream: &mut TcpStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut received = Vec::new();
    match timeout(Duration::from_secs(5), stream.read_to_end(&mut received)).await {
        Ok(Ok(_)) => assert!(received.is_empty(), "unexpected plaintext delivered"),
        Ok(Err(_)) => {}
        Err(_) => panic!("client did not close after rejection"),
    }
}

#[tokio::test]
async fn wrong_password_and_tampered_response_are_rejected() {
    timeout(LIMIT, async {
        let (echo_addr, echo_task) = spawn_echo_tcp().await;
        let server = spawn_ss_server(AES256, "server-password", None, false).await;
        let args = launch_args(server.addr, "aes-256-gcm", "socks5");
        let (child, addr) = launch(&args, Some("client-wrong")).await;
        let mut stream = socks_connect(addr, echo_addr).await;
        check_empty_response(&mut stream, b"wrong password must not pass").await;
        assert_eq!(server.stats.decoded_bytes.load(Ordering::SeqCst), 0);
        stop(child).await;
        server.stop().await;

        let tampered = spawn_ss_server(AES256, "shared-password", None, true).await;
        let args = launch_args(tampered.addr, "aes-256-gcm", "socks5");
        let (child, addr) = launch(&args, Some("shared-password")).await;
        let mut stream = socks_connect(addr, echo_addr).await;
        check_empty_response(&mut stream, b"tampered ciphertext must not pass").await;
        assert!(tampered.stats.decoded_bytes.load(Ordering::SeqCst) > 0);
        stop(child).await;
        tampered.stop().await;
        echo_task.abort();
        let _ = echo_task.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cli_rejects_missing_password_and_bad_options() {
    timeout(LIMIT, async {
        let base = vec![
            "--listen".to_string(),
            LOCAL.to_string(),
            "ss".to_string(),
            "--server".to_string(),
            "127.0.0.1:1".to_string(),
            "--cipher".to_string(),
            "aes-256-gcm".to_string(),
        ];
        let output = rill_command(None).args(&base).output().await.unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("listening on"));

        let mut bad_cipher = base.clone();
        *bad_cipher.last_mut().unwrap() = "rc4-md5".to_string();
        let output = rill_command(Some("pw"))
            .args(&bad_cipher)
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(2));

        let mut leaked = base.clone();
        leaked.extend(["--password".to_string(), "argv-secret".to_string()]);
        let output = rill_command(Some("pw"))
            .args(&leaked)
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("argv-secret"));

        let mut static_with_dir = base.clone();
        static_with_dir.extend(["--module-dir".to_string(), "modules/ss".to_string()]);
        let output = rill_command(Some("pw"))
            .args(&static_with_dir)
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(2));

        let mut native = vec![
            "--listen".to_string(),
            LOCAL.to_string(),
            "native-ss".to_string(),
            "--server".to_string(),
            "127.0.0.1:1".to_string(),
            "--cipher".to_string(),
            "aes-256-gcm".to_string(),
        ];
        let output = rill_command(Some("pw"))
            .args(&native)
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(2));

        native.extend(["--module-dir".to_string(), "does-not-exist".to_string()]);
        let output = rill_command(Some("pw"))
            .args(&native)
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outbound_pool_direct_probe_goes_through_ss_node() {
    timeout(LIMIT, async {
        assert_eq!(
            rill::pool::protocol_info(&["ss".into()]),
            ("Shadowsocks", true)
        );
        assert_eq!(
            rill::pool::protocol_info(&["shadowsocks".into()]),
            ("Shadowsocks", true)
        );
        assert_eq!(
            rill::pool::protocol_info(&["native-ss".into()]),
            ("Shadowsocks", true)
        );

        let (tls_cfg, ca) = certificate("probe.test");
        let https_addr = spawn_probe_https(tls_cfg).await;
        let server = spawn_ss_server(AES128, "pool-secret", Some(https_addr), false).await;

        let spec_json = serde_json::json!({
            "primary": "SS",
            "nodes": [{
                "name": "SS",
                "args": ["ss", "--server", server.addr.to_string(), "--cipher", "aes-128-gcm"],
                "env": [["RILL_SS_PASSWORD", "pool-secret"]]
            }]
        });
        let pool: Arc<OutboundPool> =
            OutboundPool::from_json(&spec_json.to_string()).expect("pool with ss node");
        assert_eq!(pool.primary_protocol(), "Shadowsocks");
        assert!(pool.primary_udp());
        let result = pool
            .probe_delay_with_policy(
                "SS",
                "https://probe.test:8443/probe",
                5000,
                true,
                Some(ca.path()),
            )
            .await
            .unwrap();
        assert_eq!(result["ok"], serde_json::Value::Bool(true), "{result}");
        assert_eq!(result["httpStatus"], serde_json::json!(204), "{result}");
        assert!(result["delayMs"].as_u64().is_some());
        assert_eq!(result["error"], serde_json::Value::Null);
        assert!(server.stats.connections.load(Ordering::SeqCst) >= 1);
        assert!(server.stats.decoded_bytes.load(Ordering::SeqCst) > 0);
        let hosts = server.stats.tampered_hosts.lock().unwrap().clone();
        assert!(
            hosts.iter().any(|host| host == "probe.test:8443"),
            "probe host was not sent through ss header: {hosts:?}"
        );
        server.stop().await;
    })
    .await
    .unwrap();
}
