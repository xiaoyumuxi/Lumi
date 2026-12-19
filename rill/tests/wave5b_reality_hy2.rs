#![allow(clippy::too_many_arguments)]

use ring::{
    aead::{
        AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
    },
    agreement::{self, X25519},
    digest::{self, SHA256, SHA384},
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::timeout,
};

const LOCAL: &str = "127.0.0.1:0";
const LIMIT: Duration = Duration::from_secs(30);
const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const HY2_AUTH: &str = "hy2-auth";
const OBFS_PASSWORD: &str = "obfs-secret";

fn command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rill"));
    cmd.kill_on_drop(true)
        .env("RILL_VLESS_UUID", TEST_UUID)
        .env("RILL_HY2_AUTH", HY2_AUTH)
        .env("RILL_HY2_OBFS_PASSWORD", OBFS_PASSWORD)
        .env_remove("RILL_WS_PATH");
    cmd
}

async fn start(args: &[&str]) -> Option<(Child, SocketAddr)> {
    let compiled = match args[0] {
        "vless" => cfg!(feature = "static-vless"),
        "hy2" => cfg!(feature = "static-hy2"),
        other => panic!("unexpected protocol {other}"),
    };
    if compiled {
        Some(start_command(command(), "SOCKS5", args).await)
    } else {
        // Without a signed module, even otherwise valid nodes must fail at startup.
        let (code, stderr) = run_output(args, None, None).await;
        assert_eq!(code, 2, "{stderr}");
        assert!(
            stderr.starts_with("failed to start outbound: invalid arguments"),
            "{stderr}"
        );
        None
    }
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
            format!("SOCKS5 request failed: {head:?}"),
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
                "bad SOCKS5 address type",
            ));
        }
    }
    Ok(stream)
}

async fn expect_rejected(proxy: SocketAddr, host: &str, port: u16) {
    match socks_open(proxy, host, port).await {
        Err(_) => {}
        Ok(mut stream) => {
            let _ = stream.write_all(b"probe").await;
            let mut buf = [0u8; 5];
            match timeout(Duration::from_secs(6), stream.read_exact(&mut buf)).await {
                Ok(Ok(_)) if &buf == b"probe" => {
                    panic!("connection unexpectedly succeeded: {buf:?}")
                }
                _ => {}
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal TLS 1.3 / REALITY server used to exercise the client end to end.
// ---------------------------------------------------------------------------

fn hmac_alg(hash: &'static digest::Algorithm) -> hmac::Algorithm {
    if std::ptr::eq(hash, &SHA384) {
        hmac::HMAC_SHA384
    } else {
        hmac::HMAC_SHA256
    }
}

fn hkdf_extract(hash: &'static digest::Algorithm, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac_alg(hash), salt), ikm)
        .as_ref()
        .to_vec()
}

fn hkdf_expand(hash: &'static digest::Algorithm, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let key = hmac::Key::new(hmac_alg(hash), prk);
    let mut out = Vec::with_capacity(len);
    let mut block = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut input = block.clone();
        input.extend_from_slice(info);
        input.push(counter);
        block = hmac::sign(&key, &input).as_ref().to_vec();
        out.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

fn expand_label(
    hash: &'static digest::Algorithm,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut full = b"tls13 ".to_vec();
    full.extend_from_slice(label);
    let mut info = Vec::new();
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(hash, secret, &info, len)
}

fn derive_secret(
    hash: &'static digest::Algorithm,
    secret: &[u8],
    label: &[u8],
    transcript: &[u8],
) -> Vec<u8> {
    let len = if std::ptr::eq(hash, &SHA384) { 48 } else { 32 };
    let digest = digest::digest(hash, transcript);
    expand_label(hash, secret, label, digest.as_ref(), len)
}

#[derive(Clone, Copy, Debug)]
enum Suite {
    Aes128Sha256,
    Aes256Sha384,
    Chacha20Sha256,
}

impl Suite {
    fn id(self) -> u16 {
        match self {
            Self::Aes128Sha256 => 0x1301,
            Self::Aes256Sha384 => 0x1302,
            Self::Chacha20Sha256 => 0x1303,
        }
    }
    fn hash(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes256Sha384 => &SHA384,
            _ => &SHA256,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Self::Aes128Sha256 => 16,
            _ => 32,
        }
    }
    fn aead(self) -> &'static Algorithm {
        match self {
            Self::Aes128Sha256 => &AES_128_GCM,
            Self::Aes256Sha384 => &AES_256_GCM,
            Self::Chacha20Sha256 => &CHACHA20_POLY1305,
        }
    }
}

struct Cipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl Cipher {
    fn new(suite: Suite, secret: &[u8]) -> Self {
        let hash = suite.hash();
        let key_bytes = expand_label(hash, secret, b"key", b"", suite.key_len());
        let iv: [u8; 12] = expand_label(hash, secret, b"iv", b"", 12)
            .try_into()
            .unwrap();
        let key = LessSafeKey::new(UnboundKey::new(suite.aead(), &key_bytes).unwrap());
        Self { key, iv, seq: 0 }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq = self.seq.to_be_bytes();
        for (i, b) in seq.iter().enumerate() {
            nonce[4 + i] ^= *b;
        }
        nonce
    }

    fn seal(&mut self, inner_type: u8, data: &[u8]) -> Vec<u8> {
        let mut plain = data.to_vec();
        plain.push(inner_type);
        let len = plain.len() + 16;
        let header = [0x17, 0x03, 0x03, (len >> 8) as u8, len as u8];
        let nonce = self.nonce();
        self.seq += 1;
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header[..]),
                &mut plain,
            )
            .unwrap();
        let mut out = header.to_vec();
        out.extend_from_slice(&plain);
        out
    }

    fn open(&mut self, header: &[u8; 5], payload: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        let nonce = self.nonce();
        self.seq += 1;
        let mut buf = payload.to_vec();
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header[..]),
                &mut buf,
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "decrypt failed"))?;
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty record"));
        }
        Ok((plain[end - 1], plain[..end - 1].to_vec()))
    }
}

fn u24(value: usize) -> [u8; 3] {
    [(value >> 16) as u8, (value >> 8) as u8, value as u8]
}

fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&u24(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(part);
    }
    der(0x30, &body)
}

fn build_certificate(public_key: &[u8; 32], signature: &[u8; 64]) -> Vec<u8> {
    let ed_alg = seq(&[der(0x06, &[0x2b, 0x65, 0x70])]);
    let name = seq(&[der(
        0x31,
        &seq(&[der(0x06, &[0x55, 0x04, 0x03]), der(0x0c, b"reality")]),
    )]);
    let validity = seq(&[der(0x17, b"260101000000Z"), der(0x17, b"360101000000Z")]);
    let mut bits = vec![0u8];
    bits.extend_from_slice(public_key);
    let spki = seq(&[ed_alg.clone(), der(0x03, &bits)]);
    let tbs = seq(&[
        der(0xa0, &der(0x02, &[2])),
        der(0x02, &[1]),
        ed_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
    ]);
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(signature);
    seq(&[tbs, ed_alg, der(0x03, &sig_bits)])
}

fn build_certificate_message(cert_der: &[u8]) -> Vec<u8> {
    let mut list = Vec::new();
    list.extend_from_slice(&u24(cert_der.len()));
    list.extend_from_slice(cert_der);
    list.extend_from_slice(&[0, 0]);
    let mut body = vec![0u8];
    body.extend_from_slice(&u24(list.len()));
    body.extend_from_slice(&list);
    handshake_message(11, &body)
}

fn push_ext(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn build_server_hello(suite: Suite, session: &[u8; 32], key_share: &[u8; 32]) -> Vec<u8> {
    let rng = SystemRandom::new();
    let mut random = [0u8; 32];
    rng.fill(&mut random).unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(session);
    body.extend_from_slice(&suite.id().to_be_bytes());
    body.push(0);
    let mut extensions = Vec::new();
    push_ext(&mut extensions, 0x002b, &[0x03, 0x04]);
    let mut share = Vec::new();
    share.extend_from_slice(&0x001du16.to_be_bytes());
    share.extend_from_slice(&32u16.to_be_bytes());
    share.extend_from_slice(key_share);
    push_ext(&mut extensions, 0x0033, &share);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    handshake_message(2, &body)
}

struct ClientHello {
    random: [u8; 32],
    session: [u8; 32],
    key_share: [u8; 32],
}

fn parse_client_hello(payload: &[u8]) -> io::Result<ClientHello> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "bad ClientHello");
    if payload.len() < 4 || payload[0] != 1 {
        return Err(bad());
    }
    let len = ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
    if payload.len() != 4 + len {
        return Err(bad());
    }
    let body = &payload[4..];
    if body.len() < 67 {
        return Err(bad());
    }
    let random: [u8; 32] = body[2..34].try_into().unwrap();
    if body[34] != 32 {
        return Err(bad());
    }
    let session: [u8; 32] = body[35..67].try_into().unwrap();
    let mut pos = 67;
    if body.len() < pos + 2 {
        return Err(bad());
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if body.len() <= pos {
        return Err(bad());
    }
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if body.len() < pos + 2 {
        return Err(bad());
    }
    let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if body.len() != pos + ext_len {
        return Err(bad());
    }
    let mut key_share = None;
    let end = body.len();
    while pos < end {
        if end - pos < 4 {
            return Err(bad());
        }
        let kind = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > end {
            return Err(bad());
        }
        if kind == 0x0033 && elen == 38 {
            let data = &body[pos..pos + elen];
            if u16::from_be_bytes([data[0], data[1]]) != 36
                || u16::from_be_bytes([data[2], data[3]]) != 0x001d
                || u16::from_be_bytes([data[4], data[5]]) != 32
            {
                return Err(bad());
            }
            key_share = Some(data[6..38].try_into().unwrap());
        }
        pos += elen;
    }
    Ok(ClientHello {
        random,
        session,
        key_share: key_share.ok_or_else(bad)?,
    })
}

async fn read_raw(tcp: &mut TcpStream) -> io::Result<Option<([u8; 5], Vec<u8>)>> {
    let mut header = [0u8; 5];
    match tcp.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > 17_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "record too large",
        ));
    }
    let mut payload = vec![0u8; len];
    tcp.read_exact(&mut payload).await?;
    Ok(Some((header, payload)))
}

fn parse_vless_header(data: &[u8]) -> io::Result<Option<(usize, Vec<u8>)>> {
    if data.len() < 18 {
        return Ok(None);
    }
    let addons_len = data[17] as usize;
    let pos = 18 + addons_len;
    if data.len() < pos + 4 {
        return Ok(None);
    }
    let addons = data[18..pos].to_vec();
    let kind = data[pos + 3];
    let mut cursor = pos + 4;
    let addr_len = match kind {
        1 => 4,
        4 => 16,
        2 => {
            if data.len() < cursor + 1 {
                return Ok(None);
            }
            let len = data[cursor] as usize;
            if data.len() < cursor + 1 + len {
                return Ok(None);
            }
            1 + len
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad VLESS address type",
            ));
        }
    };
    cursor += addr_len;
    if data.len() < cursor {
        return Ok(None);
    }
    Ok(Some((cursor, addons)))
}

struct ServerControl {
    private: agreement::EphemeralPrivateKey,
    short_id: [u8; 8],
    suite: Suite,
    tamper_cert: bool,
    expected_flow: Option<String>,
}

async fn spawn_reality_server(
    suite: Suite,
    short_id: [u8; 8],
    tamper_cert: bool,
    expected_flow: Option<&str>,
) -> (SocketAddr, String) {
    let rng = SystemRandom::new();
    let private = agreement::EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
    let public: [u8; 32] = private
        .compute_public_key()
        .unwrap()
        .as_ref()
        .try_into()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pbk = base64_encode(&public, false, true);
    let control = ServerControl {
        private,
        short_id,
        suite,
        tamper_cert,
        expected_flow: expected_flow.map(str::to_owned),
    };
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = reality_handle(tcp, control).await;
        }
    });
    (addr, pbk)
}

async fn reality_handle(mut tcp: TcpStream, control: ServerControl) -> io::Result<()> {
    let Some((header, payload)) = read_raw(&mut tcp).await? else {
        return Ok(());
    };
    if header[0] != 0x16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected CH"));
    }
    let ch = parse_client_hello(&payload)?;

    let shared = agreement::agree_ephemeral(
        control.private,
        &agreement::UnparsedPublicKey::new(&X25519, ch.key_share),
        |secret| secret.to_vec(),
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reality key agreement failed"))?;
    let prk = hkdf_extract(&SHA256, &ch.random[..20], &shared);
    let auth_key = hkdf_expand(&SHA256, &prk, b"REALITY", 32);

    let mut aad = payload.clone();
    aad[39..71].fill(0);
    let auth_cipher = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &auth_key).unwrap());
    let nonce: [u8; 12] = ch.random[20..32].try_into().unwrap();
    let mut session_buf = ch.session.to_vec();
    let plain = auth_cipher
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad[..]),
            &mut session_buf,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reality auth failed"))?;
    if plain.len() != 16 || plain[..4] != [1, 8, 24, 0] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad auth block"));
    }
    if plain[8..16] != control.short_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short id mismatch",
        ));
    }

    let rng = SystemRandom::new();
    let ephemeral = agreement::EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
    let ephemeral_public: [u8; 32] = ephemeral
        .compute_public_key()
        .unwrap()
        .as_ref()
        .try_into()
        .unwrap();
    let ecdhe = agreement::agree_ephemeral(
        ephemeral,
        &agreement::UnparsedPublicKey::new(&X25519, ch.key_share),
        |secret| secret.to_vec(),
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ecdhe failed"))?;

    let suite = control.suite;
    let hash = suite.hash();
    let hash_len = if std::ptr::eq(hash, &SHA384) { 48 } else { 32 };
    let server_hello = build_server_hello(suite, &ch.session, &ephemeral_public);
    let mut transcript = payload.clone();
    transcript.extend_from_slice(&server_hello);

    let zeros = vec![0u8; hash_len];
    let early_secret = hkdf_extract(hash, &zeros, &zeros);
    let derived_early = derive_secret(hash, &early_secret, b"derived", &[]);
    let handshake_secret = hkdf_extract(hash, &derived_early, &ecdhe);
    let client_hs_secret = derive_secret(hash, &handshake_secret, b"c hs traffic", &transcript);
    let server_hs_secret = derive_secret(hash, &handshake_secret, b"s hs traffic", &transcript);

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let signing_key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let signer_public: [u8; 32] = signing_key.public_key().as_ref().try_into().unwrap();
    let mut cert_signature = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA512, &auth_key),
        &signer_public,
    )
    .as_ref()
    .to_vec();
    if control.tamper_cert {
        cert_signature[0] ^= 0xff;
    }
    let cert_der = build_certificate(&signer_public, &cert_signature.try_into().unwrap());
    let cert_message = build_certificate_message(&cert_der);
    let ee_message = vec![8u8, 0, 0, 0];

    transcript.extend_from_slice(&ee_message);
    transcript.extend_from_slice(&cert_message);
    let cert_hash = digest::digest(hash, &transcript);
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(cert_hash.as_ref());
    let signature = signing_key.sign(&signed);
    let mut cv_body = Vec::new();
    cv_body.extend_from_slice(&0x0807u16.to_be_bytes());
    cv_body.extend_from_slice(&(signature.as_ref().len() as u16).to_be_bytes());
    cv_body.extend_from_slice(signature.as_ref());
    let cv_message = handshake_message(15, &cv_body);
    transcript.extend_from_slice(&cv_message);

    let transcript_hash = digest::digest(hash, &transcript);
    let finished_key = expand_label(hash, &server_hs_secret, b"finished", b"", hash_len);
    let verify_data = hmac::sign(
        &hmac::Key::new(hmac_alg(hash), &finished_key),
        transcript_hash.as_ref(),
    );
    let finished_message = handshake_message(20, verify_data.as_ref());
    transcript.extend_from_slice(&finished_message);

    let derived_hs = derive_secret(hash, &handshake_secret, b"derived", &[]);
    let master_secret = hkdf_extract(hash, &derived_hs, &zeros);
    let server_app_secret = derive_secret(hash, &master_secret, b"s ap traffic", &transcript);
    let client_app_secret = derive_secret(hash, &master_secret, b"c ap traffic", &transcript);

    // Send ServerHello, CCS and the encrypted server flight.
    let mut out = Vec::new();
    out.extend_from_slice(&[0x16, 0x03, 0x03]);
    out.extend_from_slice(&(server_hello.len() as u16).to_be_bytes());
    out.extend_from_slice(&server_hello);
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    let mut flight = Vec::new();
    flight.extend_from_slice(&ee_message);
    flight.extend_from_slice(&cert_message);
    flight.extend_from_slice(&cv_message);
    flight.extend_from_slice(&finished_message);
    let mut server_hs_cipher = Cipher::new(suite, &server_hs_secret);
    out.extend_from_slice(&server_hs_cipher.seal(22, &flight));
    if control.tamper_cert {
        // Let the client observe the flight and reject it.
        tcp.write_all(&out).await?;
        tcp.flush().await?;
        return Ok(());
    }
    tcp.write_all(&out).await?;
    tcp.flush().await?;

    // Read client Finished.
    let mut client_hs_cipher = Cipher::new(suite, &client_hs_secret);
    let expected_client_hash = digest::digest(hash, &transcript);
    let client_finished_key = expand_label(hash, &client_hs_secret, b"finished", b"", hash_len);
    let expected_client_finished = hmac::sign(
        &hmac::Key::new(hmac_alg(hash), &client_finished_key),
        expected_client_hash.as_ref(),
    )
    .as_ref()
    .to_vec();
    let mut verified = false;
    while let Some((header, payload)) = read_raw(&mut tcp).await? {
        match header[0] {
            0x14 => continue,
            0x17 => {
                let (inner, content) = client_hs_cipher.open(&header, &payload)?;
                if inner == 22 {
                    if content.len() < 4 + expected_client_finished.len()
                        || content[0] != 20
                        || content[4..] != expected_client_finished[..]
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "bad client Finished",
                        ));
                    }
                    verified = true;
                    break;
                }
            }
            0x15 => return Ok(()),
            _ => {}
        }
    }
    if !verified {
        return Ok(());
    }

    // Application data: parse VLESS header, answer with [0, 0], echo payload.
    let mut client_app = Cipher::new(suite, &client_app_secret);
    let mut server_app = Cipher::new(suite, &server_app_secret);
    let mut stream_buf = Vec::new();
    let mut header_done = false;
    while let Some((header, payload)) = read_raw(&mut tcp).await? {
        let data = match header[0] {
            0x17 => match client_app.open(&header, &payload)? {
                (23, data) => data,
                (21, _) => break,
                _ => continue,
            },
            0x15 => break,
            0x14 => continue,
            _ => continue,
        };
        stream_buf.extend_from_slice(&data);
        if !header_done {
            match parse_vless_header(&stream_buf)? {
                None => continue,
                Some((used, addons)) => {
                    if let Some(flow) = &control.expected_flow {
                        let expected = {
                            let mut a = vec![0x0a, flow.len() as u8];
                            a.extend_from_slice(flow.as_bytes());
                            a
                        };
                        if addons != expected {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "flow addons mismatch",
                            ));
                        }
                    } else if !addons.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected addons",
                        ));
                    }
                    stream_buf.drain(..used);
                    let reply = server_app.seal(23, &[0, 0]);
                    tcp.write_all(&reply).await?;
                    tcp.flush().await?;
                    header_done = true;
                }
            }
        }
        if header_done && !stream_buf.is_empty() {
            for chunk in stream_buf.chunks(16 * 1024) {
                let record = server_app.seal(23, chunk);
                tcp.write_all(&record).await?;
            }
            tcp.flush().await?;
            stream_buf.clear();
        }
    }
    Ok(())
}

fn base64_encode(bytes: &[u8], url_safe: bool, pad: bool) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let table = if url_safe { URL } else { STD };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(table[((triple >> 18) & 0x3f) as usize] as char);
        out.push(table[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(table[((triple >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(table[(triple & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

#[tokio::test]
async fn reality_large_payload_flow_and_suites() {
    timeout(LIMIT, async {
        // TLS_AES_128_GCM_SHA256, no flow addons.
        let (server, pbk) =
            spawn_reality_server(Suite::Aes128Sha256, [1, 2, 3, 4, 0, 0, 0, 0], false, None).await;
        if let Some((_child, local)) = start(&[
            "vless",
            "--server",
            &server.to_string(),
            "--sni",
            "example.test",
            "--reality-pbk",
            &pbk,
            "--reality-sid",
            "01020304",
        ])
        .await
        {
            let stream = socks_open(local, "example.test", 443).await.unwrap();
            let (mut rd, mut wr) = tokio::io::split(stream);
            let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
            let expected = payload.clone();
            let writer = tokio::spawn(async move {
                wr.write_all(&payload).await.unwrap();
                wr.shutdown().await.unwrap();
            });
            let mut echoed = vec![0u8; expected.len()];
            rd.read_exact(&mut echoed).await.unwrap();
            writer.await.unwrap();
            assert_eq!(echoed, expected);
        }

        // TLS_AES_256_GCM_SHA384, URL-safe unpadded key, vision flow addons.
        let (server, pbk) = spawn_reality_server(
            Suite::Aes256Sha384,
            [0xa1, 0xb2, 0, 0, 0, 0, 0, 0],
            false,
            Some("xtls-rprx-vision"),
        )
        .await;
        let raw_key = {
            // Convert standard padded key to URL-safe unpadded.
            pbk.trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_")
        };
        if let Some((_child, local)) = start(&[
            "vless",
            "--server",
            &server.to_string(),
            "--sni",
            "example.test",
            "--reality-pbk",
            &raw_key,
            "--reality-sid",
            "a1b2",
            "--flow",
            "xtls-rprx-vision",
        ])
        .await
        {
            let mut stream = socks_open(local, "example.test", 80).await.unwrap();
            let body = vec![0x5au8; 40_000];
            stream.write_all(&body).await.unwrap();
            let mut echoed = vec![0u8; body.len()];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, body);
        }

        // TLS_CHACHA20_POLY1305_SHA256.
        let (server, pbk) =
            spawn_reality_server(Suite::Chacha20Sha256, [9, 9, 0, 0, 0, 0, 0, 0], false, None)
                .await;
        if let Some((_child, local)) = start(&[
            "vless",
            "--server",
            &server.to_string(),
            "--sni",
            "example.test",
            "--reality-pbk",
            &pbk,
            "--reality-sid",
            "0909",
        ])
        .await
        {
            let mut stream = socks_open(local, "example.test", 80).await.unwrap();
            stream.write_all(b"chacha").await.unwrap();
            let mut echoed = [0u8; 6];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"chacha");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reality_rejects_bad_key_short_id_and_certificate() {
    timeout(LIMIT, async {
        // Wrong public key: server cannot decrypt the REALITY auth block.
        let (server, _pbk) =
            spawn_reality_server(Suite::Aes128Sha256, [1, 0, 0, 0, 0, 0, 0, 0], false, None).await;
        let wrong_key = base64_encode(&[7u8; 32], false, true);
        if let Some((_child, local)) = start(&[
            "vless",
            "--server",
            &server.to_string(),
            "--sni",
            "example.test",
            "--reality-pbk",
            &wrong_key,
            "--reality-sid",
            "01",
        ])
        .await
        {
            expect_rejected(local, "example.test", 443).await;
        }

        // Wrong short id: server rejects after decrypting the auth block.
        let (server, pbk) =
            spawn_reality_server(Suite::Aes128Sha256, [1, 0, 0, 0, 0, 0, 0, 0], false, None).await;
        if let Some((_child, local)) = start(&[
            "vless",
            "--server",
            &server.to_string(),
            "--sni",
            "example.test",
            "--reality-pbk",
            &pbk,
            "--reality-sid",
            "02",
        ])
        .await
        {
            expect_rejected(local, "example.test", 443).await;
        }

        // Tampered temporary certificate: HMAC check must fail.
        let (server, pbk) =
            spawn_reality_server(Suite::Aes128Sha256, [1, 0, 0, 0, 0, 0, 0, 0], true, None).await;
        if let Some((_child, local)) = start(&[
            "vless",
            "--server",
            &server.to_string(),
            "--sni",
            "example.test",
            "--reality-pbk",
            &pbk,
            "--reality-sid",
            "01",
        ])
        .await
        {
            expect_rejected(local, "example.test", 443).await;
        }
    })
    .await
    .unwrap();
}

async fn run_output(
    args: &[&str],
    env_remove: Option<&str>,
    env: Option<(&str, &str)>,
) -> (i32, String) {
    let mut cmd = command();
    if let Some(key) = env_remove {
        cmd.env_remove(key);
    }
    if let Some((key, value)) = env {
        cmd.env(key, value);
    }
    let output = timeout(LIMIT, cmd.args(args).output())
        .await
        .unwrap()
        .unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[tokio::test]
async fn reality_cli_validation() {
    timeout(LIMIT, async {
        let base = [
            "vless",
            "--server",
            "127.0.0.1:443",
            "--sni",
            "example.test",
        ];
        let cases: Vec<Vec<&str>> = vec![
            {
                let mut a = base.to_vec();
                a.extend([
                    "--reality-pbk",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "--plain",
                ]);
                a
            },
            {
                let mut a = base.to_vec();
                a.extend([
                    "--reality-pbk",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "--ca",
                    "/nonexistent/ca.pem",
                ]);
                a
            },
            vec![
                "vless",
                "--server",
                "127.0.0.1:443",
                "--reality-pbk",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ],
            {
                let mut a = base.to_vec();
                a.extend(["--reality-pbk", "not-base64!!"]);
                a
            },
            {
                let mut a = base.to_vec();
                a.extend([
                    "--reality-pbk",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "--reality-sid",
                    "zz",
                ]);
                a
            },
            {
                let mut a = base.to_vec();
                a.extend([
                    "--reality-pbk",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "--reality-sid",
                    "abc",
                ]);
                a
            },
            {
                let mut a = base.to_vec();
                a.extend(["--reality-sid", "01"]);
                a
            },
            {
                let mut a = base.to_vec();
                a.extend(["--flow", "xtls-rprx-direct"]);
                a
            },
            {
                let mut a = base.to_vec();
                a.extend([
                    "--reality-pbk",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "--reality-sid",
                    "01",
                    "--ws-host",
                    "edge.test",
                ]);
                a
            },
            vec![
                "vless",
                "--server",
                "127.0.0.1:443",
                "--plain",
                "--flow",
                "xtls-rprx-vision",
            ],
            {
                let mut a = base.to_vec();
                a.extend([
                    "--reality-pbk",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "--flow",
                ]);
                a
            },
        ];
        for args in cases {
            let (code, stderr) = run_output(&args, None, None).await;
            assert_eq!(code, 2, "args {args:?} unexpectedly succeeded: {stderr}");
        }

        // --insecure is accepted for VLESS TLS and conflicts with --ca.
        let (code, stderr) = run_output(
            &[
                "vless",
                "--server",
                "127.0.0.1:443",
                "--sni",
                "localhost",
                "--insecure",
                "--ca",
                "/nonexistent/ca.pem",
            ],
            None,
            None,
        )
        .await;
        assert_eq!(code, 2);
        assert!(stderr.contains("insecure conflicts with --ca"), "{stderr}");
        let _started = start(&[
            "vless",
            "--server",
            "127.0.0.1:1",
            "--sni",
            "localhost",
            "--insecure",
        ])
        .await;
    })
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// Salamander obfuscation codec.
// ---------------------------------------------------------------------------

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn blake2b_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn blake2b_compress(h: &mut [u64; 8], block: &[u8; 128], counter: u128, last: bool) {
    let mut m = [0u64; 16];
    for (i, word) in m.iter_mut().enumerate() {
        *word = u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= counter as u64;
    v[13] ^= (counter >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for round in 0..12 {
        let s = &BLAKE2B_SIGMA[round % 10];
        blake2b_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2b_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2b_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2b_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2b_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2b_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2b_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2b_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0000 ^ 32;
    let mut counter = 0u128;
    let mut offset = 0usize;
    while offset + 128 < data.len() {
        let block: &[u8; 128] = data[offset..offset + 128].try_into().unwrap();
        counter += 128;
        blake2b_compress(&mut h, block, counter, false);
        offset += 128;
    }
    let mut block = [0u8; 128];
    let remainder = &data[offset..];
    block[..remainder.len()].copy_from_slice(remainder);
    counter += remainder.len() as u128;
    blake2b_compress(&mut h, &block, counter, true);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

fn salamander_key(psk: &[u8], salt: &[u8; 8]) -> [u8; 32] {
    let mut input = psk.to_vec();
    input.extend_from_slice(salt);
    blake2b_256(&input)
}

fn salamander_encode(psk: &[u8], salt: [u8; 8], payload: &[u8]) -> Vec<u8> {
    let key = salamander_key(psk, &salt);
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&salt);
    for (i, byte) in payload.iter().enumerate() {
        out.push(byte ^ key[i % 32]);
    }
    out
}

fn salamander_decode(psk: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 8 {
        return None;
    }
    let salt: [u8; 8] = packet[..8].try_into().unwrap();
    let key = salamander_key(psk, &salt);
    Some(
        packet[8..]
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ key[i % 32])
            .collect(),
    )
}

fn from_hex(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    (0..bytes.len() / 2)
        .map(|i| {
            let hi = (bytes[2 * i] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[2 * i + 1] as char).to_digit(16).unwrap() as u8;
            (hi << 4) | lo
        })
        .collect()
}

#[test]
fn salamander_standard_vector_and_roundtrip() {
    let psk = b"test-password";
    let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let key = salamander_key(psk, &salt);
    assert_eq!(
        key.to_vec(),
        from_hex("2e94fa5e627a1b83d94c0ce45697b1ee966b6a25eea0ccc6a7821a4a44971a9f")
    );
    let payload = b"the quick brown fox jumps over the lazy dog";
    let wire = salamander_encode(psk, salt, payload);
    assert_eq!(
        wire,
        from_hex(
            "01020304050607085afc9f7e130f72e0b26c6e9639e0dfcef004120584d5a1b6d4a2753c21e53aeb46f1da32030062a3bd236b"
        )
    );
    assert_eq!(salamander_decode(psk, &wire).unwrap(), payload);
    assert_ne!(
        salamander_decode(b"wrong-password", &wire).unwrap(),
        payload
    );
    assert!(salamander_decode(psk, &[1, 2, 3]).is_none());

    // Random-salt bidirectional roundtrip across sizes.
    let rng = SystemRandom::new();
    for size in [0usize, 1, 31, 32, 33, 1200, 16_384] {
        let data: Vec<u8> = (0..size).map(|i| (i % 253) as u8).collect();
        let mut salt = [0u8; 8];
        rng.fill(&mut salt).unwrap();
        let packet = salamander_encode(b"obfs-secret", salt, &data);
        assert_eq!(packet.len(), data.len() + 8);
        assert_eq!(&packet[..8], &salt);
        assert_eq!(
            salamander_decode(b"obfs-secret", &packet).unwrap(),
            data,
            "size {size}"
        );
        // The same salt yields the same packet (deterministic stream).
        assert_eq!(salamander_encode(b"obfs-secret", salt, &data), packet);
    }
}

#[tokio::test]
async fn hy2_obfs_and_insecure_cli_validation() {
    timeout(LIMIT, async {
        // The native factory rejects unsupported static options before
        // parsing obfuscation credentials or TLS flags.
        let expected_error = |static_error| {
            if cfg!(feature = "static-hy2") {
                static_error
            } else {
                "failed to start outbound: invalid arguments"
            }
        };
        // --insecure conflicts with --ca.
        let (code, stderr) = run_output(
            &[
                "hy2",
                "--server",
                "127.0.0.1:443",
                "--sni",
                "example.test",
                "--ca",
                "/nonexistent/ca.pem",
                "--insecure",
            ],
            None,
            None,
        )
        .await;
        assert_eq!(code, 2);
        assert!(
            stderr.contains(expected_error("insecure conflicts with --ca")),
            "{stderr}"
        );

        // Salamander password is only read from the environment.
        let (code, stderr) = run_output(
            &["hy2", "--server", "127.0.0.1:443", "--obfs", "salamander"],
            Some("RILL_HY2_OBFS_PASSWORD"),
            None,
        )
        .await;
        assert_eq!(code, 2);
        assert!(
            stderr.contains(expected_error("RILL_HY2_OBFS_PASSWORD")),
            "{stderr}"
        );

        // Too short (< 4 bytes) is rejected.
        let (code, stderr) = run_output(
            &["hy2", "--server", "127.0.0.1:443", "--obfs", "salamander"],
            None,
            Some(("RILL_HY2_OBFS_PASSWORD", "abc")),
        )
        .await;
        assert_eq!(code, 2);
        assert!(stderr.contains(expected_error("obfs")), "{stderr}");

        // Unknown obfuscation mode is rejected.
        let (code, _) = run_output(
            &["hy2", "--server", "127.0.0.1:443", "--obfs", "gecko"],
            None,
            None,
        )
        .await;
        assert_eq!(code, 2);

        // A password flag is never accepted on the command line.
        let (code, _) = run_output(
            &[
                "hy2",
                "--server",
                "127.0.0.1:443",
                "--obfs",
                "salamander",
                "--obfs-password",
                "secret",
            ],
            None,
            None,
        )
        .await;
        assert_eq!(code, 2);

        // Valid Salamander + insecure starts (HY2 connects lazily).
        let _started = start(&[
            "hy2",
            "--server",
            "127.0.0.1:1",
            "--sni",
            "example.test",
            "--insecure",
            "--obfs",
            "salamander",
            "--up-mbps",
            "50",
            "--down-mbps",
            "100",
        ])
        .await;
    })
    .await
    .unwrap();
}
