//! Shadowsocks AEAD driver over the generic ABI v3 stream-protocol module.
//! Both the statically linked rlib and the signed dynamic module share the
//! exact same descriptor/vtable validation and state-machine implementation.
use super::{Outbound, Parameters};
use crate::{
    dispatch::Driver,
    socks::{Host, Target},
    udp::{self, Association, BUFFER, IDLE},
};
use std::{
    io,
    net::IpAddr,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpStream, UdpSocket, lookup_host},
    time::{sleep, timeout},
};

const READ_CHUNK: usize = 16 * 1024;
const READ_OVERHEAD: usize = 0x4000 + 256;
const MAX_WRITE_PLAIN: usize = 0x3FFF;
const WRITE_OVERHEAD: usize = 4096;

fn credential(key: &str) -> Option<String> {
    super::CREDENTIALS
        .try_with(|values| values.borrow_mut().remove(key))
        .unwrap_or_else(|_| std::env::var(key).ok())
}

fn invalid() -> &'static str {
    "invalid arguments"
}

fn validate_cipher(cipher: &str) -> Result<(), &'static str> {
    match cipher {
        "aes-256-gcm" | "aes-128-gcm" | "chacha20-poly1305" => Ok(()),
        _ => Err("invalid ss cipher"),
    }
}

fn check_option_boundaries(p: &Parameters) -> Result<(), &'static str> {
    let args = p.args.clone().finish();
    for pair in args.windows(2) {
        if matches!(
            pair[0].to_str(),
            Some("--module-dir" | "--server" | "--cipher")
        ) && pair[1].as_encoded_bytes().starts_with(b"--")
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn parse_options(p: &mut Parameters) -> Result<(String, String, String), &'static str> {
    check_option_boundaries(p)?;
    let server = p.server()?;
    let cipher: String = p.args.value_from_str("--cipher").map_err(|_| invalid())?;
    validate_cipher(&cipher)?;
    let password = credential("RILL_SS_PASSWORD")
        .filter(|value| !value.is_empty())
        .ok_or("missing or invalid RILL_SS_PASSWORD")?;
    let server = if server.host.contains(':') {
        format!("[{}]:{}", server.host, server.port)
    } else {
        format!("{}:{}", server.host, server.port)
    };
    Ok((server, cipher, password))
}

fn build_with(
    server: String,
    cipher: String,
    password: String,
    module: Result<rill_loader::StreamProtocolModule, &'static str>,
) -> Result<Outbound, &'static str> {
    let module = module?;
    let config = serde_json::to_vec(&serde_json::json!({
        "cipher": cipher,
        "password": password,
    }))
    .map_err(|_| "invalid ss configuration")?;
    let config = module
        .create_config(&config)
        .map_err(|_| "invalid ss configuration")?;
    Ok(Outbound::new(Ss {
        server,
        config: Arc::new(config),
    }))
}

#[cfg(feature = "static-ss")]
fn static_module() -> Result<rill_loader::StreamProtocolModule, &'static str> {
    // SAFETY: the statically linked module is the same build and returns an
    // immutable descriptor for the lifetime of the process.
    let descriptor = unsafe { &*ss::rill_module_v3() };
    rill_loader::StreamProtocolModule::from_descriptor("ss", descriptor)
        .map_err(|_| "cannot load ss module")
}

#[cfg(feature = "static-ss")]
pub(super) fn factory(p: &mut Parameters) -> Result<Outbound, &'static str> {
    let (server, cipher, password) = parse_options(p)?;
    build_with(server, cipher, password, static_module())
}

pub(super) fn native_factory(p: &mut Parameters) -> Result<Outbound, &'static str> {
    let (server, cipher, password) = parse_options(p)?;
    let rest = std::mem::replace(&mut p.args, pico_args::Arguments::from_vec(Vec::new())).finish();
    let [flag, dir] = rest.as_slice() else {
        return Err(invalid());
    };
    if flag != "--module-dir" || dir.is_empty() || dir.as_encoded_bytes().starts_with(b"--") {
        return Err(invalid());
    }
    let module = rill_loader::load_stream_protocol("ss", Path::new(dir))
        .map_err(|_| "cannot load ss module");
    build_with(server, cipher, password, module)
}

fn target_parts(target: &Target) -> io::Result<(u8, Vec<u8>)> {
    Ok(match &target.host {
        Host::Ip(IpAddr::V4(ip)) => (rill_sdk::ADDR_IPV4, ip.octets().to_vec()),
        Host::Ip(IpAddr::V6(ip)) => (rill_sdk::ADDR_IPV6, ip.octets().to_vec()),
        Host::Domain(name) => {
            if name.is_empty() || name.len() > 255 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            (rill_sdk::ADDR_DOMAIN, name.as_bytes().to_vec())
        }
    })
}

fn host_from_parts(kind: u8, address: &[u8]) -> io::Result<Host> {
    match kind {
        rill_sdk::ADDR_IPV4 => {
            let bytes: [u8; 4] = address
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ss IPv4"))?;
            Ok(Host::Ip(IpAddr::V4(bytes.into())))
        }
        rill_sdk::ADDR_IPV6 => {
            let bytes: [u8; 16] = address
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ss IPv6"))?;
            Ok(Host::Ip(IpAddr::V6(bytes.into())))
        }
        rill_sdk::ADDR_DOMAIN => {
            if address.is_empty()
                || address.len() > 255
                || address.iter().any(|b| b.is_ascii_control())
            {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad ss domain"));
            }
            let name = std::str::from_utf8(address)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ss domain"))?;
            Ok(Host::Domain(name.to_owned()))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad ss address kind",
        )),
    }
}

struct Ss {
    server: String,
    config: Arc<rill_loader::StreamProtocolConfig>,
}

impl Ss {
    async fn open_udp(&self, mut relay: Association, deadline: Duration) -> io::Result<()> {
        let server = timeout(deadline, async {
            lookup_host(&self.server)
                .await?
                .next()
                .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))
        })
        .await??;
        let bind = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let upstream = UdpSocket::bind(bind).await?;
        upstream.connect(server).await?;
        let mut local_buf = vec![0u8; BUFFER];
        let mut remote_buf = vec![0u8; BUFFER];
        loop {
            tokio::select! {
                _ = sleep(IDLE) => return Ok(()),
                packet = relay.recv(&mut local_buf) => {
                    let (dst, n) = packet?;
                    let data = &local_buf[..n];
                    let Ok((kind, address)) = target_parts(&dst) else { continue };
                    let Ok(sealed) = self.config.seal_udp(kind, &address, dst.port, data) else { continue };
                    let _ = upstream.send(&sealed).await;
                }
                packet = upstream.recv(&mut remote_buf) => {
                    let n = packet?;
                    let Ok(decoded) = self.config.open_udp(&remote_buf[..n]) else { continue };
                    let Ok(host) = host_from_parts(decoded.kind, &decoded.address) else { continue };
                    let src = Target { host, port: decoded.port };
                    relay.respond(&src, &decoded.payload).await;
                }
            }
        }
    }
}

impl Driver for Ss {
    type Connection = SsStream;

    async fn open(&self, target: &Target) -> io::Result<SsStream> {
        let (kind, address) = target_parts(target)?;
        let stream = TcpStream::connect(&self.server).await?;
        let _ = stream.set_nodelay(true);
        let session = self.config.create_session(kind, &address, target.port)?;
        Ok(SsStream::new(stream, session))
    }

    async fn relay(&self, local: TcpStream, remote: SsStream) -> io::Result<()> {
        rill_relay::relay(local, remote).await
    }

    fn relay_stream<L: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        local: L,
        remote: SsStream,
    ) -> impl Future<Output = io::Result<()>> + Send {
        rill_relay::relay(local, remote)
    }

    async fn udp_flow(&self, flow: udp::Flow, deadline: Duration) -> io::Result<()> {
        self.open_udp(Association::Routed(flow), deadline).await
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
            |relay, client| self.open_udp(Association::Socks(relay, client), deadline),
            deadline,
        )
        .await
    }
}

struct SsStream {
    stream: TcpStream,
    session: rill_loader::StreamProtocolSession,
    read_scratch: Vec<u8>,
    cipher_pending: usize,
    read_out: Vec<u8>,
    decrypted_start: usize,
    decrypted_end: usize,
    eof: bool,
    write_cipher: Vec<u8>,
    write_pos: usize,
    write_accepted: usize,
}

impl SsStream {
    fn new(stream: TcpStream, session: rill_loader::StreamProtocolSession) -> Self {
        Self {
            stream,
            session,
            read_scratch: vec![0u8; READ_CHUNK],
            cipher_pending: 0,
            read_out: vec![0u8; READ_CHUNK + READ_OVERHEAD],
            decrypted_start: 0,
            decrypted_end: 0,
            eof: false,
            write_cipher: Vec::new(),
            write_pos: 0,
            write_accepted: 0,
        }
    }

    /// Flush buffered ciphertext to the underlying TCP socket.
    fn flush_pending_cipher(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_cipher.len() {
            let stream = &mut self.stream;
            let pending = &self.write_cipher[self.write_pos..];
            match Pin::new(stream).poll_write(cx, pending) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                    if self.write_pos >= self.write_cipher.len() {
                        self.write_cipher.clear();
                        self.write_pos = 0;
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if this.decrypted_start < this.decrypted_end {
                let take = (this.decrypted_end - this.decrypted_start).min(buf.remaining());
                buf.put_slice(&this.read_out[this.decrypted_start..this.decrypted_start + take]);
                this.decrypted_start += take;
                if this.decrypted_start == this.decrypted_end {
                    this.decrypted_start = 0;
                    this.decrypted_end = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.cipher_pending == 0 {
                let read = {
                    let mut rbuf = ReadBuf::new(&mut this.read_scratch);
                    match Pin::new(&mut this.stream).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => rbuf.filled().len(),
                    }
                };
                if read == 0 {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                this.cipher_pending = read;
            }
            let pending = this.cipher_pending;
            let decrypted = {
                let session = &mut this.session;
                let scratch = &this.read_scratch[..pending];
                let out = &mut this.read_out[..];
                match session.open_into(scratch, out) {
                    Ok((consumed, written)) => (consumed, written),
                    Err(error) => {
                        this.cipher_pending = 0;
                        return Poll::Ready(Err(error));
                    }
                }
            };
            let (consumed, written) = decrypted;
            if consumed == 0 && written == 0 {
                this.cipher_pending = 0;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss module made no progress",
                )));
            }
            if consumed < pending {
                this.read_scratch.copy_within(consumed..pending, 0);
            }
            this.cipher_pending = pending - consumed;
            if written > 0 {
                this.decrypted_start = 0;
                this.decrypted_end = written;
            }
        }
    }
}

impl AsyncWrite for SsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.write_accepted > 0 {
            match this.flush_pending_cipher(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    this.write_cipher.clear();
                    this.write_pos = 0;
                    this.write_accepted = 0;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(())) => {}
            }
            let accepted = this.write_accepted;
            this.write_accepted = 0;
            return Poll::Ready(Ok(accepted));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_WRITE_PLAIN);
        let capacity = take + WRITE_OVERHEAD;
        this.write_cipher.clear();
        this.write_cipher.resize(capacity, 0);
        let sealed = this
            .session
            .seal_into(&buf[..take], &mut this.write_cipher[..capacity]);
        let written = match sealed {
            Ok(written) if written > 0 => written,
            Ok(_) => {
                this.write_cipher.clear();
                return Poll::Ready(Err(io::Error::other("empty ss frame")));
            }
            Err(error) => {
                this.write_cipher.clear();
                return Poll::Ready(Err(error));
            }
        };
        this.write_cipher.truncate(written);
        this.write_pos = 0;
        this.write_accepted = take;
        match this.flush_pending_cipher(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => {
                this.write_cipher.clear();
                this.write_pos = 0;
                this.write_accepted = 0;
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) => {
                this.write_accepted = 0;
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.flush_pending_cipher(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.flush_pending_cipher(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        this.write_accepted = 0;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}
