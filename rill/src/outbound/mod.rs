//! Outbound drivers and the typed node configuration that builds them.
mod direct;
mod erased;
pub(crate) mod grpc;
#[cfg(feature = "static-hy2")]
mod hy2;
pub mod model;
mod native;
mod native_hy2;
pub(crate) mod socks5;
pub(crate) mod ss;
pub(crate) mod trojan;
pub(crate) mod vless;
pub(crate) mod vmess;
pub mod wireguard;
use self::model::{NodeConfig, Tls};
pub use erased::{Outbound, Stream};
use std::{fs, path::PathBuf, sync::Arc};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
        pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    },
};

impl NodeConfig {
    /// Validate the node and construct its driver.
    pub fn build(self) -> Result<Outbound, &'static str> {
        self.validate()?;
        match self {
            Self::Direct {
                module_dir: Some(dir),
            } => native::build(&dir),
            #[cfg(feature = "static-direct")]
            Self::Direct { module_dir: None } => Ok(Outbound::new(direct::Direct)),
            #[cfg(not(feature = "static-direct"))]
            Self::Direct { module_dir: None } => Err("static Direct not compiled"),
            Self::Vless {
                server,
                uuid,
                tls,
                reality,
                flow,
                transport,
                module_dir,
            } => vless::build(
                server,
                tls,
                uuid.into_inner(),
                transport,
                reality,
                flow,
                module_dir,
            ),
            Self::Hysteria2 {
                server,
                auth,
                tls,
                obfs,
                up_mbps,
                down_mbps,
                module_dir: Some(dir),
            } => {
                if obfs.is_some() || tls.insecure {
                    return Err("HY2 module does not support obfuscation or insecure TLS");
                }
                native_hy2::build(server, tls, auth, up_mbps, down_mbps, &dir)
            }
            #[cfg(feature = "static-hy2")]
            Self::Hysteria2 {
                server,
                auth,
                tls,
                obfs,
                up_mbps,
                down_mbps,
                module_dir: None,
            } => hy2::build(
                server,
                tls,
                auth.into_inner(),
                up_mbps,
                down_mbps,
                obfs.map(model::Secret::into_inner),
            ),
            #[cfg(not(feature = "static-hy2"))]
            Self::Hysteria2 {
                module_dir: None, ..
            } => Err("static HY2 not compiled"),
            Self::Shadowsocks {
                server,
                cipher,
                password,
                module_dir,
            } => ss::build(server, cipher, password, module_dir),
            Self::Trojan {
                server,
                password,
                tls,
                transport,
            } => trojan::build(server, tls, password.into_inner(), transport),
            Self::Vmess {
                server,
                uuid,
                cipher,
                tls,
                transport,
            } => vmess::build(server, tls, uuid.into_inner(), cipher, transport),
            Self::Wireguard { server, options } => wireguard::build(server, &options),
            Self::Socks5 { server } => socks5::build(server),
        }
    }

    /// Drivers linked into the test binary even when the build leaves them to
    /// modules, so pool and flow tests run under every feature set.
    #[cfg(test)]
    pub(crate) fn build_in_process(self) -> Result<Outbound, &'static str> {
        self.validate()?;
        match self {
            Self::Direct { .. } => Ok(Outbound::new(direct::Direct)),
            Self::Vless {
                server, uuid, tls, ..
            } => vless::build_in_process(server, tls, uuid.into_inner()),
            other => other.build(),
        }
    }
}

pub(crate) fn trust(ca: Option<PathBuf>) -> Result<(RootCertStore, String), &'static str> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut ca_pem = String::new();
    if let Some(path) = ca {
        let bad = "invalid CA file";
        ca_pem = fs::read_to_string(path).map_err(|_| bad)?;
        let mut certs = CertificateDer::pem_slice_iter(ca_pem.as_bytes()).peekable();
        if certs.peek().is_none() {
            return Err(bad);
        }
        for cert in certs {
            roots.add(cert.map_err(|_| bad)?).map_err(|_| bad)?;
        }
    }
    Ok((roots, ca_pem))
}

/// Shared TLS client setup for protocols with a `Tls` section. The default
/// path keeps full WebPKI/CA verification; `--insecure` only skips certificate
/// verification when explicitly requested.
#[allow(dead_code)]
pub(crate) fn tls_client(
    tls: &Tls,
    host: &str,
) -> Result<(TlsConnector, ServerName<'static>), &'static str> {
    tls_client_alpn(tls, host, &[])
}

pub(crate) fn tls_client_alpn(
    tls: &Tls,
    host: &str,
    alpn: &[&[u8]],
) -> Result<(TlsConnector, ServerName<'static>), &'static str> {
    if tls.insecure && tls.ca.is_some() {
        return Err("insecure conflicts with --ca");
    }
    let name = tls.sni.clone().unwrap_or_else(|| host.to_string());
    let peer = ServerName::try_from(name).map_err(|_| "invalid server name")?;
    #[allow(deprecated)]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    #[allow(deprecated)]
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.3");
    let mut config = if tls.insecure {
        let verifier = Arc::new(NoCertificateVerification {
            algorithms: provider.signature_verification_algorithms,
        });
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let (roots, _) = trust(tls.ca.clone())?;
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    if !alpn.is_empty() {
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    }
    Ok((TlsConnector::from(Arc::new(config)), peer))
}

#[derive(Debug)]
struct NoCertificateVerification {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The checked forms of a node's transport; at most one is present.
type Endpoints<W> = (Option<W>, Option<grpc::GrpcEndpoint>);

fn endpoints<W>(
    transport: Option<model::Transport>,
    ws: impl FnOnce(&str, &str) -> Result<W, &'static str>,
) -> Result<Endpoints<W>, &'static str> {
    Ok(match transport {
        None => (None, None),
        Some(model::Transport::Ws { host, path }) => (Some(ws(&host, path.expose())?), None),
        Some(model::Transport::Grpc { service, authority }) => {
            (None, Some(grpc::GrpcEndpoint::new(&service, authority)?))
        }
    })
}

/// Shared WebSocket transport used by Trojan (WSS) and VMess (WS/WSS).
pub(crate) mod ws {
    use futures_util::{Sink, Stream};
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll, ready},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_tungstenite::{
        WebSocketStream, client_async,
        tungstenite::{
            Bytes, Error, Message,
            http::{Uri, uri::Authority},
        },
    };

    /// Check a WebSocket host and path and join them into a `wss` address.
    pub(crate) fn endpoint(host: &str, path: &str) -> Result<Uri, &'static str> {
        let invalid = "invalid WSS options";
        let authority: Authority = host.parse().map_err(|_| invalid)?;
        let name = authority.host();
        let valid_name = if name.starts_with('[') {
            name.strip_prefix('[')
                .and_then(|n| n.strip_suffix(']'))
                .is_some_and(|n| n.parse::<std::net::Ipv6Addr>().is_ok())
        } else {
            ServerName::try_from(name).is_ok()
        };
        if !valid_name
            || host.contains('@')
            || (host != name && !matches!(authority.port_u16(), Some(1..)))
        {
            return Err("invalid WSS host");
        }
        if !path.starts_with('/')
            || path.bytes().enumerate().any(|(i, b)| match b {
                b'%' => !path
                    .as_bytes()
                    .get(i + 1..i + 3)
                    .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit)),
                _ => !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&b),
            })
        {
            return Err("invalid WSS path");
        }
        Uri::builder()
            .scheme("wss")
            .authority(authority)
            .path_and_query(path)
            .build()
            .map_err(|_| invalid)
    }

    #[derive(Clone)]
    pub(crate) struct WsEndpoint {
        authority: Authority,
        path: String,
    }

    impl WsEndpoint {
        pub(crate) fn new(host: &str, path: &str) -> Result<Self, &'static str> {
            let uri = endpoint(host, path)?;
            Ok(Self {
                authority: uri.authority().ok_or("invalid WSS options")?.clone(),
                path: path.to_owned(),
            })
        }

        pub(crate) async fn upgrade<S: AsyncRead + AsyncWrite + Unpin>(
            self,
            stream: S,
            secure: bool,
        ) -> io::Result<Binary<S>> {
            let uri = Uri::builder()
                .scheme(if secure { "wss" } else { "ws" })
                .authority(self.authority)
                .path_and_query(self.path)
                .build()
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            let (socket, _) = client_async(uri, stream).await.map_err(ws_error)?;
            Ok(Binary::new(socket))
        }
    }

    fn ws_error(error: Error) -> io::Error {
        match error {
            Error::Io(e) => e,
            Error::AlreadyClosed | Error::ConnectionClosed => io::ErrorKind::BrokenPipe.into(),
            _ => io::ErrorKind::InvalidData.into(),
        }
    }

    pub(crate) struct Binary<S> {
        socket: WebSocketStream<S>,
        remaining: Bytes,
        closed: bool,
        control: bool,
        pending_write: bool,
    }

    impl<S> Binary<S> {
        fn new(socket: WebSocketStream<S>) -> Self {
            Self {
                socket,
                remaining: Bytes::new(),
                closed: false,
                control: false,
                pending_write: false,
            }
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Binary<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            dst: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if dst.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            while self.remaining.is_empty() {
                if self.control {
                    ready!(self.as_mut().poll_flush(cx))?;
                }
                if self.closed {
                    return Poll::Ready(Ok(()));
                }
                let Some(msg) = ready!(Pin::new(&mut self.socket).poll_next(cx)) else {
                    self.closed = true;
                    return Poll::Ready(Ok(()));
                };
                match msg.map_err(ws_error)? {
                    Message::Binary(data) => self.remaining = data,
                    Message::Ping(_) => self.control = true,
                    Message::Pong(_) => (),
                    Message::Close(_) => {
                        self.closed = true;
                        self.control = true;
                    }
                    _ => return Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
                }
            }
            let n = dst.remaining().min(self.remaining.len());
            dst.put_slice(&self.remaining.split_to(n));
            Poll::Ready(Ok(()))
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Binary<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if data.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if self.closed {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if self.pending_write {
                ready!(self.as_mut().poll_flush(cx))?;
            }
            let mut socket = Pin::new(&mut self.socket);
            ready!(socket.as_mut().poll_ready(cx)).map_err(ws_error)?;
            let n = data.len().min(16 * 1024);
            socket
                .as_mut()
                .start_send(Message::Binary(Bytes::copy_from_slice(&data[..n])))
                .map_err(ws_error)?;
            self.pending_write = true;
            if let Poll::Ready(result) = self.as_mut().poll_flush(cx) {
                result?;
            }
            Poll::Ready(Ok(n))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(Pin::new(&mut self.socket).poll_flush(cx)).map_err(ws_error)?;
            self.pending_write = false;
            self.control = false;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.closed {
                return self.poll_flush(cx);
            }
            Pin::new(&mut self.socket).poll_close(cx).map_err(ws_error)
        }
    }
}
