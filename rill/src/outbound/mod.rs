//! Startup-time protocol selection and typed model compatibility.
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
use self::model::{BuiltinProtocol, Node, Proxy, Route, Server, Tls};
pub use erased::{Outbound, Stream};
use std::{collections::HashMap, fs, path::PathBuf, sync::Arc, time::Duration};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
        pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    },
};

/// Validate and construct a built-in driver without using the CLI.
pub fn build_outbound(node: Node) -> Result<Outbound, &'static str> {
    build_node(node, None, None)
}

fn build_node(
    node: Node,
    ws: Option<vless::WsEndpoint>,
    grpc: Option<grpc::GrpcEndpoint>,
) -> Result<Outbound, &'static str> {
    node.validate()?;
    let Route::Remote { server, tls, proxy } = node.route else {
        #[cfg(feature = "static-direct")]
        return Ok(Outbound::new(direct::Direct));
        #[cfg(not(feature = "static-direct"))]
        return Err("static Direct not compiled");
    };
    match proxy {
        Proxy::Vless {
            uuid,
            reality,
            flow,
        } => vless::build(server, tls, uuid.into_inner(), ws, grpc, reality, flow),
        #[cfg(not(feature = "static-hy2"))]
        Proxy::Hy2 { .. } => Err("static HY2 not compiled"),
        #[cfg(feature = "static-hy2")]
        Proxy::Hy2 {
            auth,
            up_mbps,
            down_mbps,
        } => hy2::build(
            server,
            tls.ok_or("HY2 requires TLS")?,
            auth.into_inner(),
            up_mbps,
            down_mbps,
            None,
        ),
        Proxy::Trojan { password } => trojan::build(
            server,
            tls.ok_or("Trojan requires TLS")?,
            password.into_inner(),
            None,
            grpc,
        ),
        Proxy::Vmess { uuid, cipher } => {
            vmess::build(server, tls, uuid.into_inner(), cipher, None, grpc)
        }
        Proxy::Socks5 => socks5::build(server),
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

/// Common fields are validated before calling a factory. Consume protocol
/// options from args; the registry rejects any unconsumed arguments.
pub struct Parameters {
    pub name: String,
    pub timeout: Duration,
    pub args: pico_args::Arguments,
}

tokio::task_local! {
    static CREDENTIALS: std::cell::RefCell<HashMap<String, String>>;
}

fn credential(key: &str) -> Option<String> {
    CREDENTIALS
        .try_with(|values| values.borrow_mut().remove(key))
        .unwrap_or_else(|_| std::env::var(key).ok())
}

impl Parameters {
    pub fn server(&mut self) -> Result<Server, &'static str> {
        self.args
            .value_from_str("--server")
            .map_err(|_| "invalid arguments")
    }
    pub fn tls(&mut self) -> Result<Tls, &'static str> {
        if self.args.clone().finish().windows(2).any(|pair| {
            matches!(pair[0].to_str(), Some("--ca" | "--sni"))
                && pair[1].to_str().is_some_and(|s| s.starts_with("--"))
        }) {
            return Err("invalid arguments");
        }
        let insecure = self.args.contains("--insecure");
        let sni = self
            .args
            .opt_value_from_str("--sni")
            .map_err(|_| "invalid arguments")?;
        let ca = self
            .args
            .opt_value_from_str("--ca")
            .map_err(|_| "invalid arguments")?;
        if insecure && ca.is_some() {
            return Err("insecure conflicts with --ca");
        }
        Ok(Tls { sni, ca, insecure })
    }
    #[allow(dead_code)]
    pub(crate) fn remote(
        &self,
        server: Server,
        tls: Option<Tls>,
        proxy: Proxy,
    ) -> Result<Outbound, &'static str> {
        build_outbound(self.remote_node(server, tls, proxy))
    }
    fn remote_node(&self, server: Server, tls: Option<Tls>, proxy: Proxy) -> Node {
        Node {
            name: self.name.clone(),
            timeout: self.timeout,
            route: Route::Remote { server, tls, proxy },
        }
    }
}

pub type Factory = fn(&mut Parameters) -> Result<Outbound, &'static str>;

/// Local to startup, with no global state or lookup on the traffic path.
#[derive(Default)]
pub struct Registry {
    entries: HashMap<&'static str, (&'static str, Factory)>,
}
impl Registry {
    pub fn builtins() -> Self {
        let mut registry = Self::default();
        registry
            .register("wireguard", &[], wireguard::factory)
            .expect("WireGuard");
        registry
            .register("native-direct", &[], native::factory)
            .expect("native Direct name");
        registry
            .register("native-vless", &[], vless::native_factory)
            .expect("VLESS module");
        registry
            .register("native-hy2", &[], native_hy2::factory)
            .expect("HY2 module");
        registry
            .register("native-ss", &[], ss::native_factory)
            .expect("SS module");
        #[cfg(feature = "static-ss")]
        registry
            .register("ss", &["shadowsocks"], ss::factory)
            .expect("SS module");
        #[cfg(not(feature = "static-ss"))]
        registry
            .register("ss", &["shadowsocks"], ss::native_factory)
            .expect("SS module");
        let factories: &[(BuiltinProtocol, Factory)] = &[
            #[cfg(feature = "static-direct")]
            (BuiltinProtocol::Direct, |_| {
                Ok(Outbound::new(direct::Direct))
            }),
            #[cfg(feature = "static-vless")]
            (BuiltinProtocol::Vless, vless::factory),
            #[cfg(not(feature = "static-vless"))]
            (BuiltinProtocol::Vless, vless::native_factory),
            #[cfg(feature = "static-hy2")]
            (BuiltinProtocol::Hy2, hy2::factory),
            #[cfg(not(feature = "static-hy2"))]
            (BuiltinProtocol::Hy2, native_hy2::factory),
            (BuiltinProtocol::Trojan, trojan::factory),
            (BuiltinProtocol::Vmess, vmess::factory),
            (BuiltinProtocol::Socks5, socks5::factory),
        ];
        for &(mode, factory) in factories {
            registry
                .register(mode.as_str(), mode.aliases(), factory)
                .expect("unique built-in names");
        }
        registry
    }

    // Only pool fixtures opt into in-process drivers. Keep builtins() and
    // typed construction feature-accurate even in unit tests.
    #[cfg(test)]
    pub(crate) fn for_pool_tests() -> Self {
        let mut registry = Self::default();
        registry
            .register("direct", &[], |_| Ok(Outbound::new(direct::Direct)))
            .unwrap();
        #[cfg(feature = "static-vless")]
        let vless = vless::factory;
        #[cfg(not(feature = "static-vless"))]
        let vless = vless::test_factory;
        registry.register("vless", &[], vless).unwrap();
        registry
    }

    /// Reject the whole registration on any invalid or conflicting spelling.
    pub fn register(
        &mut self,
        name: &'static str,
        aliases: &[&'static str],
        factory: Factory,
    ) -> Result<(), &'static str> {
        let keys = std::iter::once(name).chain(aliases.iter().copied());
        let mut seen = std::collections::HashSet::new();
        for key in keys {
            if !model::valid_protocol_name(key)
                || self.entries.contains_key(key)
                || !seen.insert(key)
            {
                return Err("invalid or duplicate protocol name");
            }
        }
        for key in seen {
            self.entries.insert(key, (name, factory));
        }
        Ok(())
    }

    /// Isolate a synchronous factory call, including on error or unwind.
    /// Missing credentials never fall through to the primary's environment.
    pub fn build_with_credentials(
        &self,
        mode: &str,
        timeout: Duration,
        args: pico_args::Arguments,
        credentials: HashMap<String, String>,
    ) -> Result<Outbound, &'static str> {
        CREDENTIALS.sync_scope(credentials.into(), || {
            let driver = self.build(mode, None, timeout, args)?;
            if CREDENTIALS.with(|values| !values.borrow().is_empty()) {
                return Err("unused credentials");
            }
            Ok(driver)
        })
    }

    pub fn build(
        &self,
        mode: &str,
        name: Option<String>,
        timeout: Duration,
        args: pico_args::Arguments,
    ) -> Result<Outbound, &'static str> {
        let &(canonical, factory) = self.entries.get(mode).ok_or("unsupported protocol")?;
        let name = name.unwrap_or_else(|| canonical.into());
        model::validate_common(&name, timeout)?;
        let mut params = Parameters {
            name,
            timeout,
            args,
        };
        let driver = factory(&mut params)?;
        if !params.args.finish().is_empty() {
            return Err("invalid arguments");
        }
        Ok(driver)
    }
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

    #[derive(Clone)]
    pub(crate) struct WsEndpoint {
        authority: Authority,
        path: String,
    }

    impl WsEndpoint {
        pub(crate) fn parse(args: &mut pico_args::Arguments) -> Result<Option<Self>, &'static str> {
            let invalid = "invalid WSS options";
            let from_env = args.contains("--ws-path-env");
            let host: Option<String> = args.opt_value_from_str("--ws-host").map_err(|_| invalid)?;
            let path: Option<String> = args.opt_value_from_str("--ws-path").map_err(|_| invalid)?;
            let path = match (path, from_env) {
                (None, false) if host.is_none() => return Ok(None),
                (Some(path), false) => path,
                (None, true) => {
                    super::credential("RILL_WS_PATH").ok_or("missing or invalid RILL_WS_PATH")?
                }
                _ => return Err("provide exactly one of --ws-path or --ws-path-env"),
            };
            let host = host.ok_or("WSS requires --ws-host")?;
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
            // Validate the components before returning the endpoint.
            Uri::builder()
                .scheme("wss")
                .authority(authority.clone())
                .path_and_query(path.clone())
                .build()
                .map_err(|_| invalid)?;
            Ok(Some(Self { authority, path }))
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
