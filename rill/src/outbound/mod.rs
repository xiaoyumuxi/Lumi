//! Startup-time protocol selection and typed model compatibility.
mod direct;
mod erased;
#[cfg(feature = "static-hy2")]
mod hy2;
pub mod model;
mod native;
mod native_hy2;
pub(crate) mod ss;
pub(crate) mod vless;
use self::model::{BuiltinProtocol, Node, Proxy, Route, Server, Tls};
pub use erased::{Outbound, Stream};
use std::{collections::HashMap, fs, path::PathBuf, time::Duration};
use tokio_rustls::rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};

/// Validate and construct a built-in driver without using the CLI.
pub fn build_outbound(node: Node) -> Result<Outbound, &'static str> {
    build_node(node, None)
}

fn build_node(node: Node, ws: Option<vless::WsEndpoint>) -> Result<Outbound, &'static str> {
    node.validate()?;
    let Route::Remote { server, tls, proxy } = node.route else {
        #[cfg(feature = "static-direct")]
        return Ok(Outbound::new(direct::Direct));
        #[cfg(not(feature = "static-direct"))]
        return Err("static Direct not compiled");
    };
    match proxy {
        Proxy::Vless { uuid } => vless::build(server, tls, uuid.into_inner(), ws),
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
        ),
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
        Ok(Tls {
            sni: self
                .args
                .opt_value_from_str("--sni")
                .map_err(|_| "invalid arguments")?,
            ca: self
                .args
                .opt_value_from_str("--ca")
                .map_err(|_| "invalid arguments")?,
        })
    }
    #[cfg(feature = "static-hy2")]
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
        ];
        for &(mode, factory) in factories {
            registry
                .register(mode.as_str(), mode.aliases(), factory)
                .expect("unique built-in names");
        }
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
