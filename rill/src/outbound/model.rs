use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};
use tokio_rustls::rustls::pki_types::ServerName;
use uuid::Uuid;

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuiltinProtocol {
    Direct,
    Vless,
    Hy2,
}

impl BuiltinProtocol {
    pub(crate) const ALL: [Self; 3] = [Self::Direct, Self::Vless, Self::Hy2];
    pub(crate) fn aliases(self) -> &'static [&'static str] {
        match self {
            Self::Hy2 => &["hysteria2"],
            _ => &[],
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Vless => "vless",
            Self::Hy2 => "hy2",
        }
    }
}

impl FromStr for BuiltinProtocol {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|p| p.as_str() == value || p.aliases().contains(&value))
            .ok_or("unsupported protocol")
    }
}

/// Prevent accidental credential disclosure when debugging a configuration.
#[derive(Clone)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }
    pub fn expose(&self) -> &T {
        &self.0
    }
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Clone, Debug)]
pub struct Server {
    /// DNS name or literal IP without IPv6 brackets.
    pub host: String,
    pub port: u16,
}

impl FromStr for Server {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = "invalid server";
        let (host, port) = value.rsplit_once(':').ok_or(invalid)?;
        if host.contains(':') || host.contains('[') {
            value.parse::<SocketAddr>().map_err(|_| invalid)?;
        }
        let server = Self {
            host: host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host)
                .to_owned(),
            port: port.parse().map_err(|_| invalid)?,
        };
        server.validate()?;
        Ok(server)
    }
}

impl Server {
    fn validate(&self) -> Result<(), &'static str> {
        if self.port == 0 || ServerName::try_from(self.host.as_str()).is_err() {
            return Err("invalid server");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct Tls {
    /// Defaults to the server host.
    pub sni: Option<String>,
    /// Extra PEM trust anchors; file contents are checked during runtime setup.
    pub ca: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub enum Proxy {
    Vless {
        uuid: Secret<Uuid>,
    },
    Hy2 {
        auth: Secret<String>,
        /// Decimal megabits per second. None keeps automatic congestion control.
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
    },
}

/// Implement this for a typed remote protocol without changing the built-in set.
/// Return a canonical identifier and never include credentials in errors or Debug.
pub trait Protocol {
    fn name(&self) -> &'static str;
    fn validate(&self, server: &Server, tls: Option<&Tls>) -> Result<(), &'static str>;
}

#[derive(Clone, Debug)]
pub enum Route<E = Proxy> {
    Direct,
    Remote {
        server: Server,
        /// None requests plaintext, subject to protocol-specific validation.
        tls: Option<Tls>,
        proxy: E,
    },
}

#[derive(Clone, Debug)]
pub struct Node<E = Proxy> {
    pub name: String,
    pub timeout: Duration,
    pub route: Route<E>,
}

pub(crate) fn validate_common(name: &str, timeout: Duration) -> Result<(), &'static str> {
    if !valid_text(name) {
        return Err("invalid node name");
    }
    if timeout.is_zero() || timeout > Duration::from_secs(86400) {
        return Err("timeout must be positive and at most 24 hours");
    }
    Ok(())
}

pub(crate) fn valid_protocol_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl<E: Protocol> Node<E> {
    pub fn protocol(&self) -> &'static str {
        match &self.route {
            Route::Direct => BuiltinProtocol::Direct.as_str(),
            Route::Remote { proxy, .. } => proxy.name(),
        }
    }

    /// Validate before use, including for configurations built without the CLI.
    pub fn validate(&self) -> Result<(), &'static str> {
        validate_common(&self.name, self.timeout)?;
        let Route::Remote { server, tls, proxy } = &self.route else {
            return Ok(());
        };
        server.validate()?;
        if let Some(tls) = tls {
            if let Some(sni) = &tls.sni {
                ServerName::try_from(sni.as_str()).map_err(|_| "invalid server name")?;
            }
            if tls
                .ca
                .as_ref()
                .is_some_and(|path| path.as_os_str().is_empty())
            {
                return Err("invalid CA file");
            }
        }
        let name = proxy.name();
        if name == BuiltinProtocol::Direct.as_str()
            || BuiltinProtocol::ALL
                .iter()
                .any(|p| p.aliases().contains(&name))
            || !valid_protocol_name(name)
        {
            return Err("invalid remote protocol name");
        }
        proxy.validate(server, tls.as_ref())
    }
}

impl Protocol for Proxy {
    fn name(&self) -> &'static str {
        match self {
            Self::Vless { .. } => BuiltinProtocol::Vless.as_str(),
            Self::Hy2 { .. } => BuiltinProtocol::Hy2.as_str(),
        }
    }
    fn validate(&self, server: &Server, tls: Option<&Tls>) -> Result<(), &'static str> {
        if tls.is_none()
            && (!matches!(self, Proxy::Vless { .. })
                || !server
                    .host
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback()))
        {
            return Err("plaintext requires VLESS and a loopback IP");
        }
        match self {
            Proxy::Vless { uuid } if uuid.expose().is_nil() => return Err("invalid VLESS UUID"),
            Proxy::Hy2 {
                auth,
                up_mbps,
                down_mbps,
            } => {
                if !valid_text(auth.expose()) {
                    return Err("invalid HY2 auth");
                }
                if *up_mbps == Some(0) || *down_mbps == Some(0) {
                    return Err("HY2 bandwidth must be positive");
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && value.trim() == value && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_protocol_reuses_common_validation() {
        #[derive(Debug)]
        struct Synthetic {
            channel: u8,
        }
        impl Protocol for Synthetic {
            fn name(&self) -> &'static str {
                "synthetic"
            }
            fn validate(&self, _: &Server, _: Option<&Tls>) -> Result<(), &'static str> {
                if self.channel == 0 {
                    Err("invalid channel")
                } else {
                    Ok(())
                }
            }
        }
        let mut n = Node {
            name: "example".into(),
            timeout: DEFAULT_TIMEOUT,
            route: Route::Remote {
                server: "example.org:443".parse().unwrap(),
                tls: Some(Tls::default()),
                proxy: Synthetic { channel: 1 },
            },
        };
        assert_eq!(n.protocol(), "synthetic");
        assert!(n.validate().is_ok());
        if let Route::Remote { proxy, .. } = &mut n.route {
            proxy.channel = 0;
        }
        assert_eq!(n.validate(), Err("invalid channel"));
        n.timeout = Duration::ZERO;
        assert_ne!(n.validate().unwrap_err(), "invalid channel");
    }

    fn node(proxy: Proxy) -> Node {
        Node {
            name: "test".into(),
            timeout: DEFAULT_TIMEOUT,
            route: Route::Remote {
                server: "[::1]:443".parse().unwrap(),
                tls: Some(Tls::default()),
                proxy,
            },
        }
    }

    #[test]
    fn canonical_names_and_direct() {
        for name in ["direct", "vless", "hy2"] {
            assert_eq!(name.parse::<BuiltinProtocol>().unwrap().as_str(), name);
        }
        assert_eq!(
            "hysteria2".parse::<BuiltinProtocol>().unwrap().as_str(),
            "hy2"
        );
        assert!("unknown".parse::<BuiltinProtocol>().is_err());
        let mut direct: Node = Node {
            name: "local".into(),
            timeout: DEFAULT_TIMEOUT,
            route: Route::Direct,
        };
        assert!(direct.validate().is_ok());
        direct.timeout = Duration::ZERO;
        assert!(direct.validate().is_err());
        direct.timeout = DEFAULT_TIMEOUT;
        direct.name = "bad\nname".into();
        assert!(direct.validate().is_err());
    }

    #[test]
    fn server_and_plaintext_limits() {
        for bad in [
            "host:0",
            "::1:443",
            "[host]:443",
            "host:65536",
            "user@host:443",
        ] {
            assert!(bad.parse::<Server>().is_err());
        }
        let uuid = Uuid::from_u128(1);
        let mut n = node(Proxy::Vless {
            uuid: Secret::new(uuid),
        });
        assert!(!format!("{n:#?}").contains(&uuid.to_string()));
        if let Route::Remote { tls, .. } = &mut n.route {
            *tls = None;
        }
        assert!(n.validate().is_ok());
        if let Route::Remote { server, .. } = &mut n.route {
            server.host = "localhost".into();
        }
        assert!(n.validate().is_err());
        assert!(
            node(Proxy::Vless {
                uuid: Secret::new(Uuid::nil())
            })
            .validate()
            .is_err()
        );
    }

    #[test]
    fn hy2_credentials_tls_and_rates() {
        let make = |auth: &str, up| {
            node(Proxy::Hy2 {
                auth: Secret::new(auth.into()),
                up_mbps: up,
                down_mbps: None,
            })
        };
        let mut n = make("private-value", Some(10));
        assert!(n.validate().is_ok());
        assert!(!format!("{n:?}").contains("private-value"));
        if let Route::Remote { tls, .. } = &mut n.route {
            *tls = None;
        }
        assert!(n.validate().is_err());
        assert!(make("valid", Some(0)).validate().is_err());
        for auth in ["", " padded", "bad\nvalue"] {
            assert!(make(auth, None).validate().is_err());
        }
    }
}
