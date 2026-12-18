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
    Trojan,
    Vmess,
    Socks5,
}

impl BuiltinProtocol {
    pub(crate) const ALL: [Self; 6] = [
        Self::Direct,
        Self::Vless,
        Self::Hy2,
        Self::Trojan,
        Self::Vmess,
        Self::Socks5,
    ];
    pub(crate) fn aliases(self) -> &'static [&'static str] {
        match self {
            Self::Hy2 => &["hysteria2"],
            Self::Socks5 => &["tailscale"],
            _ => &[],
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Vless => "vless",
            Self::Hy2 => "hy2",
            Self::Trojan => "trojan",
            Self::Vmess => "vmess",
            Self::Socks5 => "socks5",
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
    /// Explicitly skip certificate verification. Never enabled by default.
    pub insecure: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VmessCipher {
    Auto,
    Aes128Gcm,
    Chacha20Poly1305,
    None,
}

impl VmessCipher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Chacha20Poly1305 => "chacha20-poly1305",
            Self::None => "none",
        }
    }
}

impl FromStr for VmessCipher {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "auto" => Ok(Self::Auto),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::Chacha20Poly1305),
            "none" | "zero" => Ok(Self::None),
            _ => Err("invalid VMess cipher"),
        }
    }
}

/// REALITY authentication parameters for VLESS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reality {
    /// Server X25519 public key.
    pub public_key: [u8; 32],
    /// Short id, zero padded to 8 bytes.
    pub short_id: [u8; 8],
}

pub const VISION_FLOW: &str = "xtls-rprx-vision";

#[derive(Clone, Debug)]
pub enum Proxy {
    Vless {
        uuid: Secret<Uuid>,
        reality: Option<Reality>,
        /// Only `xtls-rprx-vision` is accepted.
        flow: Option<String>,
    },
    Hy2 {
        auth: Secret<String>,
        /// Decimal megabits per second. None keeps automatic congestion control.
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
    },
    Trojan {
        password: Secret<String>,
    },
    Vmess {
        uuid: Secret<Uuid>,
        cipher: VmessCipher,
    },
    Socks5,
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
            if tls.insecure && tls.ca.is_some() {
                return Err("insecure conflicts with --ca");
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
            Self::Trojan { .. } => BuiltinProtocol::Trojan.as_str(),
            Self::Vmess { .. } => BuiltinProtocol::Vmess.as_str(),
            Self::Socks5 => BuiltinProtocol::Socks5.as_str(),
        }
    }
    fn validate(&self, server: &Server, tls: Option<&Tls>) -> Result<(), &'static str> {
        let loopback = server
            .host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
        let plaintext_ok = match self {
            Proxy::Vless { .. } | Proxy::Socks5 => loopback,
            Proxy::Vmess { .. } => true,
            _ => false,
        };
        if tls.is_none() && !plaintext_ok {
            return Err("plaintext requires VLESS, VMess, or a loopback IP");
        }
        match self {
            Proxy::Vless {
                uuid,
                reality,
                flow,
            } => {
                if uuid.expose().is_nil() {
                    return Err("invalid VLESS UUID");
                }
                if let Some(reality) = reality {
                    let Some(tls) = tls else {
                        return Err("REALITY requires TLS");
                    };
                    if tls.sni.is_none() {
                        return Err("REALITY requires --sni");
                    }
                    if tls.ca.is_some() {
                        return Err("REALITY conflicts with --ca");
                    }
                    if reality.public_key.iter().all(|b| *b == 0) {
                        return Err("invalid REALITY public key");
                    }
                }
                if let Some(flow) = flow {
                    if flow != VISION_FLOW {
                        return Err("invalid VLESS flow");
                    }
                    if tls.is_none() {
                        return Err("VLESS flow requires TLS");
                    }
                }
            }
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
            Proxy::Trojan { password } => {
                if tls.is_none() {
                    return Err("Trojan requires TLS");
                }
                let value = password.expose();
                if value.trim().is_empty() || value.chars().any(char::is_control) {
                    return Err("invalid Trojan password");
                }
            }
            Proxy::Vmess { uuid, .. } => {
                if uuid.expose().is_nil() {
                    return Err("invalid VMess UUID");
                }
            }
            Proxy::Socks5 => {
                if tls.is_some() {
                    return Err("SOCKS5 does not support TLS");
                }
                if !loopback {
                    return Err("SOCKS5 server must be a loopback IP");
                }
            }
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
        for name in ["direct", "vless", "hy2", "trojan", "vmess", "socks5"] {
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
            reality: None,
            flow: None,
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
                uuid: Secret::new(Uuid::nil()),
                reality: None,
                flow: None,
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
