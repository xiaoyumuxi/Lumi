use super::{vless::reality, wireguard::Options as WireGuardOptions};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};
use tokio_rustls::rustls::pki_types::ServerName;
use uuid::Uuid;

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Prevent accidental credential disclosure when debugging a configuration.
/// Serializing writes the value: a serialized node is a credential, never log it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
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

/// Written as `host:port`, with brackets around an IPv6 literal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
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

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

impl TryFrom<String> for Server {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<Server> for String {
    fn from(server: Server) -> Self {
        server.to_string()
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

impl Tls {
    fn validate(&self) -> Result<(), &'static str> {
        if let Some(sni) = &self.sni {
            ServerName::try_from(sni.as_str()).map_err(|_| "invalid server name")?;
        }
        if self.ca.as_ref().is_some_and(|p| p.as_os_str().is_empty()) {
            return Err("invalid CA file");
        }
        if self.insecure && self.ca.is_some() {
            return Err("insecure conflicts with --ca");
        }
        Ok(())
    }
}

impl Server {
    pub(crate) fn is_loopback(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok_and(crate::is_loopback_ip)
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.port == 0 || ServerName::try_from(self.host.as_str()).is_err() {
            return Err("invalid server");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tls {
    /// Defaults to the server host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Extra PEM trust anchors; file contents are checked during runtime setup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    /// Explicitly skip certificate verification. Never enabled by default.
    #[serde(default, skip_serializing_if = "is_false")]
    pub insecure: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum VmessCipher {
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "chacha20-poly1305")]
    Chacha20Poly1305,
    #[serde(rename = "none")]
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

/// The AEAD ciphers Shadowsocks nodes may use.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SsCipher {
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "chacha20-poly1305")]
    Chacha20Poly1305,
}

impl SsCipher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Chacha20Poly1305 => "chacha20-poly1305",
        }
    }
}

impl FromStr for SsCipher {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::Chacha20Poly1305),
            _ => Err("invalid ss cipher"),
        }
    }
}

/// REALITY authentication parameters for VLESS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RealityText", into = "RealityText")]
pub struct Reality {
    /// Server X25519 public key.
    pub public_key: [u8; 32],
    /// Short id, zero padded to 8 bytes.
    pub short_id: [u8; 8],
}

/// How REALITY parameters are written: a base64 key and a hexadecimal id.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RealityText {
    public_key: String,
    #[serde(default)]
    short_id: String,
}

impl Reality {
    pub fn parse(public_key: &str, short_id: &str) -> Result<Self, &'static str> {
        Ok(Self {
            public_key: reality::parse_public_key(public_key)
                .ok_or("invalid REALITY public key")?,
            short_id: reality::parse_short_id(short_id).ok_or("invalid REALITY short id")?,
        })
    }
}

impl TryFrom<RealityText> for Reality {
    type Error = &'static str;
    fn try_from(text: RealityText) -> Result<Self, Self::Error> {
        Self::parse(&text.public_key, &text.short_id)
    }
}

impl From<Reality> for RealityText {
    fn from(value: Reality) -> Self {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        Self {
            public_key: URL_SAFE_NO_PAD.encode(value.public_key),
            short_id: value.short_id.iter().map(|b| format!("{b:02x}")).collect(),
        }
    }
}

pub const VISION_FLOW: &str = "xtls-rprx-vision";

/// Framing between the proxy protocol and its TLS or TCP connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Transport {
    Ws {
        host: String,
        /// May carry an access token.
        path: Secret<String>,
    },
    Grpc {
        service: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authority: Option<String>,
    },
}

/// Everything needed to reach one outbound, credentials included. This is the
/// only description of a node Rill accepts: subscriptions, the pool document
/// and the command line all produce it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum NodeConfig {
    Direct {
        /// Load the driver from this signed module directory.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module_dir: Option<PathBuf>,
    },
    Vless {
        server: Server,
        uuid: Secret<Uuid>,
        /// Absent means plaintext, accepted for a loopback server only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<Tls>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reality: Option<Reality>,
        /// Only `xtls-rprx-vision` is accepted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transport: Option<Transport>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module_dir: Option<PathBuf>,
    },
    Hysteria2 {
        server: Server,
        auth: Secret<String>,
        tls: Tls,
        /// Salamander obfuscation password.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs: Option<Secret<String>>,
        /// Decimal megabits per second. None keeps automatic congestion control.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module_dir: Option<PathBuf>,
    },
    Shadowsocks {
        server: Server,
        cipher: SsCipher,
        password: Secret<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module_dir: Option<PathBuf>,
    },
    Trojan {
        server: Server,
        password: Secret<String>,
        tls: Tls,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transport: Option<Transport>,
    },
    Vmess {
        server: Server,
        uuid: Secret<Uuid>,
        #[serde(default)]
        cipher: VmessCipher,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<Tls>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transport: Option<Transport>,
    },
    Wireguard {
        server: Server,
        options: WireGuardOptions,
    },
    /// Loopback SOCKS5 without authentication, for the embedded Tailscale helper.
    Socks5 { server: Server },
}

impl NodeConfig {
    /// Display label, also matched by protocol routing rules.
    pub fn protocol(&self) -> &'static str {
        match self {
            Self::Direct { .. } => "Other",
            Self::Vless { .. } => "VLESS",
            Self::Hysteria2 { .. } => "Hysteria2",
            Self::Shadowsocks { .. } => "Shadowsocks",
            Self::Trojan { .. } => "Trojan",
            Self::Vmess { .. } => "VMess",
            Self::Wireguard { .. } => "WireGuard",
            Self::Socks5 { .. } => "Tailscale",
        }
    }

    pub fn udp(&self) -> bool {
        !matches!(self, Self::Socks5 { .. }) && self.transport().is_none()
    }

    pub fn server(&self) -> Option<&Server> {
        match self {
            Self::Direct { .. } => None,
            Self::Vless { server, .. }
            | Self::Hysteria2 { server, .. }
            | Self::Shadowsocks { server, .. }
            | Self::Trojan { server, .. }
            | Self::Vmess { server, .. }
            | Self::Wireguard { server, .. }
            | Self::Socks5 { server } => Some(server),
        }
    }

    pub fn tls(&self) -> Option<&Tls> {
        match self {
            Self::Vless { tls, .. } | Self::Vmess { tls, .. } => tls.as_ref(),
            Self::Hysteria2 { tls, .. } | Self::Trojan { tls, .. } => Some(tls),
            _ => None,
        }
    }

    pub fn transport(&self) -> Option<&Transport> {
        match self {
            Self::Vless { transport, .. }
            | Self::Trojan { transport, .. }
            | Self::Vmess { transport, .. } => transport.as_ref(),
            _ => None,
        }
    }

    pub fn module_dir(&self) -> Option<&Path> {
        match self {
            Self::Direct { module_dir }
            | Self::Vless { module_dir, .. }
            | Self::Hysteria2 { module_dir, .. }
            | Self::Shadowsocks { module_dir, .. } => module_dir.as_deref(),
            _ => None,
        }
    }

    /// Checked before any driver is built, wherever the node came from.
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(server) = self.server() {
            server.validate()?;
        }
        if let Some(tls) = self.tls() {
            tls.validate()?;
        }
        if self
            .module_dir()
            .is_some_and(|dir| dir.as_os_str().is_empty())
        {
            return Err("invalid module directory");
        }
        match self {
            Self::Direct { .. } => Ok(()),
            Self::Wireguard { options, .. } => {
                if !options.valid() {
                    return Err("invalid WireGuard configuration");
                }
                Ok(())
            }
            Self::Vless {
                server,
                uuid,
                tls,
                reality,
                flow,
                transport,
                ..
            } => {
                if uuid.expose().is_nil() {
                    return Err("invalid VLESS UUID");
                }
                if tls.is_none() && !server.is_loopback() {
                    return Err("plaintext requires VMess or a loopback IP");
                }
                if let Some(reality) = reality {
                    let tls = tls.as_ref().ok_or("REALITY requires TLS")?;
                    if tls.sni.is_none() {
                        return Err("REALITY requires --sni");
                    }
                    if tls.ca.is_some() {
                        return Err("REALITY conflicts with --ca");
                    }
                    if reality.public_key == [0; 32] {
                        return Err("invalid REALITY public key");
                    }
                    if matches!(transport, Some(Transport::Ws { .. })) {
                        return Err("REALITY does not support WebSocket");
                    }
                }
                if let Some(flow) = flow {
                    if flow != VISION_FLOW {
                        return Err("invalid VLESS flow");
                    }
                    if tls.is_none() {
                        return Err("VLESS flow requires TLS");
                    }
                    if transport.is_some() {
                        return Err("VLESS flow does not support WebSocket or gRPC");
                    }
                }
                Ok(())
            }
            Self::Hysteria2 {
                auth,
                obfs,
                up_mbps,
                down_mbps,
                ..
            } => {
                if !valid_text(auth.expose()) {
                    return Err("invalid HY2 auth");
                }
                if obfs
                    .as_ref()
                    .is_some_and(|p| !valid_password(p.expose()) || p.expose().len() < 4)
                {
                    return Err("invalid HY2 obfuscation password");
                }
                if *up_mbps == Some(0) || *down_mbps == Some(0) {
                    return Err("HY2 bandwidth must be positive");
                }
                Ok(())
            }
            Self::Shadowsocks { password, .. } => {
                if password.expose().is_empty() || password.expose().contains('\0') {
                    return Err("invalid Shadowsocks password");
                }
                Ok(())
            }
            Self::Trojan { password, .. } => {
                if !valid_password(password.expose()) {
                    return Err("invalid Trojan password");
                }
                Ok(())
            }
            Self::Vmess { uuid, .. } => {
                if uuid.expose().is_nil() {
                    return Err("invalid VMess UUID");
                }
                Ok(())
            }
            Self::Socks5 { server } => {
                if !server.is_loopback() {
                    return Err("SOCKS5 server must be a loopback IP");
                }
                Ok(())
            }
        }
    }
}

pub fn validate_common(name: &str, timeout: Duration) -> Result<(), &'static str> {
    if !valid_text(name) {
        return Err("invalid node name");
    }
    if timeout.is_zero() || timeout > Duration::from_secs(86400) {
        return Err("timeout must be positive and at most 24 hours");
    }
    Ok(())
}

fn valid_password(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && value.trim() == value && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET_KEY: &str = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";
    const ID: &str = "11111111-2222-4333-8444-555555555555";

    fn check(config: serde_json::Value) -> Result<(), String> {
        serde_json::from_value::<NodeConfig>(config)
            .map_err(|e| e.to_string())?
            .validate()
            .map_err(Into::into)
    }

    #[test]
    fn every_protocol_survives_a_round_trip_without_debug_disclosure() {
        let key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
        for (config, label, udp) in [
            (json!({"type":"direct"}), "Other", true),
            (
                json!({"type":"vless","server":"edge.example:443","uuid":ID,"tls":{"sni":"tls.example"},
                    "reality":{"publicKey":key.trim_end_matches('='),"shortId":"01ab000000000000"},"flow":VISION_FLOW}),
                "VLESS",
                true,
            ),
            (
                json!({"type":"hysteria2","server":"[::1]:443","auth":"private-value","tls":{"insecure":true},
                    "obfs":"private-value","upMbps":10}),
                "Hysteria2",
                true,
            ),
            (
                json!({"type":"shadowsocks","server":"192.0.2.1:8388","cipher":"aes-256-gcm","password":"private-value"}),
                "Shadowsocks",
                true,
            ),
            (
                json!({"type":"trojan","server":"edge.example:443","password":"private-value","tls":{},
                    "transport":{"type":"ws","host":"ws.example","path":"/private-value"}}),
                "Trojan",
                false,
            ),
            (
                json!({"type":"vmess","server":"edge.example:80","uuid":ID,"cipher":"auto",
                    "transport":{"type":"grpc","service":"gun"}}),
                "VMess",
                false,
            ),
            (
                json!({"type":"wireguard","server":"edge.example:51820","options":{"ip":"10.0.0.2",
                    "private-key":SECRET_KEY,"public-key":key}}),
                "WireGuard",
                true,
            ),
            (
                json!({"type":"socks5","server":"127.0.0.1:1080"}),
                "Tailscale",
                false,
            ),
        ] {
            let node: NodeConfig = serde_json::from_value(config.clone()).unwrap();
            assert_eq!(serde_json::to_value(&node).unwrap(), config);
            assert_eq!((node.protocol(), node.udp()), (label, udp));
            assert_eq!(node.validate(), Ok(()), "{label}");
            let shown = format!("{node:#?}");
            for secret in ["private-value", ID, SECRET_KEY] {
                assert!(!shown.contains(secret), "{shown}");
            }
        }
    }

    #[test]
    fn servers_and_plaintext_limits() {
        for bad in [
            "host:0",
            "::1:443",
            "[host]:443",
            "host:65536",
            "user@host:443",
        ] {
            assert!(bad.parse::<Server>().is_err());
        }
        let vless =
            |server: &str, id: &str| check(json!({"type":"vless","server":server,"uuid":id}));
        assert!(vless("[::1]:443", ID).is_ok());
        assert!(vless("localhost:443", ID).is_err());
        assert!(vless("[::1]:443", &Uuid::nil().to_string()).is_err());
        let socks = |server: &str| check(json!({"type":"socks5","server":server}));
        for ok in ["127.0.0.1", "127.8.9.10", "[::1]", "[::ffff:127.0.0.1]"] {
            assert!(socks(&format!("{ok}:1080")).is_ok(), "{ok}");
        }
        for bad in [
            "0.0.0.0",
            "100.64.0.1",
            "10.0.0.1",
            "example.com",
            "localhost",
        ] {
            assert!(socks(&format!("{bad}:1080")).is_err(), "{bad}");
        }
    }

    #[test]
    fn unsafe_or_unknown_options_are_rejected() {
        let hy2 = |extra: serde_json::Value| {
            let mut config =
                json!({"type":"hysteria2","server":"[::1]:443","auth":"valid","tls":{}});
            config
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            check(config)
        };
        assert!(hy2(json!({"upMbps":10})).is_ok());
        for bad in [
            json!({"upMbps":0}),
            json!({"auth":""}),
            json!({"auth":" padded"}),
            json!({"auth":"bad\nvalue"}),
            json!({"obfs":"abc"}),
            json!({"tls":null}),
            json!({"tls":{"insecure":true,"ca":"/ca.pem"}}),
            json!({"moduleDir":""}),
            json!({"unknown":true}),
        ] {
            assert!(hy2(bad.clone()).is_err(), "{bad}");
        }
        let vless = |extra: serde_json::Value| {
            let mut config = json!({"type":"vless","server":"[::1]:443","uuid":ID,"tls":{}});
            config
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            check(config)
        };
        let ws = json!({"type":"ws","host":"ws.example","path":"/"});
        assert!(vless(json!({"flow":VISION_FLOW})).is_ok());
        for bad in [
            json!({"flow":"other"}),
            json!({"flow":VISION_FLOW,"tls":null}),
            json!({"flow":VISION_FLOW,"transport":ws}),
            json!({"reality":{"publicKey":"short"}}),
            json!({"reality":{"publicKey":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}}),
        ] {
            assert!(vless(bad.clone()).is_err(), "{bad}");
        }
    }
}
