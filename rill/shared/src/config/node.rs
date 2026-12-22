//! One subscription entry to one typed node, per protocol.
use super::*;

pub(super) const META_KEYS: &[&str] = &[
    "udp",
    "tfo",
    "mptcp",
    "alpn",
    "client-fingerprint",
    "fingerprint",
    "ip-version",
    "interface-name",
    "routing-mark",
    "smux",
    "fast-open",
    "packet-encoding",
    "xudp",
    "dialer-proxy",
    "tcp-fast-open",
    "tcp-multi-path",
    "udp-fragment",
    "domain-strategy",
];

pub(super) fn allowed(m: &Value, specific: &[&str]) -> bool {
    m.as_object().is_some_and(|map| {
        map.keys().all(|key| {
            specific.contains(&key.as_str()) || {
                let normalized = key.replace('_', "-");
                META_KEYS.contains(&normalized.as_str())
            }
        })
    })
}

pub(super) fn opt_bool(v: &Value, key: &str) -> Option<Option<bool>> {
    match v.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::Bool(b)) => Some(Some(*b)),
        _ => None,
    }
}

pub(super) struct RealityRef<'a> {
    public_key: &'a str,
    short_id: &'a str,
}

pub(super) struct SingTls<'a> {
    sni: &'a str,
    insecure: bool,
    reality: Option<RealityRef<'a>>,
}

pub(super) fn valid_reality_key(s: &str) -> bool {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    };
    if s.len() > 64 {
        return false;
    }
    [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD]
        .iter()
        .any(|engine| engine.decode(s).is_ok_and(|bytes| bytes.len() == 32))
}

pub(super) fn valid_short_id(s: &str) -> bool {
    s.len() <= 16 && s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse the optional sing-box TLS object. Outer None means malformed/unsupported.
pub(super) fn sing_tls<'a>(
    m: &'a Value,
    server: &'a str,
    allow_reality: bool,
) -> Option<Option<SingTls<'a>>> {
    let tls = match m.get("tls") {
        None | Some(Value::Null) => return Some(None),
        Some(tls) if tls.is_object() => tls,
        _ => return None,
    };
    let enabled = opt_bool(tls, "enabled")??;
    if !enabled {
        // Disabled TLS must not carry contradictory fields.
        if !allowed(tls, &["enabled"]) {
            return None;
        }
        return Some(None);
    }
    if !allowed(
        tls,
        &[
            "enabled",
            "server_name",
            "insecure",
            "reality",
            "alpn",
            "utls",
        ],
    ) {
        return None;
    }
    let insecure = opt_bool(tls, "insecure")?.unwrap_or(false);
    let sni = match tls.get("server_name") {
        None | Some(Value::Null) => server,
        Some(Value::String(s)) if host(s) => s,
        _ => return None,
    };
    let reality = match tls.get("reality") {
        None | Some(Value::Null) => None,
        Some(r) => {
            if !allow_reality
                || !allowed(r, &["enabled", "public_key", "short_id"])
                || opt_bool(r, "enabled")? != Some(true)
            {
                return None;
            }
            let public_key = r["public_key"].as_str().filter(|s| valid_reality_key(s))?;
            let short_id = match r.get("short_id") {
                None | Some(Value::Null) => "",
                Some(Value::String(s)) if valid_short_id(s) => s,
                _ => return None,
            };
            Some(RealityRef {
                public_key,
                short_id,
            })
        }
    };
    Some(Some(SingTls {
        sni,
        insecure,
        reality,
    }))
}

#[derive(Clone, Copy)]
pub(super) enum TransportOpt<'a> {
    None,
    Ws(&'a Value),
    Grpc { service: &'a str },
}

impl TransportOpt<'_> {
    fn is_some(self) -> bool {
        !matches!(self, Self::None)
    }
    fn is_ws(self) -> bool {
        matches!(self, Self::Ws(_))
    }
}

pub(super) fn grpc_service_name(raw: &str) -> Option<&str> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.ends_with('/')
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(b, b'?' | b'#' | b'\\')
                || (!b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/".contains(&b))
        })
    {
        return None;
    }
    Some(trimmed)
}

pub(super) fn sing_transport(m: &Value) -> Option<TransportOpt<'_>> {
    match m.get("transport") {
        None | Some(Value::Null) => Some(TransportOpt::None),
        Some(w) if allowed(w, &["type", "path", "headers"]) && w["type"] == "ws" => {
            Some(TransportOpt::Ws(w))
        }
        Some(g)
            if allowed(
                g,
                &[
                    "type",
                    "service_name",
                    "idle_timeout",
                    "ping_timeout",
                    "permit_without_stream",
                ],
            ) && g["type"] == "grpc" =>
        {
            let service = g["service_name"].as_str().and_then(grpc_service_name)?;
            Some(TransportOpt::Grpc { service })
        }
        _ => None,
    }
}

pub(super) fn endpoint_port(m: &Value, sing: bool) -> Option<u16> {
    let key = if sing { "server_port" } else { "port" };
    if let Some(v) = m.get(key).filter(|v| !v.is_null()) {
        return port(v);
    }
    let raw = m
        .get("ports")
        .or_else(|| m.get("mport"))
        .or_else(|| sing.then(|| m.get("server_ports")).flatten())?;
    let raw = raw.as_str()?;
    let first = raw.split(',').next()?.trim();
    let first = first.split('-').next()?.trim();
    let first = first.split(':').next()?.trim();
    first.parse::<u16>().ok().filter(|p| *p != 0)
}

pub(super) fn parse_rate(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| *value != 0),
        Value::String(s) => {
            let mut parts = s.split_whitespace();
            let value: u32 = parts.next()?.parse().ok().filter(|v| *v != 0)?;
            match parts.next() {
                None => Some(value),
                Some(unit) if unit.eq_ignore_ascii_case("mbps") && parts.next().is_none() => {
                    Some(value)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn rate_field(m: &Value, key: &str) -> Option<Option<u32>> {
    match m.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(v) => parse_rate(v).map(Some),
    }
}

pub(super) fn parse_uuid(s: &str) -> Option<&str> {
    let id = uuid::Uuid::parse_str(s).ok()?;
    (id != uuid::Uuid::nil() && id.to_string().eq_ignore_ascii_case(s)).then_some(s)
}

pub(super) fn transport_value(m: &Value, sing: bool) -> Option<TransportOpt<'_>> {
    if sing {
        return sing_transport(m);
    }
    let ws = m.get("ws-opts").filter(|v| !v.is_null());
    let grpc = m.get("grpc-opts").filter(|v| !v.is_null());
    let network = match m.get("network") {
        None | Some(Value::Null) => "tcp",
        Some(Value::String(s)) => s.as_str(),
        _ => return None,
    };
    match network {
        "tcp" if ws.is_none() && grpc.is_none() => Some(TransportOpt::None),
        "ws" if grpc.is_none() && ws.is_some_and(|w| only(w, &["path", "headers"])) => {
            Some(TransportOpt::Ws(ws?))
        }
        "grpc"
            if ws.is_none()
                && grpc.is_some_and(|g| only(g, &["grpc-service-name", "service-name"])) =>
        {
            let g = grpc?;
            let raw = g
                .get("grpc-service-name")
                .or_else(|| g.get("service-name"))
                .and_then(Value::as_str)?;
            let service = grpc_service_name(raw)?;
            Some(TransportOpt::Grpc { service })
        }
        _ => None,
    }
}

pub(super) fn clash_tls<'a>(
    m: &'a Value,
    server: &'a str,
    allow_reality: bool,
    default_tls: bool,
) -> Option<(SingTls<'a>, bool)> {
    let field = opt_bool(m, "tls")?;
    let has_reality = m.get("reality-opts").is_some_and(|v| !v.is_null());
    if has_reality && !allow_reality {
        return None;
    }
    let tls_on = match field {
        Some(false) if has_reality => return None,
        Some(false) => false,
        Some(true) => true,
        None => default_tls || has_reality,
    };
    let insecure = opt_bool(m, "skip-cert-verify")?.unwrap_or(false);
    if !tls_on {
        if insecure
            || m.get("sni").is_some_and(|v| !v.is_null())
            || m.get("servername").is_some_and(|v| !v.is_null())
        {
            return None;
        }
        return Some((
            SingTls {
                sni: "",
                insecure: false,
                reality: None,
            },
            false,
        ));
    }
    if !allow_reality && m.get("reality-opts").is_some_and(|v| !v.is_null()) {
        return None;
    }
    let reality = match m.get("reality-opts") {
        None | Some(Value::Null) => None,
        Some(r) => {
            if !allowed(r, &["public-key", "short-id"]) {
                return None;
            }
            let public_key = r["public-key"].as_str().filter(|s| valid_reality_key(s))?;
            let short_id = match r.get("short-id") {
                None | Some(Value::Null) => "",
                Some(Value::String(s)) if valid_short_id(s) => s,
                _ => return None,
            };
            Some(RealityRef {
                public_key,
                short_id,
            })
        }
    };
    let sni = match (m.get("servername"), m.get("sni")) {
        (None | Some(Value::Null), None | Some(Value::Null)) => {
            if reality.is_some() {
                return None;
            }
            server
        }
        (Some(Value::String(a)), None | Some(Value::Null)) if host(a) => a,
        (None | Some(Value::Null), Some(Value::String(b))) if host(b) => b,
        (Some(Value::String(a)), Some(Value::String(b))) if host(a) && host(b) => b,
        _ => return None,
    };
    Some((
        SingTls {
            sni,
            insecure,
            reality,
        },
        true,
    ))
}

pub(super) struct VlessOpts<'a> {
    tls: bool,
    tls_info: SingTls<'a>,
    transport: TransportOpt<'a>,
    flow: Option<&'a str>,
}

pub(super) fn vless_options<'a>(
    m: &'a Value,
    server: &'a str,
    sing: bool,
) -> Option<VlessOpts<'a>> {
    let transport = transport_value(m, sing)?;
    if sing {
        if !allowed(
            m,
            &[
                "tag",
                "type",
                "server",
                "server_port",
                "uuid",
                "tls",
                "transport",
                "flow",
            ],
        ) {
            return None;
        }
        let tls = sing_tls(m, server, true)?;
        let flow = match m.get("flow") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.trim().is_empty() => None,
            Some(Value::String(s)) => Some(s.as_str()),
            _ => return None,
        };
        let tls_on = tls.is_some();
        if let Some(flow) = flow
            && (flow != "xtls-rprx-vision" || !tls_on || transport.is_some())
        {
            return None;
        }
        if transport.is_some() && !tls_on {
            return None;
        }
        let tls_info = match tls {
            Some(t) => t,
            None => SingTls {
                sni: "",
                insecure: false,
                reality: None,
            },
        };
        if tls_info.reality.is_some() && transport.is_ws() {
            return None;
        }
        return Some(VlessOpts {
            tls: tls_on,
            tls_info,
            transport,
            flow,
        });
    }
    if !allowed(
        m,
        &[
            "name",
            "type",
            "server",
            "port",
            "uuid",
            "tls",
            "servername",
            "sni",
            "skip-cert-verify",
            "network",
            "ws-opts",
            "grpc-opts",
            "flow",
            "reality-opts",
        ],
    ) {
        return None;
    }
    let (tls_info, tls_on) = clash_tls(m, server, true, false)?;
    let flow = match m.get("flow") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => Some(s.as_str()),
        _ => return None,
    };
    if let Some(flow) = flow
        && (flow != "xtls-rprx-vision" || !tls_on || transport.is_some())
    {
        return None;
    }
    if transport.is_some() && !tls_on {
        return None;
    }
    if tls_info.reality.is_some() && transport.is_ws() {
        return None;
    }
    Some(VlessOpts {
        tls: tls_on,
        tls_info,
        transport,
        flow,
    })
}

pub(super) struct Hy2Opts<'a> {
    sni: &'a str,
    insecure: bool,
    obfs: Option<&'a str>,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
}

pub(super) fn hy2_password(m: &Value) -> Option<&str> {
    let password = match m.get("password") {
        Some(v) if !v.is_null() => v.as_str()?,
        _ => m.get("auth")?.as_str()?,
    };
    text(password).then_some(password)
}

pub(super) fn hy2_options<'a>(m: &'a Value, server: &'a str, sing: bool) -> Option<Hy2Opts<'a>> {
    if sing {
        if !allowed(
            m,
            &[
                "tag",
                "type",
                "server",
                "server_port",
                "password",
                "auth",
                "obfs",
                "obfs-password",
                "up",
                "down",
                "up_mbps",
                "down_mbps",
                "ports",
                "server_ports",
                "mport",
                "tls",
            ],
        ) {
            return None;
        }
        let tls = sing_tls(m, server, false)??;
        let obfs = match m.get("obfs") {
            None | Some(Value::Null) => {
                if m.get("obfs-password").is_some_and(|v| !v.is_null()) {
                    return None;
                }
                None
            }
            Some(Value::Object(_)) => {
                let o = m.get("obfs")?;
                if !allowed(o, &["type", "password"]) || o["type"] != "salamander" {
                    return None;
                }
                let password = o["password"].as_str().filter(|p| text(p) && p.len() >= 4)?;
                Some(password)
            }
            Some(Value::String(mode)) if mode == "salamander" => {
                let password = m
                    .get("obfs-password")
                    .and_then(Value::as_str)
                    .filter(|p| text(p) && p.len() >= 4)?;
                Some(password)
            }
            _ => return None,
        };
        let up = match m.get("up_mbps").filter(|v| !v.is_null()) {
            Some(v) => parse_rate(v)?,
            None => match m.get("up").filter(|v| !v.is_null()) {
                Some(v) => parse_rate(v)?,
                None => 0,
            },
        };
        let down = match m.get("down_mbps").filter(|v| !v.is_null()) {
            Some(v) => parse_rate(v)?,
            None => match m.get("down").filter(|v| !v.is_null()) {
                Some(v) => parse_rate(v)?,
                None => 0,
            },
        };
        return Some(Hy2Opts {
            sni: tls.sni,
            insecure: tls.insecure,
            obfs,
            up_mbps: (up != 0).then_some(up),
            down_mbps: (down != 0).then_some(down),
        });
    }
    if !allowed(
        m,
        &[
            "name",
            "type",
            "server",
            "port",
            "password",
            "auth",
            "sni",
            "servername",
            "skip-cert-verify",
            "obfs",
            "obfs-password",
            "up",
            "down",
            "ports",
            "mport",
        ],
    ) {
        return None;
    }
    let (tls, tls_on) = clash_tls(m, server, false, true)?;
    if !tls_on {
        return None;
    }
    let _ = tls_on;
    let obfs = match m.get("obfs") {
        None | Some(Value::Null) => {
            if m.get("obfs-password").is_some_and(|v| !v.is_null()) {
                return None;
            }
            None
        }
        Some(Value::String(mode)) if mode == "salamander" => {
            let password = m
                .get("obfs-password")
                .and_then(Value::as_str)
                .filter(|p| text(p) && p.len() >= 4)?;
            Some(password)
        }
        _ => return None,
    };
    let up = rate_field(m, "up")?;
    let down = rate_field(m, "down")?;
    Some(Hy2Opts {
        sni: tls.sni,
        insecure: tls.insecure,
        obfs,
        up_mbps: up,
        down_mbps: down,
    })
}

pub(super) struct TrojanOpts<'a> {
    sni: &'a str,
    insecure: bool,
    transport: TransportOpt<'a>,
}

pub(super) fn trojan_options<'a>(
    m: &'a Value,
    server: &'a str,
    sing: bool,
) -> Option<TrojanOpts<'a>> {
    let transport = transport_value(m, sing)?;
    if sing {
        if !allowed(
            m,
            &[
                "tag",
                "type",
                "server",
                "server_port",
                "password",
                "tls",
                "transport",
            ],
        ) {
            return None;
        }
        let tls = sing_tls(m, server, false)??;
        Some(TrojanOpts {
            sni: tls.sni,
            insecure: tls.insecure,
            transport,
        })
    } else {
        if !allowed(
            m,
            &[
                "name",
                "type",
                "server",
                "port",
                "password",
                "sni",
                "servername",
                "skip-cert-verify",
                "network",
                "ws-opts",
                "grpc-opts",
            ],
        ) {
            return None;
        }
        let (tls, tls_on) = clash_tls(m, server, false, true)?;
        if !tls_on {
            return None;
        }
        Some(TrojanOpts {
            sni: tls.sni,
            insecure: tls.insecure,
            transport,
        })
    }
}

pub(super) struct VmessOpts<'a> {
    tls: Option<SingTls<'a>>,
    transport: TransportOpt<'a>,
    cipher: &'static str,
}

pub(super) fn vmess_cipher(m: &Value, key: &str) -> Option<&'static str> {
    let raw = match m.get(key) {
        None | Some(Value::Null) => "auto".to_owned(),
        Some(Value::String(s)) => s.to_ascii_lowercase(),
        _ => return None,
    };
    let canonical = match raw.as_str() {
        "auto" => "auto",
        "aes-128-gcm" => "aes-128-gcm",
        "chacha20-poly1305" => "chacha20-poly1305",
        "none" | "zero" => "none",
        _ => return None,
    };
    Some(canonical)
}

pub(super) fn vmess_alter_id(m: &Value, sing: bool) -> Option<()> {
    let key = if sing { "alter_id" } else { "alterId" };
    match m.get(key) {
        None | Some(Value::Null) => Some(()),
        Some(Value::Number(n)) if n.as_u64() == Some(0) => Some(()),
        Some(Value::String(s)) if s.trim() == "0" => Some(()),
        _ => None,
    }
}

pub(super) fn vmess_legacy_alter_id(m: &Value, sing: bool) -> bool {
    let key = if sing { "alter_id" } else { "alterId" };
    match m.get(key) {
        Some(Value::Number(n)) => n.as_u64().is_some_and(|v| v > 0),
        Some(Value::String(s)) => s.trim().parse::<u64>().is_ok_and(|v| v > 0),
        _ => false,
    }
}

pub(super) fn vmess_options<'a>(
    m: &'a Value,
    server: &'a str,
    sing: bool,
) -> Option<VmessOpts<'a>> {
    let transport = transport_value(m, sing)?;
    if sing {
        if !allowed(
            m,
            &[
                "tag",
                "type",
                "server",
                "server_port",
                "uuid",
                "security",
                "alter_id",
                "tls",
                "transport",
            ],
        ) {
            return None;
        }
        let tls = sing_tls(m, server, false)?;
        let cipher = vmess_cipher(m, "security")?;
        vmess_alter_id(m, true)?;
        Some(VmessOpts {
            tls,
            transport,
            cipher,
        })
    } else {
        if !allowed(
            m,
            &[
                "name",
                "type",
                "server",
                "port",
                "uuid",
                "alterId",
                "cipher",
                "tls",
                "servername",
                "sni",
                "skip-cert-verify",
                "network",
                "ws-opts",
                "grpc-opts",
            ],
        ) {
            return None;
        }
        let (tls_info, tls_on) = clash_tls(m, server, false, false)?;
        let tls = tls_on.then_some(tls_info);
        let cipher = vmess_cipher(m, "cipher")?;
        vmess_alter_id(m, false)?;
        Some(VmessOpts {
            tls,
            transport,
            cipher,
        })
    }
}

pub(super) fn transport(options: TransportOpt<'_>) -> Option<Option<Transport>> {
    Some(match options {
        TransportOpt::None => None,
        TransportOpt::Ws(ws) => {
            let headers = &ws["headers"];
            let h = headers["Host"].as_str()?;
            let path = ws["path"].as_str()?;
            if !only(headers, &["Host"]) || !host(h) || h.contains(':') || !ws_path(path) {
                return None;
            }
            Some(Transport::Ws {
                host: h.into(),
                path: Secret::new(path.into()),
            })
        }
        TransportOpt::Grpc { service } => Some(Transport::Grpc {
            service: service.into(),
            authority: None,
        }),
    })
}

pub(super) fn parse_node(m: &Value, name: &str, sing: bool, dir: Option<&str>) -> Option<Node> {
    parse_node_info(m, name, sing, dir).map(|(node, _)| node)
}

pub(super) fn ss_cipher(m: &Value, sing: bool) -> Option<SsCipher> {
    let raw = m[if sing { "method" } else { "cipher" }].as_str()?;
    match raw.to_ascii_lowercase().as_str() {
        // Clash Meta/sing-box name for the same ChaCha20-Poly1305 AEAD cipher.
        "chacha20-ietf-poly1305" => Some(SsCipher::Chacha20Poly1305),
        other => other.parse().ok(),
    }
}

pub(super) fn ss_has_plugin(m: &Value) -> bool {
    ["plugin", "plugin-opts", "plugin_opts"]
        .iter()
        .any(|key| match m.get(*key) {
            None | Some(Value::Null) => false,
            Some(Value::String(s)) => !s.is_empty(),
            Some(_) => true,
        })
}

pub(super) fn parse_node_info(
    m: &Value,
    name: &str,
    sing: bool,
    dir: Option<&str>,
) -> Option<(Node, NodeSummary)> {
    let server = m["server"].as_str().filter(|s| host(s))?;
    let port = endpoint_port(m, sing)?;
    let endpoint = Server {
        host: server.into(),
        port,
    };
    let module_dir = dir.map(PathBuf::from);
    let ty = m["type"].as_str()?;
    if ty == "wireguard" {
        let keys = [
            "ip",
            "ipv6",
            "private-key",
            "public-key",
            "allowed-ips",
            "mtu",
            "persistent-keepalive",
            "pre-shared-key",
            "dns",
            "remote-dns-resolve",
        ];
        let mut opts = serde_json::Map::new();
        for (k, v) in m.as_object()? {
            if keys.contains(&k.as_str()) {
                opts.insert(k.clone(), v.clone());
            } else if !matches!(k.as_str(), "name" | "type" | "server" | "port" | "udp") {
                return None;
            }
        }
        let options: WireGuardOptions = serde_json::from_value(Value::Object(opts)).ok()?;
        if sing || opt_bool(m, "udp")? == Some(false) || !options.valid() {
            return None;
        }
        return named(
            name,
            NodeConfig::Wireguard {
                server: endpoint,
                options,
            },
        );
    }
    if matches!(ty, "ss" | "shadowsocks") {
        let cipher = ss_cipher(m, sing)?;
        let password = m["password"].as_str().filter(|s| text(s))?;
        let allowed_keys: &[&str] = if sing {
            &[
                "tag",
                "type",
                "server",
                "server_port",
                "method",
                "password",
                "plugin",
                "plugin_opts",
            ]
        } else {
            &[
                "name",
                "type",
                "server",
                "port",
                "cipher",
                "password",
                "plugin",
                "plugin-opts",
            ]
        };
        if !allowed(m, allowed_keys) || ss_has_plugin(m) {
            return None;
        }
        return named(
            name,
            NodeConfig::Shadowsocks {
                server: endpoint,
                cipher,
                password: Secret::new(password.into()),
                module_dir,
            },
        );
    }
    let config = match ty {
        "vless" => {
            let uuid = parse_uuid(m["uuid"].as_str()?)?;
            let opts = vless_options(m, server, sing)?;
            if !opts.tls && !server.parse::<IpAddr>().ok()?.is_loopback() {
                return None;
            }
            NodeConfig::Vless {
                server: endpoint,
                uuid: Secret::new(uuid.parse().ok()?),
                tls: opts
                    .tls
                    .then(|| tls(opts.tls_info.sni, opts.tls_info.insecure)),
                reality: match opts.tls_info.reality {
                    Some(r) => Some(Reality::parse(r.public_key, r.short_id).ok()?),
                    None => None,
                },
                flow: opts.flow.map(Into::into),
                transport: transport(opts.transport)?,
                module_dir,
            }
        }
        "hy2" | "hysteria2" => {
            let auth = hy2_password(m)?;
            let opts = hy2_options(m, server, sing)?;
            NodeConfig::Hysteria2 {
                server: endpoint,
                auth: Secret::new(auth.into()),
                tls: tls(opts.sni, opts.insecure),
                obfs: opts.obfs.map(|password| Secret::new(password.into())),
                up_mbps: opts.up_mbps,
                down_mbps: opts.down_mbps,
                module_dir,
            }
        }
        "trojan" => {
            let password = m["password"].as_str().filter(|s| text(s))?;
            let opts = trojan_options(m, server, sing)?;
            NodeConfig::Trojan {
                server: endpoint,
                password: Secret::new(password.into()),
                tls: tls(opts.sni, opts.insecure),
                transport: transport(opts.transport)?,
            }
        }
        "vmess" => {
            let uuid = parse_uuid(m["uuid"].as_str()?)?;
            let opts = vmess_options(m, server, sing)?;
            NodeConfig::Vmess {
                server: endpoint,
                uuid: Secret::new(uuid.parse().ok()?),
                cipher: opts.cipher.parse().ok()?,
                tls: opts.tls.map(|t| tls(t.sni, t.insecure)),
                transport: transport(opts.transport)?,
            }
        }
        _ => return None,
    };
    named(name, config)
}

pub(super) fn tls(sni: &str, insecure: bool) -> Tls {
    Tls {
        sni: Some(sni.into()),
        ca: None,
        insecure,
    }
}

pub(super) fn named(name: &str, config: NodeConfig) -> Option<(Node, NodeSummary)> {
    let summary = NodeSummary {
        name: name.into(),
        protocol: config.protocol(),
        udp: config.udp(),
        tls: config.tls().is_some(),
        ws: matches!(config.transport(), Some(Transport::Ws { .. })),
    };
    Some((
        Node {
            name: name.into(),
            config,
        },
        summary,
    ))
}
