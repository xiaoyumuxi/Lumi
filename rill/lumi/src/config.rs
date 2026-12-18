use serde_json::{Value, json};
use std::{collections::HashSet, env, fs, io, net::IpAddr, path::Path};

// Do not derive Debug: env contains credentials and possibly a private WS URL.
pub struct Node {
    pub name: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

const PROFILE: &str = "Rill: invalid or unsupported active profile";
const NODE: &str = "Rill: invalid or unsupported node";

// Value keeps the last duplicate key. Compare the number of object members
// before and after decoding, counting only JSON colons outside strings.
fn strict_json(raw: &str) -> Option<Value> {
    fn members(v: &Value) -> usize {
        match v {
            Value::Object(m) => m.len() + m.values().map(members).sum::<usize>(),
            Value::Array(a) => a.iter().map(members).sum(),
            _ => 0,
        }
    }
    let value = serde_json::from_str(raw).ok()?;
    let mut quoted = false;
    let mut count = 0;
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'\\' if quoted => {
                bytes.next();
            }
            b'"' => quoted = !quoted,
            b':' if !quoted => count += 1,
            _ => {}
        }
    }
    (count == members(&value)).then_some(value)
}

fn read(path: &Path) -> Result<Option<Value>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(m) if m.is_file() => {}
        _ => return Err("Rill: expected a readable configuration file".into()),
    }
    let raw = fs::read_to_string(path).map_err(|_| "Rill: cannot read configuration")?;
    strict_json(&raw)
        .map(Some)
        .ok_or_else(|| "Rill: invalid configuration JSON".into())
}

pub fn load(dir: &Path) -> Result<(Value, Vec<Value>), String> {
    let settings = read(&dir.join("settings.json"))?.unwrap_or_else(|| {
        json!({
            "engine":"rill", "mode":"global", "mixedPort":7890, "apiPort":9090,
            "systemProxy":false, "tunMode":false, "allowLan":false, "fakeIp":false,
            "dns":{"override":false}, "activeProfileId":""
        })
    });
    let profiles = match read(&dir.join("profiles.json"))? {
        None => Vec::new(),
        Some(Value::Array(items)) if items.iter().all(Value::is_object) => items,
        _ => return Err("Rill: invalid profiles.json".into()),
    };
    if !settings.is_object() {
        return Err("Rill: invalid settings.json".into());
    }
    Ok((settings, profiles))
}

fn only(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.keys().all(|k| keys.contains(&k.as_str())))
}

fn off(v: &Value, key: &str) -> bool {
    matches!(v.get(key), None | Some(Value::Bool(false)))
}

fn port(v: &Value) -> Option<u16> {
    u16::try_from(v.as_u64()?).ok().filter(|p| *p != 0)
}

pub fn validate(settings: &Value) -> Result<(), String> {
    // Keep dormant desktop preferences from the Go store, never forward them.
    if !only(
        settings,
        &[
            "engine",
            "mode",
            "tunMode",
            "tunStack",
            "strictRoute",
            "systemProxy",
            "systemProxyMode",
            "systemProxyBypass",
            "systemProxyGuard",
            "mixedPort",
            "apiPort",
            "tunMtu",
            "allowLan",
            "ipv6",
            "fakeIp",
            "logLevel",
            "delayTestUrl",
            "delayTestTimeout",
            "activeProfileId",
            "launchAtLogin",
            "silentStart",
            "dns",
            "shortcuts",
            "webdav",
            "autoSwitch",
            "directFallback",
            "backupNode",
            "exitRoute",
            "rules",
        ],
    ) {
        return Err(
            "Rill requires loopback mode without system proxy, TUN or FakeIP".into(),
        );
    }
    if !matches!(
        settings["mode"].as_str(),
        Some("global" | "rule" | "direct")
    ) {
        return Err("Rill requires a valid routing mode (global, rule or direct)".into());
    }
    if let Some(rules) = settings.get("rules")
        && !rules.is_null()
    {
        rill::router::parse_rules_value(rules)?;
    }
    let system_proxy = network_flag(settings, "systemProxy")?;
    let tun_mode = network_flag(settings, "tunMode")?;
    let _allow_lan = network_flag(settings, "allowLan")?;
    let fake_ip = network_flag(settings, "fakeIp")?;
    if system_proxy && !cfg!(any(target_os = "macos", target_os = "windows")) {
        return Err("当前平台不支持系统代理".into());
    }
    if tun_mode && !fake_ip {
        return Err("TUN 模式必须与 FakeIP 一同启用".into());
    }
    policy(settings)?;
    for route in rill::exit_route::parse_routes(&settings["exitRoute"])? {
        let Some(endpoint) = route.port else {
            continue;
        };
        if ["mixedPort", "apiPort"]
            .iter()
            .any(|key| port(&settings[*key]) == Some(endpoint))
        {
            return Err("Exit proxy port conflict".into());
        }
    }
    if let Some(dns) = settings.get("dns") {
        validate_dns(dns)?;
    }
    match (port(&settings["mixedPort"]), port(&settings["apiPort"])) {
        (Some(a), Some(b)) if a != b => Ok(()),
        _ => Err("Rill requires distinct valid mixed and API ports".into()),
    }
}

fn network_flag(settings: &Value, key: &str) -> Result<bool, String> {
    match settings.get(key) {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err("invalid network policy".into()),
    }
}

fn validate_ipv4_cidr(raw: &str) -> Result<(), String> {
    let (addr, prefix) = raw
        .trim()
        .split_once('/')
        .ok_or_else(|| "invalid dns fakeIpRange".to_string())?;
    let addr: std::net::Ipv4Addr = addr
        .parse()
        .map_err(|_| "invalid dns fakeIpRange".to_string())?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| "invalid dns fakeIpRange".to_string())?;
    if !(8..=32).contains(&prefix) {
        return Err("invalid dns fakeIpRange".into());
    }
    let mask = u32::MAX << (32 - prefix);
    let network = u32::from(addr) & mask;
    let broadcast = network | !mask;
    if (network as u64 + 3) > (broadcast as u64).saturating_sub(1) {
        return Err("invalid dns fakeIpRange".into());
    }
    Ok(())
}

fn validate_dns(dns: &Value) -> Result<(), String> {
    if !dns.is_object()
        || !only(
            dns,
            &[
                "override",
                "fakeIpRange",
                "directServer",
                "remoteServer",
                "hosts",
            ],
        )
    {
        return Err("invalid dns configuration".into());
    }
    let _ = network_flag(dns, "override")?;
    if let Some(range) = dns.get("fakeIpRange") {
        let raw = range
            .as_str()
            .ok_or_else(|| "invalid dns fakeIpRange".to_string())?;
        validate_ipv4_cidr(raw)?;
    }
    for key in ["directServer", "remoteServer"] {
        if let Some(value) = dns.get(key) {
            let raw = value
                .as_str()
                .ok_or_else(|| format!("invalid dns {key}"))?;
            let addr: std::net::SocketAddr = raw
                .parse()
                .map_err(|_| format!("invalid dns {key}"))?;
            if addr.port() == 0 {
                return Err(format!("invalid dns {key}"));
            }
        }
    }
    if let Some(hosts) = dns.get("hosts") {
        if hosts.is_null() {
            return Err("invalid dns hosts".into());
        }
        let list = hosts
            .as_array()
            .ok_or_else(|| "invalid dns hosts".to_string())?;
        if list.len() > 4096 {
            return Err("too many dns hosts".into());
        }
        for item in list {
            let entry = item
                .as_str()
                .ok_or_else(|| "invalid dns hosts".to_string())?;
            let (domain, ip) = entry
                .split_once('=')
                .ok_or_else(|| "invalid dns hosts".to_string())?;
            let domain = domain.trim();
            if domain.is_empty()
                || domain.len() > 253
                || !domain
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                || domain.split('.').any(str::is_empty)
            {
                return Err("invalid dns hosts".into());
            }
            ip.trim()
                .parse::<IpAddr>()
                .map_err(|_| "invalid dns hosts".to_string())?;
        }
    }
    Ok(())
}

fn text(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control)
}

fn valid_name(s: &str) -> bool {
    text(s)
        && s.len() <= 128
        && s.chars().any(char::is_alphanumeric)
        && s.chars()
            .all(|c| c.is_alphanumeric() || " -_.()".contains(c))
        && !matches!(
            s.to_ascii_lowercase().as_str(),
            "global"
                | "direct"
                | "reject"
                | "reject-drop"
                | "pass"
                | "compatible"
                | "__proto__"
                | "prototype"
                | "constructor"
                | "tostring"
                | "valueof"
                | "hasownproperty"
        )
}

fn host(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
        || (s.len() <= 253
            && s.bytes().any(|b| !b.is_ascii_digit() && b != b'.')
            && s.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
}

fn ws_path(path: &str) -> bool {
    let mut bytes = path.bytes();
    if bytes.next() != Some(b'/') {
        return false;
    }
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !(0..2).all(|_| bytes.next().is_some_and(|h| h.is_ascii_hexdigit())) {
                return false;
            }
        } else if !b.is_ascii_alphanumeric() && !b"._~!$&'()*+,;=:@/?-".contains(&b) {
            return false;
        }
    }
    true
}

fn environment(key: &str) -> Result<Option<String>, String> {
    env::var_os(key)
        .map(|v| v.into_string().map_err(|_| format!("invalid {key}")))
        .transpose()
}

/// Omitted fields mean strict, malformed fields never grant permission.
fn policy(settings: &Value) -> Result<(bool, bool, &str), String> {
    let flag = |key: &str| match settings.get(key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err("invalid network policy".to_owned()),
    };
    let switch = flag("autoSwitch")?;
    let backup = match settings.get("backupNode") {
        None => "",
        Some(Value::String(name)) if name.is_empty() || valid_name(name) => name,
        _ => return Err("invalid backup name".into()),
    };
    if switch && backup.is_empty() {
        return Err("select a backup node before enabling automatic switching".into());
    }
    Ok((switch, flag("directFallback")?, backup))
}

fn active<'a>(settings: &Value, profiles: &'a [Value]) -> Result<&'a Value, String> {
    let id = settings["activeProfileId"]
        .as_str()
        .filter(|s| text(s))
        .ok_or(PROFILE)?;
    let mut matches = profiles.iter().filter(|p| p["id"] == id);
    let profile = matches.next().ok_or(PROFILE)?;
    if matches.next().is_some() || !off(profile, "injectTailscale") {
        return Err(PROFILE.into());
    }
    Ok(profile)
}

pub fn selected(settings: &Value, profiles: &[Value]) -> Result<Node, String> {
    // A persisted choice belongs to its profile, never to the daemon process.
    let name = match active(settings, profiles)?.get("selectedNode") {
        Some(value) => Some(value.as_str().ok_or(NODE)?.to_owned()),
        None => environment("LUMI_RILL_NODE")?,
    };
    let dir = environment("LUMI_RILL_MODULE_DIR")?;
    let mut primary = select(settings, profiles, name.as_deref(), dir.as_deref())?;
    let (switch, direct, backup) = policy(settings)?;
    if !switch && !direct && settings["exitRoute"].is_null() {
        return Ok(primary);
    }
    let alternate = if switch {
        if primary.name == backup {
            return Err("backup must differ from primary".into());
        }
        let n = select(settings, profiles, Some(backup), dir.as_deref())?;
        Some(json!({"name":n.name,"args":n.args,"env":n.env}))
    } else {
        None
    };
    let fallback = direct.then(|| match dir.as_deref() {
        Some(path) => json!(["native-direct", "--module-dir", path]),
        None => json!(["direct"]),
    });
    // Resolve references only from the active profile. The UI never supplies
    // executable driver arguments, module paths, or alternate credentials.
    let mut names = HashSet::new();
    let mut routes = Vec::new();
    for route in rill::exit_route::parse_routes(&settings["exitRoute"])? {
        if let Some(name) = route.node
            && names.insert(name.clone())
        {
            let n = select(settings, profiles, Some(&name), dir.as_deref())?;
            routes.push(json!({"name":n.name,"args":n.args,"env":n.env}));
        }
    }
    let plan =
        json!({"routeNodes":routes,"autoSwitch":switch,"directFallback":direct,"backup":alternate,"direct":fallback,"exitRoute":settings["exitRoute"]})
            .to_string();
    if plan.len() > 16384 {
        return Err("failover configuration too large".into());
    }
    primary.args.push("--lumi-failover".into());
    primary.env.push(("RILL_LUMI_PLAN".into(), plan));
    Ok(primary)
}

/// Build the bounded multi-node outbound pool document handed to Rill through
/// `--lumi-pool-stdin`. Every usable node of the active profile is parsed with
/// the same validation, module dir and credential isolation rules as
/// `selected`; each node keeps only its own credentials. The primary is always present.
pub fn pool_nodes(settings: &Value, profiles: &[Value], primary: &Node) -> Result<Value, String> {
    const POOL_LIMIT: usize = 2 * 1024 * 1024;
    let dir = environment("LUMI_RILL_MODULE_DIR")?;
    if dir
        .as_deref()
        .is_some_and(|d| !text(d) || !Path::new(d).is_absolute())
    {
        return Err("Rill requires an absolute LUMI_RILL_MODULE_DIR".into());
    }
    let profile = active(settings, profiles)?;
    let raw = profile["rawConfig"].as_str().ok_or(PROFILE)?;
    let format = profile["format"].as_str().ok_or(PROFILE)?;
    let sing = format.eq_ignore_ascii_case("sing-box");
    let (root, list, key) = if sing {
        (strict_json(raw), "outbounds", "tag")
    } else if format.eq_ignore_ascii_case("clash") {
        (clash(raw), "proxies", "name")
    } else {
        return Err(PROFILE.into());
    };
    let root = root.ok_or(PROFILE)?;
    if root.get("dns").is_some() {
        return Err(PROFILE.into());
    }
    let items = root[list].as_array().ok_or(PROFILE)?;
    let mut seen = HashSet::new();
    let mut duplicates = HashSet::new();
    for item in items {
        if !item.is_object() {
            return Err(PROFILE.into());
        }
        if let Some(v) = item.get(key) {
            let name = v.as_str().filter(|s| !s.is_empty()).ok_or(PROFILE)?;
            if !seen.insert(name) {
                duplicates.insert(name);
            }
        }
    }
    let mut nodes = Vec::new();
    let mut present = false;
    for item in items {
        let Some(name) = item[key].as_str() else {
            continue;
        };
        if !valid_name(name) || duplicates.contains(name) {
            continue;
        }
        let Some(node) = parse_node(item, name, sing, dir.as_deref()) else {
            continue;
        };
        if node.name == primary.name {
            present = true;
        }
        nodes.push(json!({"name":node.name,"args":node.args,"env":node.env}));
    }
    if !present {
        // `selected` already validated the primary; re-parse its own entry so
        // failover-only arguments never leak into the pool document.
        let found = items
            .iter()
            .find(|item| item[key].as_str() == Some(primary.name.as_str()))
            .and_then(|item| parse_node(item, &primary.name, sing, dir.as_deref()));
        match found {
            Some(node) => {
                present = true;
                nodes.push(json!({"name":node.name,"args":node.args,"env":node.env}));
            }
            None => return Err(NODE.into()),
        }
    }
    debug_assert!(present);
    let pool = json!({"primary": primary.name, "nodes": nodes});
    if pool.to_string().len() > POOL_LIMIT {
        return Err("Rill pool configuration too large".into());
    }
    Ok(pool)
}

/// Build the pool document including the compiled routing configuration and
/// only the referenced `.rrs` rule sets. Global mode with no rules omits
/// `routing` entirely so existing startup documents stay unchanged.
pub fn pool_document(
    settings: &Value,
    profiles: &[Value],
    primary: &Node,
    data_dir: &Path,
) -> Result<Value, String> {
    const POOL_LIMIT: usize = 2 * 1024 * 1024;
    let mut pool = pool_nodes(settings, profiles, primary)?;
    let mode = rill::router::RoutingMode::parse(
        settings["mode"].as_str().unwrap_or("global"),
    )
    .map_err(str::to_string)?;
    let rules = match settings.get("rules") {
        Some(value) if !value.is_null() => value.clone(),
        _ => json!([]),
    };
    let specs = rill::router::parse_rules_value(&rules)?;
    if !(mode == rill::router::RoutingMode::Global && specs.is_empty()) {
        let (sets, encoded) = crate::rulesets::load_referenced(data_dir, &specs)?;
        rill::router::RulePlan::compile(mode, &specs, &sets)?;
        pool["routing"] = json!({
            "mode": mode.as_str(),
            "rules": rules,
            "ruleSets": encoded,
        });
    }
    if let Some(dns) = pool_dns(settings) {
        pool["dns"] = dns;
    }
    if pool.to_string().len() > POOL_LIMIT {
        return Err("Rill pool configuration too large".into());
    }
    Ok(pool)
}

/// Build the `dns` block forwarded to `rill` through `--lumi-pool-stdin`.
/// Only emitted when FakeIP, TUN or DNS override is enabled.
fn pool_dns(settings: &Value) -> Option<Value> {
    let fake_ip = settings["fakeIp"] == true;
    let tun_mode = settings["tunMode"] == true;
    let dns = settings.get("dns").and_then(Value::as_object);
    let override_on = dns
        .and_then(|d| d.get("override"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !(fake_ip || tun_mode || override_on) {
        return None;
    }
    let mut out = serde_json::Map::new();
    out.insert("fakeIp".into(), json!(fake_ip || tun_mode));
    if let Some(range) = dns.and_then(|d| d.get("fakeIpRange")).and_then(Value::as_str) {
        out.insert("fakeIpRange".into(), json!(range));
    }
    for key in ["directServer", "remoteServer"] {
        if let Some(value) = dns.and_then(|d| d.get(key)).and_then(Value::as_str) {
            out.insert(key.into(), json!(value));
        }
    }
    if let Some(list) = dns.and_then(|d| d.get("hosts")).and_then(Value::as_array) {
        let mut hosts = serde_json::Map::new();
        for entry in list.iter().filter_map(Value::as_str) {
            if let Some((domain, ip)) = entry.split_once('=') {
                let domain = domain.trim().to_ascii_lowercase();
                let ip = ip.trim().to_string();
                match hosts.get_mut(&domain) {
                    None => {
                        hosts.insert(domain, json!(ip));
                    }
                    Some(slot) => match slot {
                        Value::String(first) => {
                            let first = first.clone();
                            *slot = Value::Array(vec![json!(first), json!(ip)]);
                        }
                        Value::Array(items) => items.push(json!(ip)),
                        _ => {}
                    },
                }
            }
        }
        if !hosts.is_empty() {
            out.insert("hosts".into(), Value::Object(hosts));
        }
    }
    Some(Value::Object(out))
}

fn clash(raw: &str) -> Option<Value> {
    // serde_yaml_ng resolves aliases before returning Value. Reject YAML node
    // properties up front; never expand merges or interpret explicit tags.
    // Also exclude noncanonical port and boolean spellings before the
    // deserializer normalizes them to indistinguishable integers/booleans.
    if raw
        .split(|c: char| c.is_whitespace() || "[]{},:".contains(c))
        .any(|word| {
            word.starts_with(['&', '*', '!'])
                || matches!(word, "True" | "TRUE" | "False" | "FALSE")
                || word
                    .strip_prefix('+')
                    .is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()))
                || ["0x", "0b", "0o"].iter().any(|p| {
                    word.strip_prefix(p)
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_hexdigit()))
                })
        })
    {
        return None;
    }
    let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(raw).ok()?;
    fn ordinary(v: &serde_yaml_ng::Value) -> bool {
        use serde_yaml_ng::Value as Y;
        match v {
            Y::Mapping(m) => m
                .iter()
                .all(|(k, v)| k.as_str().is_some_and(|k| k != "<<") && ordinary(v)),
            Y::Sequence(a) => a.iter().all(ordinary),
            Y::Tagged(_) => false,
            _ => true,
        }
    }
    if !ordinary(&yaml) {
        return None;
    }
    serde_json::to_value(yaml).ok()
}

fn select(
    settings: &Value,
    profiles: &[Value],
    requested: Option<&str>,
    dir: Option<&str>,
) -> Result<Node, String> {
    if dir.is_some_and(|d| !text(d) || !Path::new(d).is_absolute()) {
        return Err("Rill requires an absolute LUMI_RILL_MODULE_DIR".into());
    }
    if requested.is_some_and(|s| !valid_name(s)) {
        return Err(NODE.into());
    }
    let profile = active(settings, profiles)?;
    let raw = profile["rawConfig"].as_str().ok_or(PROFILE)?;
    let format = profile["format"].as_str().ok_or(PROFILE)?;
    let sing = format.eq_ignore_ascii_case("sing-box");
    let (root, list, key) = if sing {
        (strict_json(raw), "outbounds", "tag")
    } else if format.eq_ignore_ascii_case("clash") {
        (clash(raw), "proxies", "name")
    } else {
        return Err(PROFILE.into());
    };
    let root = root.ok_or(PROFILE)?;
    if root.get("dns").is_some() {
        return Err(PROFILE.into());
    }
    let items = root[list].as_array().ok_or(PROFILE)?;
    if requested.is_none() && items.len() != 1 {
        return Err("Multiple or missing nodes: set LUMI_RILL_NODE explicitly".into());
    }
    let mut seen = HashSet::new();
    let mut duplicates = HashSet::new();
    for item in items {
        if !item.is_object() {
            return Err(PROFILE.into());
        }
        if let Some(v) = item.get(key) {
            let name = v.as_str().filter(|s| !s.is_empty()).ok_or(PROFILE)?;
            if !seen.insert(name) {
                duplicates.insert(name);
            }
        }
    }
    for item in items {
        let Some(name) = item[key].as_str() else {
            continue;
        };
        if !valid_name(name) || requested.is_some_and(|s| s != name) {
            continue;
        }
        if let Some(node) = parse_node(item, name, sing, dir) {
            if duplicates.contains(name) {
                return Err("Rill: ambiguous node name".into());
            }
            return Ok(node);
        }
    }
    Err(NODE.into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSummary {
    pub name: String,
    pub protocol: &'static str,
    pub udp: bool,
    pub tls: bool,
    pub ws: bool,
}

fn summaries(profile: &Value) -> Result<Vec<NodeSummary>, String> {
    let raw = profile["rawConfig"].as_str().ok_or(PROFILE)?;
    let format = profile["format"].as_str().ok_or(PROFILE)?;
    let sing = format.eq_ignore_ascii_case("sing-box");
    let (root, list, key) = if sing {
        (strict_json(raw), "outbounds", "tag")
    } else if format.eq_ignore_ascii_case("clash") {
        (clash(raw), "proxies", "name")
    } else {
        return Err(PROFILE.into());
    };
    let root = root.ok_or(PROFILE)?;
    if root.get("dns").is_some() {
        return Err(PROFILE.into());
    }
    let items = root[list].as_array().ok_or(PROFILE)?;
    let mut seen = HashSet::new();
    for item in items {
        if !item.is_object() {
            return Err(PROFILE.into());
        }
        if let Some(v) = item.get(key) {
            let name = v.as_str().filter(|s| !s.is_empty()).ok_or(PROFILE)?;
            if !seen.insert(name) {
                return Err("Rill: ambiguous node name".into());
            }
        }
    }
    Ok(items
        .iter()
        .filter_map(|item| {
            let name = item[key].as_str()?;
            if !valid_name(name) {
                return None;
            }
            parse_node_info(item, name, sing, None).map(|(_, summary)| summary)
        })
        .collect())
}

/// Safe node metadata for the UI: never contains endpoints or credentials.
pub fn list_nodes(profile: &Value) -> Result<Vec<NodeSummary>, String> {
    summaries(profile)
}

#[allow(dead_code)]
pub fn count_nodes(raw: &str, format: &str) -> usize {
    summaries(&json!({"rawConfig": raw, "format": format}))
        .map(|nodes| nodes.len())
        .unwrap_or(0)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedNode {
    pub name: String,
    pub protocol: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportReport {
    pub format: &'static str,
    pub accepted: Vec<NodeSummary>,
    pub skipped: Vec<SkippedNode>,
    pub warnings: Vec<String>,
    pub sanitized_payload: String,
}

fn display_text(s: &str, max: usize) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if ch.is_control() || ch == '\u{feff}' {
            continue;
        }
        if out.len() + ch.len_utf8() > max {
            break;
        }
        out.push(ch);
    }
    out
}

fn protocol_label(s: &str) -> String {
    let label: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(32)
        .collect();
    if label.is_empty() {
        "unknown".into()
    } else {
        label
    }
}

/// Tolerant import inspection: validate every node strictly, but report and
/// skip unsupported/unsafe entries instead of rejecting the whole document.
/// Never echoes credentials, passwords or private paths in skip reasons.
pub fn inspect_import(raw: &str) -> Result<ImportReport, String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err(PROFILE.into());
    }
    let root = if trimmed.starts_with('{') {
        strict_json(trimmed)
    } else {
        clash(trimmed)
    }
    .ok_or(PROFILE)?;
    let sing = root.get("outbounds").is_some();
    let format = if sing { "sing-box" } else { "Clash" };
    let (list, key) = if sing {
        ("outbounds", "tag")
    } else {
        ("proxies", "name")
    };
    let items = root[list].as_array().ok_or(PROFILE)?;
    let mut warnings = Vec::new();
    if root.get("dns").is_some_and(|v| !v.is_null()) {
        warnings.push("已忽略配置中的 DNS 段（Rill 暂不支持 DNS 覆写）".to_owned());
    }
    if ["rules", "proxy-groups", "route"]
        .iter()
        .any(|k| root.get(*k).is_some_and(|v| !v.is_null()))
    {
        warnings.push("已忽略订阅内分流规则/策略组（当前仅导入节点）".to_owned());
    }
    if ["port", "inbounds"]
        .iter()
        .any(|k| root.get(*k).is_some_and(|v| !v.is_null()))
    {
        warnings.push("已忽略配置中的监听端口或入站段（当前仅导入节点）".to_owned());
    }
    let mut accepted = Vec::new();
    let mut skipped = Vec::new();
    let mut clean_items = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        if !item.is_object() {
            skipped.push(SkippedNode {
                name: String::new(),
                protocol: "unknown".into(),
                reason: "节点配置格式无效".into(),
            });
            continue;
        }
        let raw_name = item[key].as_str().unwrap_or("");
        let name = display_text(raw_name, 128);
        let protocol = protocol_label(item["type"].as_str().unwrap_or(""));
        let ty = item["type"].as_str().unwrap_or("");
        if !matches!(ty, "vless" | "hy2" | "hysteria2" | "ss" | "shadowsocks") {
            skipped.push(SkippedNode {
                name,
                protocol: protocol.clone(),
                reason: format!("暂不支持协议 {protocol}"),
            });
            continue;
        }
        if matches!(ty, "ss" | "shadowsocks") {
            if ss_has_plugin(item) {
                skipped.push(SkippedNode {
                    name,
                    protocol: protocol.clone(),
                    reason: "暂不支持 Shadowsocks 插件".into(),
                });
                continue;
            }
            if ss_cipher(item, sing).is_none() {
                skipped.push(SkippedNode {
                    name,
                    protocol: protocol.clone(),
                    reason: "不支持的 Shadowsocks 加密方式（仅支持 AEAD）".into(),
                });
                continue;
            }
        }
        let insecure = item.get("skip-cert-verify") == Some(&Value::Bool(true))
            || item
                .get("tls")
                .and_then(|t| t.get("insecure"))
                == Some(&Value::Bool(true));
        if insecure {
            skipped.push(SkippedNode {
                name,
                protocol,
                reason: "不安全选项：不允许跳过证书校验".into(),
            });
            continue;
        }
        if raw_name.is_empty() || !valid_name(raw_name) {
            skipped.push(SkippedNode {
                name,
                protocol,
                reason: "节点名称不合法".into(),
            });
            continue;
        }
        if seen.contains(raw_name) {
            skipped.push(SkippedNode {
                name,
                protocol,
                reason: "节点名称重复，已跳过".into(),
            });
            continue;
        }
        let tls_enabled = if sing {
            item.get("tls").and_then(|t| t.get("enabled")) == Some(&Value::Bool(true))
        } else {
            item.get("tls") == Some(&Value::Bool(true))
        };
        if ty == "vless" && !tls_enabled {
            let loopback = item["server"]
                .as_str()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.is_loopback());
            if !loopback {
                skipped.push(SkippedNode {
                    name,
                    protocol,
                    reason: "不安全选项：非本机地址必须启用 TLS".into(),
                });
                continue;
            }
        }
        if let Some((_, summary)) = parse_node_info(item, raw_name, sing, None) {
            seen.insert(raw_name.to_owned());
            accepted.push(summary);
            clean_items.push(item.clone());
        } else {
            skipped.push(SkippedNode {
                name,
                protocol,
                reason: "包含当前 Rill 暂不支持的传输或参数".into(),
            });
        }
    }
    let sanitized_payload = if sing {
        json!({"outbounds": clean_items}).to_string()
    } else {
        json!({"proxies": clean_items}).to_string()
    };
    Ok(ImportReport {
        format,
        accepted,
        skipped,
        warnings,
        sanitized_payload,
    })
}

/// Unlike desktop selection, validate every entry and reject extra policy.
/// Pair each node with a standalone profile suitable for private storage.
#[allow(dead_code)]
pub fn subscription(raw: &str) -> Result<Vec<(Node, Value)>, String> {
    let root = if raw.trim_start().starts_with('{') {
        strict_json(raw)
    } else {
        clash(raw)
    }
    .ok_or(PROFILE)?;
    let sing = root.get("outbounds").is_some();
    let (list, key) = if sing {
        ("outbounds", "tag")
    } else {
        ("proxies", "name")
    };
    let items = root[list].as_array().ok_or(PROFILE)?;
    if items.is_empty() || !only(&root, &[list]) {
        return Err(PROFILE.into());
    }
    let mut seen = HashSet::new();
    items
        .iter()
        .map(|item| {
            let name = item[key].as_str().filter(|s| valid_name(s)).ok_or(NODE)?;
            if !seen.insert(name) {
                return Err("Rill: ambiguous node name".into());
            }
            let node = parse_node(item, name, sing, None).ok_or(NODE)?;
            Ok((node, json!({(list): [item]})))
        })
        .collect()
}

struct Transport<'a> {
    sni: Option<&'a str>,
    ws: Option<&'a Value>,
}

fn sing_options<'a>(m: &'a Value, server: &'a str, hy: bool) -> Option<Transport<'a>> {
    let allowed: &[&str] = if hy {
        &["tag", "type", "server", "server_port", "password", "tls"]
    } else {
        &[
            "tag",
            "type",
            "server",
            "server_port",
            "uuid",
            "tls",
            "transport",
        ]
    };
    if !only(m, allowed) {
        return None;
    }
    let tls = &m["tls"];
    let sni = if m.get("tls").is_none() || (only(tls, &["enabled"]) && tls["enabled"] == false) {
        None
    } else {
        if !only(tls, &["enabled", "server_name", "insecure"])
            || tls["enabled"] != true
            || !off(tls, "insecure")
        {
            return None;
        }
        Some(tls.get("server_name").map_or(Some(server), Value::as_str)?)
    };
    let ws = m.get("transport");
    if ws.is_some_and(|w| !only(w, &["type", "path", "headers"]) || w["type"] != "ws") {
        return None;
    }
    Some(Transport { sni, ws })
}

fn clash_options<'a>(m: &'a Value, server: &'a str, hy: bool) -> Option<Transport<'a>> {
    if !off(m, "skip-cert-verify") {
        return None;
    }
    if hy {
        if !only(
            m,
            &[
                "name",
                "type",
                "server",
                "port",
                "password",
                "sni",
                "skip-cert-verify",
            ],
        ) {
            return None;
        }
        return Some(Transport {
            sni: Some(m.get("sni").map_or(Some(server), Value::as_str)?),
            ws: None,
        });
    }
    if !only(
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
        ],
    ) {
        return None;
    }
    let sni = match (m.get("tls"), m.get("servername"), m.get("sni")) {
        (None | Some(Value::Bool(false)), None, None) if m.get("skip-cert-verify").is_none() => {
            None
        }
        (Some(Value::Bool(true)), None, None) => Some(server),
        (Some(Value::Bool(true)), Some(s), None) | (Some(Value::Bool(true)), None, Some(s)) => {
            Some(s.as_str()?)
        }
        _ => return None,
    };
    let ws = m.get("ws-opts");
    match m.get("network").map_or(Some("tcp"), Value::as_str)? {
        "tcp" if ws.is_none() => {}
        "ws" if only(ws?, &["path", "headers"]) => {}
        _ => return None,
    }
    Some(Transport { sni, ws })
}

fn parse_node(m: &Value, name: &str, sing: bool, dir: Option<&str>) -> Option<Node> {
    parse_node_info(m, name, sing, dir).map(|(node, _)| node)
}

const SS_CIPHERS: [&str; 3] = ["aes-256-gcm", "aes-128-gcm", "chacha20-poly1305"];

fn ss_cipher(m: &Value, sing: bool) -> Option<String> {
    let raw = m[if sing { "method" } else { "cipher" }].as_str()?;
    let normalized = raw.to_ascii_lowercase();
    SS_CIPHERS.contains(&normalized.as_str()).then_some(normalized)
}

fn ss_has_plugin(m: &Value) -> bool {
    ["plugin", "plugin-opts", "plugin_opts"]
        .iter()
        .any(|key| match m.get(*key) {
            None | Some(Value::Null) => false,
            Some(Value::String(s)) => !s.is_empty(),
            Some(_) => true,
        })
}

fn parse_node_info(
    m: &Value,
    name: &str,
    sing: bool,
    dir: Option<&str>,
) -> Option<(Node, NodeSummary)> {
    let server = m["server"].as_str().filter(|s| host(s))?;
    let port = port(&m[if sing { "server_port" } else { "port" }])?;
    let endpoint = if server.contains(':') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    };
    let ty = m["type"].as_str()?;
    if matches!(ty, "ss" | "shadowsocks") {
        let cipher = ss_cipher(m, sing)?;
        let password = m["password"].as_str().filter(|s| text(s))?;
        let allowed: &[&str] = if sing {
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
        if !only(m, allowed) || ss_has_plugin(m) {
            return None;
        }
        let mut args = match dir {
            Some(d) => vec![
                "native-ss".to_string(),
                "--module-dir".into(),
                d.into(),
            ],
            None => vec!["ss".to_string()],
        };
        args.extend([
            "--server".into(),
            endpoint,
            "--cipher".into(),
            cipher,
        ]);
        return Some((
            Node {
                name: name.into(),
                args,
                env: vec![("RILL_SS_PASSWORD".into(), password.into())],
            },
            NodeSummary {
                name: name.into(),
                protocol: "Shadowsocks",
                udp: true,
                tls: false,
                ws: false,
            },
        ));
    }
    let (protocol, key, auth) = match ty {
        "vless" => {
            let s = m["uuid"].as_str()?;
            let id = uuid::Uuid::parse_str(s).ok()?;
            if id.is_nil() || !id.to_string().eq_ignore_ascii_case(s) {
                return None;
            }
            ("vless", "RILL_VLESS_UUID", s)
        }
        "hy2" | "hysteria2" => (
            "hy2",
            "RILL_HY2_AUTH",
            m["password"].as_str().filter(|s| text(s))?,
        ),
        _ => return None,
    };
    let hy = protocol == "hy2";
    let transport = if sing {
        sing_options(m, server, hy)?
    } else {
        clash_options(m, server, hy)?
    };
    let mut args = match dir {
        Some(d) => vec![
            format!("native-{protocol}"),
            "--module-dir".into(),
            d.into(),
        ],
        None => vec![protocol.into()],
    };
    args.extend(["--server".into(), endpoint]);
    match transport.sni {
        Some(s) if host(s) => args.extend(["--sni".into(), s.into()]),
        None if !hy && transport.ws.is_none() && server.parse::<IpAddr>().ok()?.is_loopback() => {
            args.push("--plain".into())
        }
        _ => return None,
    }
    let mut env = vec![(key.into(), auth.into())];
    if let Some(ws) = transport.ws {
        let headers = &ws["headers"];
        let h = headers["Host"].as_str()?;
        let path = ws["path"].as_str()?;
        if !only(headers, &["Host"]) || !host(h) || h.contains(':') || !ws_path(path) {
            return None;
        }
        args.extend(["--ws-host".into(), h.into(), "--ws-path-env".into()]);
        env.push(("RILL_WS_PATH".into(), path.into()));
    }
    let summary = NodeSummary {
        name: name.into(),
        protocol: if hy { "Hysteria2" } else { "VLESS" },
        udp: hy || transport.ws.is_none(),
        tls: transport.sni.is_some(),
        ws: transport.ws.is_some(),
    };
    Some((
        Node {
            name: name.into(),
            args,
            env,
        },
        summary,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_defaults_and_permissions() {
        assert_eq!(policy(&json!({})).unwrap(), (false, false, ""));
        for v in [
            json!({"autoSwitch":true}),
            json!({"autoSwitch":1}),
            json!({"directFallback":"true"}),
            json!({"backupNode":"DIRECT"}),
            json!({"directFallback":null}),
        ] {
            assert!(policy(&v).is_err())
        }
        for a in [true, false] {
            for b in [true, false] {
                assert_eq!(
                    policy(&json!({"autoSwitch":a,"directFallback":b,"backupNode":"B"})).unwrap(),
                    (a, b, "B")
                )
            }
        }
    }
    const PLAIN: &str = "proxies: [{name: demo, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}]";
    const WS: &str = "proxies:
  - {name: ignored, type: direct}
  - name: demo
    type: vless
    server: edge.example
    port: 8443
    uuid: 11111111-2222-4333-8444-555555555555
    tls: true
    servername: tls.example
    network: ws
    ws-opts: {path: '/private?t=abc%20d', headers: {Host: ws.example}}";
    const HY: &str = r#"{"outbounds":[{"tag":"demo","type":"hysteria2","server":"::1","server_port":443,"password":"synthetic-auth","tls":{"enabled":true,"server_name":"tls.example"}}]}"#;

    fn profile(raw: &str) -> Value {
        let format = if raw.starts_with('{') {
            "sing-box"
        } else {
            "Clash"
        };
        json!({"id":"p", "format":format, "rawConfig":raw})
    }

    fn pick(raw: &str, name: Option<&str>) -> Result<Node, String> {
        select(&json!({"activeProfileId":"p"}), &[profile(raw)], name, None)
    }

    #[test]
    fn read_only_defaults_and_invalid_files() {
        let dir = env::temp_dir().join(format!(
            "lumi-config-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let (settings, profiles) = load(&dir).unwrap();
        validate(&settings).unwrap();
        assert!(profiles.is_empty() && fs::read_dir(&dir).unwrap().next().is_none());
        let path = dir.join("settings.json");
        let bad = r#"{"mode":"rule","m\u006fde":"global"}"#;
        fs::write(&path, bad).unwrap();
        assert!(load(&dir).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), bad);
        fs::write(&path, r#"{"mode":"rule"}"#).unwrap();
        fs::write(dir.join("profiles.json"), "{}").unwrap();
        assert!(load(&dir).is_err());
        fs::write(dir.join("profiles.json"), json!([profile(HY)]).to_string()).unwrap();
        let (settings, profiles) = load(&dir).unwrap();
        assert!(settings == json!({"mode":"rule"}) && profiles == [profile(HY)]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn global_loopback_only() {
        let base = json!({"mode":"global", "mixedPort":1, "apiPort":65535});
        validate(&base).unwrap();
        for mode in ["global", "rule", "direct"] {
            let mut s = base.clone();
            s["mode"] = json!(mode);
            validate(&s).unwrap();
        }
        for patch in [
            json!({"mode":"invalid"}),
            json!({"mode":1}),
            json!({"mode":null}),
            json!({"rules":{}}),
            json!({"rules":[{"type":"DOMAIN","payload":"a.com","target":"DIRECT","extra":1}]}),
            json!({"mixedPort":65535}),
            json!({"apiPort":0}),
            json!({"mixedPort":65536}),
            json!({"apiPort":"9000"}),
            json!({"systemProxy":"false"}),
            json!({"allowLan":1}),
            json!({"fakeIp":"yes"}),
            json!({"tunMode":true}),
            json!({"systemProxy":true,"tunMode":true,"fakeIp":false}),
            json!({"dns":{"override":"yes"}}),
            json!({"dns":{"hosts":["bad-entry"]}}),
            json!({"dns":{"hosts":[{"a":"b"}]}}),
            json!({"dns":{"hosts":["a.invalid=not-an-ip"]}}),
            json!({"dns":{"fakeIpRange":"nope"}}),
            json!({"dns":{"directServer":"1.1.1.1"}}),
            json!({"dns":{"unknown":true}}),
            json!({"bindAddress":"0.0.0.0"}),
        ] {
            let mut s = base.clone();
            s.as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            assert!(validate(&s).is_err());
        }
    }

    #[test]
    fn network_stack_flags_validation_and_pool_dns() {
        let base = json!({"mode":"global", "mixedPort":7890, "apiPort":9090});
        let mut s = base.clone();
        s["allowLan"] = json!(true);
        validate(&s).unwrap();
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            let mut p = base.clone();
            p["systemProxy"] = json!(true);
            validate(&p).unwrap();
        } else {
            let mut p = base.clone();
            p["systemProxy"] = json!(true);
            assert!(validate(&p).is_err());
        }
        let mut tun = base.clone();
        tun["tunMode"] = json!(true);
        tun["fakeIp"] = json!(true);
        tun["dns"] = json!({
            "override": true,
            "fakeIpRange": "198.18.0.0/15",
            "directServer": "192.0.2.53:5353",
            "remoteServer": "198.51.100.53:53",
            "hosts": ["local.invalid=192.0.2.10", "dual.invalid=192.0.2.11"]
        });
        validate(&tun).unwrap();
        let mut bad = base.clone();
        bad["tunMode"] = json!(true);
        bad["fakeIp"] = json!(false);
        assert_eq!(
            validate(&bad).unwrap_err(),
            "TUN 模式必须与 FakeIP 一同启用"
        );
        let mut implicit_off = base.clone();
        implicit_off["tunMode"] = json!(true);
        assert!(validate(&implicit_off).is_err());

        // Pool document only forwards DNS when FakeIP/TUN/override is enabled.
        assert!(pool_dns(&base).is_none());
        let dns = pool_dns(&tun).unwrap();
        assert_eq!(dns["fakeIp"], json!(true));
        assert_eq!(dns["fakeIpRange"], json!("198.18.0.0/15"));
        assert_eq!(dns["directServer"], json!("192.0.2.53:5353"));
        assert_eq!(dns["remoteServer"], json!("198.51.100.53:53"));
        assert_eq!(dns["hosts"]["local.invalid"], json!("192.0.2.10"));
        assert_eq!(dns["hosts"]["dual.invalid"], json!("192.0.2.11"));
        let mut override_only = base.clone();
        override_only["dns"] = json!({"override": true, "hosts": ["local.invalid=192.0.2.10"]});
        let dns = pool_dns(&override_only).unwrap();
        assert_eq!(dns["fakeIp"], json!(false));
        assert_eq!(dns["hosts"]["local.invalid"], json!("192.0.2.10"));
    }

    #[test]
    fn require_explicit_choice_for_multiple_entries() {
        let s = json!({"activeProfileId":"p"});
        let profiles = [json!({"id":"other"}), profile(WS)];
        assert!(select(&s, &profiles, None, None).is_err());
        let n = select(&s, &profiles, Some("demo"), None).unwrap();
        assert_eq!(n.name, "demo");
        assert!(
            n.args
                == [
                    "vless",
                    "--server",
                    "edge.example:8443",
                    "--sni",
                    "tls.example",
                    "--ws-host",
                    "ws.example",
                    "--ws-path-env"
                ]
        );
        assert!(
            n.env.len() == 2
                && n.env[0].0 == "RILL_VLESS_UUID"
                && n.env[1].0 == "RILL_WS_PATH"
                && n.env[1].1 == "/private?t=abc%20d"
        );
        for name in ["", "Demo", "ignored", "DIRECT", "constructor"] {
            assert!(pick(WS, Some(name)).is_err());
        }
        assert!(pick("proxies: [{name: local, type: direct}]", None).is_err());
        assert!(pick(&WS.replace("ignored", "demo"), None).is_err());
        assert!(select(&s, &[profile(HY), profile(WS)], None, None).is_err());
        assert!(select(&s, &profiles[..1], None, None).is_err());
        let mut injected = profile(WS);
        injected["injectTailscale"] = json!(true);
        assert!(select(&s, &[injected], None, None).is_err());
    }

    #[test]
    fn plain_and_signed_hy2() {
        assert!(
            pick(PLAIN, Some("demo")).unwrap().args
                == ["vless", "--server", "127.0.0.1:443", "--plain"]
        );
        let s = json!({"activeProfileId":"p"});
        let profiles = [profile(HY)];
        let dir = if cfg!(windows) {
            r"C:\modules"
        } else {
            "/modules"
        };
        let n = select(&s, &profiles, Some("demo"), Some(dir)).unwrap();
        assert!(
            n.args
                == [
                    "native-hy2",
                    "--module-dir",
                    dir,
                    "--server",
                    "[::1]:443",
                    "--sni",
                    "tls.example"
                ]
        );
        assert!(
            n.env.len() == 1 && n.env[0].0 == "RILL_HY2_AUTH" && n.env[0].1 == "synthetic-auth"
        );
        assert!(select(&s, &profiles, None, Some("relative")).is_err());
        assert!(pick("proxies: [{name: demo, type: hy2, server: edge.example, port: 443, password: example}]", None).unwrap().args == ["hy2", "--server", "edge.example:443", "--sni", "edge.example"]);
    }

    #[test]
    fn node_summaries_are_safe_and_accurate() {
        assert_eq!(
            list_nodes(&profile(PLAIN)).unwrap(),
            vec![NodeSummary {
                name: "demo".into(),
                protocol: "VLESS",
                udp: true,
                tls: false,
                ws: false,
            }]
        );
        assert_eq!(
            list_nodes(&profile(WS)).unwrap(),
            vec![NodeSummary {
                name: "demo".into(),
                protocol: "VLESS",
                udp: false,
                tls: true,
                ws: true,
            }]
        );
        assert_eq!(
            list_nodes(&profile(HY)).unwrap(),
            vec![NodeSummary {
                name: "demo".into(),
                protocol: "Hysteria2",
                udp: true,
                tls: true,
                ws: false,
            }]
        );
        let rendered = format!("{:?}", list_nodes(&profile(WS)).unwrap());
        for marker in [
            "11111111-2222",
            "edge.example",
            "8443",
            "/private",
            "ws.example",
        ] {
            assert!(!rendered.contains(marker), "{marker}");
        }
        assert_eq!(count_nodes(PLAIN, "Clash"), 1);
        assert_eq!(count_nodes(WS, "Clash"), 1);
        assert_eq!(count_nodes(WS, "clash"), 1);
        assert_eq!(
            count_nodes("proxies: [{name: demo, type: direct}]", "Clash"),
            0
        );
        assert_eq!(count_nodes("{bad", "sing-box"), 0);
        assert_eq!(count_nodes(HY, "unknown"), 0);
        assert_eq!(count_nodes(HY, "sing-box"), 1);
        assert_eq!(
            list_nodes(&profile(&WS.replace("ignored", "demo"))).unwrap_err(),
            "Rill: ambiguous node name"
        );
        assert!(list_nodes(&profile(&format!("dns: {{}}\n{WS}"))).is_err());
    }


    #[test]
    fn pool_nodes_builds_isolated_multi_node_pool() {
        let raw = "proxies:
  - {name: A, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}
  - {name: B, type: hy2, server: edge.example, port: 8443, password: node-b-auth, sni: tls.example}
  - {name: Unsafe, type: vless, server: edge.example, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: true, servername: tls.example, skip-cert-verify: true}
  - {name: SkipMe, type: ss, server: 192.0.2.1, port: 443, password: example}";
        let settings = json!({"activeProfileId":"p"});
        let profiles = [profile(raw)];
        for name in ["A", "B"] {
            let primary = select(&settings, &profiles, Some(name), None).unwrap();
            let pool = pool_nodes(&settings, &profiles, &primary).unwrap();
            assert_eq!(pool["primary"], name);
            let nodes = pool["nodes"].as_array().unwrap();
            assert_eq!(nodes.len(), 2);
            let a = nodes.iter().find(|n| n["name"] == "A").unwrap();
            assert_eq!(
                a["args"],
                json!(["vless", "--server", "127.0.0.1:443", "--plain"])
            );
            assert_eq!(
                a["env"],
                json!([["RILL_VLESS_UUID", "11111111-2222-4333-8444-555555555555"]])
            );
            let b = nodes.iter().find(|n| n["name"] == "B").unwrap();
            assert_eq!(b["env"], json!([["RILL_HY2_AUTH", "node-b-auth"]]));
            assert_eq!(
                b["args"],
                json!(["hy2", "--server", "edge.example:8443", "--sni", "tls.example"])
            );
            // Each node only carries its own credentials.
            assert!(!a.to_string().contains("node-b-auth"));
            assert!(!b.to_string().contains("11111111-2222"));
            let rendered = pool.to_string();
            assert!(!rendered.contains("SkipMe"));
            assert!(!rendered.contains("Unsafe"));
        }
        let primary = select(&settings, &profiles, Some("A"), None).unwrap();
        assert!(pool_nodes(&json!({"activeProfileId":"missing"}), &profiles, &primary).is_err());
        assert!(pool_nodes(&settings, &[], &primary).is_err());
    }

    #[test]
    fn reject_ambiguous_or_unsafe_options_without_disclosing_input() {
        for raw in [
            PLAIN.replace("127.0.0.1", "localhost"),
            PLAIN.replace("127.0.0.1", "192.0.2.1"),
            PLAIN.replace("443", "'443'"),
            PLAIN.replace("443", "0x1bb"),
            PLAIN.replace("443", "+443"),
            WS.replace("tls: true", "tls: TRUE"),
            PLAIN.replace("443", "0"),
            PLAIN.replace("demo", "Direct"),
            PLAIN.replace("name:", "name: old, name:"),
            PLAIN.replace("demo", "&a demo"),
            WS.replace("tls: true", "tls: 'true'"),
            WS.replace("tls: true", "tls: false"),
            WS.replace("tls: true", "tls: true\n    flow: vision"),
            WS.replace("%20", "%zz"),
            WS.replace("Host:", "X: extra, Host:"),
            WS.replace("edge.example", "--plain"),
            format!("dns: {{}}\n{WS}"),
            format!("{WS}\n---\n{PLAIN}"),
            HY.replace("true", "false"),
            HY.replace("true", "true,\"insecure\":true"),
            HY.replace("443", "443,\"server_port\":443"),
            HY.replace("443", "65536"),
            HY.replace("synthetic-auth", "synthetic-auth\\n"),
            HY.replace("hysteria2", "direct"),
        ] {
            assert!(matches!(pick(&raw, Some("demo")), Err(e) if e == NODE || e == PROFILE));
        }
    }

    #[test]
    fn tolerant_import_skips_unsupported_and_unsafe_nodes() {
        let raw = "proxies:
  - {name: Good, type: vless, server: edge.example, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: true, servername: tls.example}
  - {name: Shadowsocks, type: ss, server: 192.0.2.1, port: 443, password: example}
  - {name: BadTLS, type: vless, server: edge.example, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: true, servername: tls.example, skip-cert-verify: true}
  - {name: PlainPublic, type: vless, server: 192.0.2.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}
  - {name: Good, type: vless, server: loopback.example, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: true}
  - {name: Vision, type: vless, server: edge.example, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: true, flow: xtls-rprx-vision}
rules: []
dns:
  enable: true
proxy-groups: []";
        let report = inspect_import(raw).unwrap();
        assert_eq!(report.format, "Clash");
        assert_eq!(report.accepted.len(), 1);
        assert_eq!(report.accepted[0].name, "Good");
        let reasons: Vec<_> = report
            .skipped
            .iter()
            .map(|s| (s.name.as_str(), s.protocol.as_str(), s.reason.as_str()))
            .collect();
        assert_eq!(
            reasons,
            vec![
                ("Shadowsocks", "ss", "不支持的 Shadowsocks 加密方式（仅支持 AEAD）"),
                ("BadTLS", "vless", "不安全选项：不允许跳过证书校验"),
                ("PlainPublic", "vless", "不安全选项：非本机地址必须启用 TLS"),
                ("Good", "vless", "节点名称重复，已跳过"),
                ("Vision", "vless", "包含当前 Rill 暂不支持的传输或参数"),
            ]
        );
        assert_eq!(
            report.warnings,
            vec![
                "已忽略配置中的 DNS 段（Rill 暂不支持 DNS 覆写）".to_owned(),
                "已忽略订阅内分流规则/策略组（当前仅导入节点）".to_owned(),
            ]
        );
        let skipped = format!("{:?}", report.skipped);
        assert!(!skipped.contains("example"));
        assert!(!skipped.contains("11111111-2222"));
        // Sanitized payload must pass the strict subscription/selection parsers.
        let pairs = subscription(&report.sanitized_payload).unwrap();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0.name, "Good");
        assert!(
            list_nodes(&json!({"format":"Clash","rawConfig":report.sanitized_payload})).is_ok()
        );
    }

    #[test]
    fn tolerant_import_sing_box_warnings_and_skips() {
        let raw = serde_json::json!({
            "inbounds": [{"type":"mixed","tag":"mixed"}],
            "outbounds": [
                {"tag":"ok","type":"hysteria2","server":"edge.example","server_port":443,"password":"auth-secret","tls":{"enabled":true,"server_name":"tls.example"}},
                {"tag":"insecure","type":"hysteria2","server":"edge.example","server_port":443,"password":"auth-secret","tls":{"enabled":true,"server_name":"tls.example","insecure":true}},
                {"tag":"trojan","type":"trojan","server":"edge.example","server_port":443,"password":"auth-secret"},
                {"tag":"direct","type":"direct"}
            ],
            "route": {"rules":[]},
            "dns": {"servers": []}
        })
        .to_string();
        let report = inspect_import(&raw).unwrap();
        assert_eq!(report.format, "sing-box");
        assert_eq!(report.accepted.len(), 1);
        assert_eq!(report.accepted[0].name, "ok");
        assert_eq!(report.skipped.len(), 3);
        assert_eq!(report.skipped[0].reason, "不安全选项：不允许跳过证书校验");
        assert_eq!(report.skipped[1].reason, "暂不支持协议 trojan");
        assert_eq!(report.skipped[2].reason, "暂不支持协议 direct");
        assert_eq!(report.warnings.len(), 3);
        assert!(report.warnings.iter().any(|w| w.contains("DNS")));
        assert!(report.warnings.iter().any(|w| w.contains("分流规则")));
        assert!(report.warnings.iter().any(|w| w.contains("入站")));
        assert!(!format!("{:?}", report.skipped).contains("auth-secret"));
        let pairs = subscription(&report.sanitized_payload).unwrap();
        assert_eq!(pairs.len(), 1);
        assert!(pairs[0].1.get("outbounds").is_some());
    }

    #[test]
    fn tolerant_import_still_rejects_unsafe_documents() {
        for raw in [
            "a: &anchor {name: demo, type: direct}\nproxies: *anchor".to_string(),
            "proxies: !tag [{name: demo, type: direct}]".to_string(),
            "proxies: [{name: demo, type: direct}]\nproxies: []".to_string(),
            r#"{"proxies":[],"proxies":[]}"#.to_string(),
            "{}".to_string(),
            "dns: {}\n".to_string(),
            String::new(),
        ] {
            assert!(inspect_import(&raw).is_err(), "{raw}");
        }
        let empty = inspect_import("proxies: []").unwrap();
        assert!(empty.accepted.is_empty());
        assert!(empty.skipped.is_empty());
        assert_eq!(empty.sanitized_payload, r#"{"proxies":[]}"#);
    }

    #[test]
    fn shadowsocks_aead_clash_and_sing_box_args_env_summaries() {
        let mixed_case = format!("Chacha{}-Poly{}", 20, 1305);
        for (input, normalized) in [
            ("aes-256-gcm", "aes-256-gcm"),
            ("AES-128-GCM", "aes-128-gcm"),
            (mixed_case.as_str(), "chacha20-poly1305"),
        ] {
            let raw = format!(
                "proxies: [{{name: ss1, type: ss, server: 192.0.2.5, port: 8388, cipher: {input}, password: ss-test-pass}}]"
            );
            let node = pick(&raw, Some("ss1")).unwrap();
            assert_eq!(
                node.args,
                ["ss", "--server", "192.0.2.5:8388", "--cipher", normalized]
            );
            assert_eq!(
                node.env,
                vec![("RILL_SS_PASSWORD".to_string(), "ss-test-pass".to_string())]
            );
            assert!(!node.args.iter().any(|a| a.contains("ss-test-pass")));
            let nodes = list_nodes(&profile(&raw)).unwrap();
            assert_eq!(
                nodes,
                vec![NodeSummary {
                    name: "ss1".into(),
                    protocol: "Shadowsocks",
                    udp: true,
                    tls: false,
                    ws: false,
                }]
            );
            let rendered = format!("{nodes:?}");
            assert!(!rendered.contains("192.0.2.5"));
            assert!(!rendered.contains("8388"));
            assert!(!rendered.contains("ss-test-pass"));
            assert_eq!(count_nodes(&raw, "Clash"), 1);
        }

        let raw = "proxies: [{name: ss1, type: shadowsocks, server: edge.example, port: 8388, cipher: aes-256-gcm, password: ss-test-pass}]";
        let s = json!({"activeProfileId":"p"});
        let profiles = [profile(raw)];
        let dir = if cfg!(windows) {
            r"C:\modules"
        } else {
            "/modules"
        };
        let node = select(&s, &profiles, Some("ss1"), Some(dir)).unwrap();
        assert_eq!(
            node.args,
            [
                "native-ss",
                "--module-dir",
                dir,
                "--server",
                "edge.example:8388",
                "--cipher",
                "aes-256-gcm"
            ]
        );
        assert_eq!(
            node.env,
            vec![("RILL_SS_PASSWORD".to_string(), "ss-test-pass".to_string())]
        );

        let sing = r#"{"outbounds":[{"tag":"ss1","type":"shadowsocks","server":"::1","server_port":8388,"method":"aes-128-gcm","password":"ss-test-pass"}]}"#;
        let node = pick(sing, Some("ss1")).unwrap();
        assert_eq!(
            node.args,
            ["ss", "--server", "[::1]:8388", "--cipher", "aes-128-gcm"]
        );
        assert_eq!(
            node.env,
            vec![("RILL_SS_PASSWORD".to_string(), "ss-test-pass".to_string())]
        );
        assert_eq!(
            list_nodes(&profile(sing)).unwrap()[0],
            NodeSummary {
                name: "ss1".into(),
                protocol: "Shadowsocks",
                udp: true,
                tls: false,
                ws: false,
            }
        );

        let clash_base = "proxies: [{name: ss1, type: ss, server: 192.0.2.5, port: 8388, cipher: aes-256-gcm, password: ss-test-pass}]";
        for bad in [
            clash_base.replace("aes-256-gcm", "rc4-md5"),
            clash_base.replace("aes-256-gcm", "aes-256-cfb"),
            clash_base.replace("aes-256-gcm", "none"),
            clash_base.replace(", cipher: aes-256-gcm", ""),
            clash_base.replace("ss-test-pass", "''"),
            clash_base.replace("8388", "0"),
            clash_base.replace("8388", "65536"),
            clash_base.replace("192.0.2.5", "bad host!"),
            clash_base.replace(
                "password: ss-test-pass",
                "password: ss-test-pass, plugin: obfs",
            ),
            clash_base.replace(
                "password: ss-test-pass",
                "password: ss-test-pass, plugin: v2ray-plugin",
            ),
            clash_base.replace("type: ss", "type: ss, tls: true"),
        ] {
            assert!(
                matches!(pick(&bad, Some("ss1")), Err(e) if e == NODE || e == PROFILE),
                "{bad}"
            );
        }
    }

    #[test]
    fn tolerant_import_shadowsocks_reports_aead_and_plugin_reasons() {
        let raw = "proxies:
  - {name: GoodSS, type: ss, server: 192.0.2.5, port: 8388, cipher: AES-256-GCM, password: ss-test-pass}
  - {name: OldCipher, type: ss, server: 192.0.2.5, port: 8388, cipher: rc4-md5, password: ss-test-pass}
  - {name: Cfb, type: shadowsocks, server: 192.0.2.5, port: 8388, cipher: aes-256-cfb, password: ss-test-pass}
  - {name: NoneCipher, type: ss, server: 192.0.2.5, port: 8388, cipher: none, password: ss-test-pass}
  - {name: Plugin, type: ss, server: 192.0.2.5, port: 8388, cipher: aes-256-gcm, password: ss-test-pass, plugin: obfs, plugin-opts: {mode: http}}
  - {name: EmptyPass, type: ss, server: 192.0.2.5, port: 8388, cipher: aes-256-gcm, password: ''}";
        let report = inspect_import(raw).unwrap();
        assert_eq!(report.format, "Clash");
        assert_eq!(report.accepted.len(), 1);
        assert_eq!(report.accepted[0].name, "GoodSS");
        assert_eq!(report.accepted[0].protocol, "Shadowsocks");
        assert!(report.accepted[0].udp && !report.accepted[0].tls && !report.accepted[0].ws);
        let reasons: Vec<_> = report
            .skipped
            .iter()
            .map(|s| (s.name.as_str(), s.protocol.as_str(), s.reason.as_str()))
            .collect();
        assert_eq!(
            reasons,
            vec![
                (
                    "OldCipher",
                    "ss",
                    "不支持的 Shadowsocks 加密方式（仅支持 AEAD）"
                ),
                (
                    "Cfb",
                    "shadowsocks",
                    "不支持的 Shadowsocks 加密方式（仅支持 AEAD）"
                ),
                (
                    "NoneCipher",
                    "ss",
                    "不支持的 Shadowsocks 加密方式（仅支持 AEAD）"
                ),
                ("Plugin", "ss", "暂不支持 Shadowsocks 插件"),
                ("EmptyPass", "ss", "包含当前 Rill 暂不支持的传输或参数"),
            ]
        );
        let skipped = format!("{:?}", report.skipped);
        assert!(!skipped.contains("ss-test-pass"));
        assert!(!skipped.contains("192.0.2.5"));
        let pairs = subscription(&report.sanitized_payload).unwrap();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0.name, "GoodSS");
        assert_eq!(
            pairs[0].0.args,
            ["ss", "--server", "192.0.2.5:8388", "--cipher", "aes-256-gcm"]
        );
        assert_eq!(
            pairs[0].0.env,
            vec![("RILL_SS_PASSWORD".to_string(), "ss-test-pass".to_string())]
        );

        let sing = json!({
            "outbounds": [
                {"tag":"Good","type":"shadowsocks","server":"192.0.2.5","server_port":8388,"method":"aes-128-gcm","password":"ss-test-pass"},
                {"tag":"Bad","type":"shadowsocks","server":"192.0.2.5","server_port":8388,"method":"none","password":"ss-test-pass"},
                {"tag":"Plug","type":"shadowsocks","server":"192.0.2.5","server_port":8388,"method":"chacha20-poly1305","password":"ss-test-pass","plugin":"v2ray-plugin"}
            ]
        })
        .to_string();
        let report = inspect_import(&sing).unwrap();
        assert_eq!(report.format, "sing-box");
        assert_eq!(report.accepted.len(), 1);
        assert_eq!(report.accepted[0].name, "Good");
        let reasons: Vec<_> = report
            .skipped
            .iter()
            .map(|s| (s.name.as_str(), s.reason.as_str()))
            .collect();
        assert_eq!(
            reasons,
            vec![
                ("Bad", "不支持的 Shadowsocks 加密方式（仅支持 AEAD）"),
                ("Plug", "暂不支持 Shadowsocks 插件"),
            ]
        );
        let pairs = subscription(&report.sanitized_payload).unwrap();
        assert_eq!(pairs.len(), 1);
        assert_eq!(
            pairs[0].0.args,
            ["ss", "--server", "192.0.2.5:8388", "--cipher", "aes-128-gcm"]
        );
    }

    #[test]
    fn tolerant_import_mixed_vless_hy2_and_ss_aead() {
        let raw = "proxies:
  - {name: V, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}
  - {name: H, type: hy2, server: edge.example, port: 8443, password: hy-test-pass, sni: tls.example}
  - {name: S, type: ss, server: 192.0.2.5, port: 8388, cipher: chacha20-poly1305, password: ss-test-pass}";
        let report = inspect_import(raw).unwrap();
        assert_eq!(report.format, "Clash");
        let accepted: Vec<_> = report
            .accepted
            .iter()
            .map(|n| (n.name.as_str(), n.protocol, n.udp, n.tls, n.ws))
            .collect();
        assert_eq!(
            accepted,
            vec![
                ("V", "VLESS", true, false, false),
                ("H", "Hysteria2", true, true, false),
                ("S", "Shadowsocks", true, false, false),
            ]
        );
        assert!(report.skipped.is_empty());
        let pairs = subscription(&report.sanitized_payload).unwrap();
        assert_eq!(pairs.len(), 3);
        assert_eq!(
            pairs[2].0.args,
            [
                "ss",
                "--server",
                "192.0.2.5:8388",
                "--cipher",
                "chacha20-poly1305"
            ]
        );
        assert_eq!(
            pairs[2].0.env,
            vec![("RILL_SS_PASSWORD".to_string(), "ss-test-pass".to_string())]
        );
        assert_eq!(
            list_nodes(&json!({"format":"Clash","rawConfig":report.sanitized_payload}))
                .unwrap()
                .iter()
                .map(|n| n.protocol)
                .collect::<Vec<_>>(),
            vec!["VLESS", "Hysteria2", "Shadowsocks"]
        );
    }
}
