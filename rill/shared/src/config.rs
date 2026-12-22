use serde_json::{Value, json};
use std::{
    collections::HashSet,
    env, fs, io,
    net::{IpAddr, SocketAddr},
    path::Path,
};

// Do not derive Debug: env contains credentials and possibly a private WS URL.
pub struct Node {
    pub name: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// Live details of the embedded `lumi-tailscale` (tsnet) helper used to inject
/// the reserved `TAILSCALE` outbound and high-priority split rules into Rill.
/// `exit_node` is true when the helper has an exit node configured, which lets
/// the loopback SOCKS5 outbound reach the general internet through that peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscaleRouteConfig {
    pub socks_addr: String,
    pub subnets: Vec<String>,
    pub exit_node: bool,
}

impl TailscaleRouteConfig {
    pub fn applies_to(&self, preference: Option<bool>) -> bool {
        self.exit_node || preference != Some(false)
    }
}

const TAILSCALE_OUTBOUND: &str = "TAILSCALE";

fn tailscale_socks_valid(addr: &str) -> bool {
    addr.parse::<SocketAddr>()
        .is_ok_and(|socket| socket.ip().is_loopback() && socket.port() != 0)
}

fn tailscale_rule_values(ts: &TailscaleRouteConfig) -> Vec<Value> {
    let mut rules = vec![
        json!({"type": "IP-CIDR", "payload": "100.64.0.0/10", "target": TAILSCALE_OUTBOUND}),
        json!({"type": "IP-CIDR6", "payload": "fd7a:115c:a1e0::/48", "target": TAILSCALE_OUTBOUND}),
        json!({"type": "DOMAIN-SUFFIX", "payload": "ts.net", "target": TAILSCALE_OUTBOUND}),
    ];
    let mut seen: HashSet<String> = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
        .into_iter()
        .map(str::to_string)
        .collect();
    for raw in &ts.subnets {
        let subnet = raw.trim();
        if subnet.is_empty() {
            continue;
        }
        let Some((addr, bits)) = subnet.split_once('/') else {
            continue;
        };
        if bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(bits) = bits.parse::<u8>() else {
            continue;
        };
        let Ok(addr) = addr.parse::<IpAddr>() else {
            continue;
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits == 0 || bits > max {
            continue;
        }
        let canonical = format!("{addr}/{bits}");
        if !seen.insert(canonical.to_ascii_lowercase()) {
            continue;
        }
        let kind = if addr.is_ipv4() {
            "IP-CIDR"
        } else {
            "IP-CIDR6"
        };
        rules.push(json!({"type": kind, "payload": canonical, "target": TAILSCALE_OUTBOUND}));
    }
    rules
}

/// Resolve the rule-profile ID currently in effect for the active subscription
/// (falling back to `settings["defaultRuleProfile"]`, then `"global"`).
pub fn active_rule_profile_id(settings: &Value, profiles: &[Value]) -> String {
    if let Some(id) = settings["activeProfileId"].as_str().filter(|s| text(s))
        && let Some(profile) = profiles.iter().find(|p| p["id"] == id)
        && let Some(rp) = profile
            .get("ruleProfileId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return rp.to_owned();
    }
    if let Some(rp) = settings
        .get("defaultRuleProfile")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return rp.to_owned();
    }
    "global".to_owned()
}

/// Validate a custom rule profile ID (ASCII alphanumeric, `-`, `_`; cannot shadow built-ins).
pub fn valid_rule_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !matches!(id, "global" | "default")
        && id != rill::router::BUILTIN_CN_DIRECT_PROFILE
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Resolve rules JSON array for a given rule profile ID.
pub fn rules_for_profile_id(settings: &Value, id: &str) -> Value {
    if id == rill::router::BUILTIN_CN_DIRECT_PROFILE {
        return rill::router::builtin_rule_profiles()
            .into_iter()
            .find(|p| p["id"] == id)
            .and_then(|mut p| p.get_mut("rules").map(Value::take))
            .unwrap_or_else(|| json!([]));
    }
    if !id.is_empty()
        && id != "global"
        && let Some(found) = settings
            .get("ruleProfiles")
            .and_then(Value::as_array)
            .and_then(|list| list.iter().find(|p| p["id"].as_str() == Some(id)))
        && let Some(rules) = found.get("rules").filter(|v| v.is_array())
    {
        return rules.clone();
    }
    match settings.get("rules") {
        Some(value) if !value.is_null() => value.clone(),
        _ => json!([]),
    }
}

/// Return a shallow copy of `settings` whose `rules` field is resolved from
/// the active subscription's bound rule profile (or default rule profile).
pub fn settings_with_resolved_rules(settings: &Value, profiles: &[Value]) -> Value {
    let rp_id = active_rule_profile_id(settings, profiles);
    if rp_id == "global" {
        return settings.clone();
    }
    let mut resolved = settings.clone();
    resolved["rules"] = rules_for_profile_id(settings, &rp_id);
    resolved
}

/// Check if a rule profile ID refers to a known built-in, `"global"`, or user-defined profile.
pub fn rule_profile_exists(settings: &Value, id: &str) -> bool {
    if id.is_empty() || id == "global" || id == rill::router::BUILTIN_CN_DIRECT_PROFILE {
        return true;
    }
    settings
        .get("ruleProfiles")
        .and_then(Value::as_array)
        .is_some_and(|list| list.iter().any(|p| p["id"].as_str() == Some(id)))
}

/// Compile the worker routing document for the current settings and optional
/// embedded Tailscale route. When embedded Tailscale is active its rules are
/// prepended ahead of user rules / default `MATCH`; `global` and `direct`
/// modes are lowered to equivalent `rule` plans so Tailscale destinations can
/// split away while every other flow keeps the original mode's behavior.
pub fn routing_document(
    settings: &Value,
    data_dir: &Path,
    tailscale_route: Option<&TailscaleRouteConfig>,
) -> Result<Option<Value>, String> {
    let mode = rill::router::RoutingMode::parse(settings["mode"].as_str().unwrap_or("global"))
        .map_err(str::to_string)?;
    let user_rules = match settings.get("rules") {
        Some(value) if !value.is_null() => value.clone(),
        _ => json!([]),
    };
    if !user_rules.is_array() {
        return Err("Rill: rules must be an array".into());
    }
    let user_specs = rill::router::parse_rules_value(&user_rules)?;
    if mode == rill::router::RoutingMode::Global
        && user_specs.is_empty()
        && settings.get("protocolRouting").is_none()
        && tailscale_route.is_none()
    {
        return Ok(None);
    }
    let (effective_mode, rules) = match tailscale_route {
        None => (mode, user_rules),
        Some(ts) => {
            if !tailscale_socks_valid(&ts.socks_addr) {
                return Err("Rill: invalid Tailscale route configuration".into());
            }
            let mut rules = tailscale_rule_values(ts);
            match mode {
                rill::router::RoutingMode::Rule => {
                    if let Some(list) = user_rules.as_array() {
                        rules.extend(list.iter().cloned());
                    }
                }
                rill::router::RoutingMode::Global => {
                    rules.push(json!({"type": "MATCH", "payload": "", "target": "GLOBAL"}));
                }
                rill::router::RoutingMode::Direct => {
                    rules.push(json!({"type": "MATCH", "payload": "", "target": "DIRECT"}));
                }
            }
            (rill::router::RoutingMode::Rule, Value::Array(rules))
        }
    };
    let specs = rill::router::parse_rules_value(&rules)?;
    let (sets, encoded) = crate::rulesets::load_referenced(data_dir, &specs)?;
    rill::router::RulePlan::compile(effective_mode, &specs, &sets)?;
    let mut doc = json!({"mode":effective_mode.as_str(),"rules":rules,"ruleSets":encoded});
    if settings.get("protocolRouting").is_some()
        && (tailscale_route.is_none() || mode == rill::router::RoutingMode::Rule)
    {
        doc["protocolRouting"] = json!(rill::router::protocol_routing(settings)?);
    }
    Ok(Some(doc))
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
    read_json(path, usize::MAX)
}

/// Reject non-regular files, oversized documents and ambiguous JSON on both platforms.
pub fn read_json(path: &Path, limit: usize) -> Result<Option<Value>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(m) if m.is_file() && m.len() <= limit as u64 => {}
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

fn port(v: &Value) -> Option<u16> {
    u16::try_from(v.as_u64()?).ok().filter(|p| *p != 0)
}

/// Settings that every platform stores and understands.
pub fn validate_portable(settings: &Value) -> Result<(), String> {
    rill::router::protocol_routing(settings)?;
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
            "protocolRouting",
            "ruleProfiles",
            "defaultRuleProfile",
        ],
    ) {
        return Err("Rill requires loopback mode without system proxy, TUN or FakeIP".into());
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
    if let Some(rule_profiles) = settings.get("ruleProfiles")
        && !rule_profiles.is_null()
    {
        validate_rule_profiles(rule_profiles)?;
    }
    if let Some(default_rp) = settings.get("defaultRuleProfile")
        && !default_rp.is_null()
    {
        let id = default_rp
            .as_str()
            .ok_or_else(|| "invalid defaultRuleProfile".to_string())?;
        if !rule_profile_exists(settings, id) {
            return Err(format!("unknown default rule profile: {id}"));
        }
    }
    policy(settings)?;
    if let Some(dns) = settings.get("dns") {
        validate_dns(dns)?;
    }
    Ok(())
}

/// Desktop settings: the shared part plus ports, system proxy and TUN.
pub fn validate(settings: &Value) -> Result<(), String> {
    validate_portable(settings)?;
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
    match (port(&settings["mixedPort"]), port(&settings["apiPort"])) {
        (Some(a), Some(b)) if a != b => Ok(()),
        _ => Err("Rill requires distinct valid mixed and API ports".into()),
    }
}

pub fn validate_rule_profiles(value: &Value) -> Result<(), String> {
    let list = value
        .as_array()
        .ok_or_else(|| "ruleProfiles must be an array".to_string())?;
    if list.len() > 64 {
        return Err("too many rule profiles".into());
    }
    let mut seen = HashSet::new();
    for item in list {
        if !only(item, &["id", "name", "description", "rules"]) {
            return Err("invalid rule profile fields".into());
        }
        let id = item["id"]
            .as_str()
            .ok_or_else(|| "rule profile id required".to_string())?;
        if !valid_rule_profile_id(id) {
            return Err(format!("invalid rule profile id: {id}"));
        }
        if !seen.insert(id.to_owned()) {
            return Err(format!("duplicate rule profile id: {id}"));
        }
        let name = item["name"]
            .as_str()
            .ok_or_else(|| "rule profile name required".to_string())?;
        if name.trim().is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            return Err("invalid rule profile name".into());
        }
        if let Some(desc) = item.get("description")
            && !desc.is_null()
        {
            let text = desc
                .as_str()
                .ok_or_else(|| "invalid rule profile description".to_string())?;
            if text.len() > 256 || text.chars().any(char::is_control) {
                return Err("invalid rule profile description".into());
            }
        }
        let rules = item
            .get("rules")
            .ok_or_else(|| "rule profile rules required".to_string())?;
        rill::router::parse_rules_value(rules)?;
    }
    Ok(())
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
            let raw = value.as_str().ok_or_else(|| format!("invalid dns {key}"))?;
            let addr: std::net::SocketAddr =
                raw.parse().map_err(|_| format!("invalid dns {key}"))?;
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
        && s.chars().count() <= 64
        && s.chars().all(|c| {
            !matches!(
                c,
                '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{feff}'
            )
        })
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

/// Legacy imports wrote false even while automatic split routing was active.
/// Only an explicit override makes false an opt-out.
pub fn injection_override(profile: &Value) -> Result<Option<bool>, String> {
    match (
        profile.get("injectTailscale"),
        profile.get("injectTailscaleOverride"),
    ) {
        (Some(Value::Bool(value)), Some(Value::Bool(true))) => Ok(Some(*value)),
        (Some(Value::Bool(true)), None) => Ok(Some(true)),
        (None | Some(Value::Bool(false)), None | Some(Value::Bool(false))) => Ok(None),
        _ => Err(PROFILE.into()),
    }
}

fn active<'a>(settings: &Value, profiles: &'a [Value]) -> Result<&'a Value, String> {
    let id = settings["activeProfileId"]
        .as_str()
        .filter(|s| text(s))
        .ok_or(PROFILE)?;
    let mut matches = profiles.iter().filter(|p| p["id"] == id);
    let profile = matches.next().ok_or(PROFILE)?;
    injection_override(profile)?;
    if matches.next().is_some() {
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
    pool_document_with_tailscale(settings, profiles, primary, data_dir, None)
}

/// Build the pool document including the compiled routing configuration and
/// only the referenced `.rrs` rule sets, optionally injecting the reserved
/// `TAILSCALE` loopback SOCKS5 outbound plus its high-priority split rules.
pub fn pool_document_with_tailscale(
    settings: &Value,
    profiles: &[Value],
    primary: &Node,
    data_dir: &Path,
    tailscale_route: Option<&TailscaleRouteConfig>,
) -> Result<Value, String> {
    const POOL_LIMIT: usize = 2 * 1024 * 1024;
    let mut pool = pool_nodes(settings, profiles, primary)?;
    let nodes = pool["nodes"].as_array().ok_or(NODE)?;
    // Opting out must not let a provider impersonate the helper in user rules.
    if tailscale_route.is_some() && nodes.iter().any(|node| node["name"] == TAILSCALE_OUTBOUND) {
        return Err("Rill: node name TAILSCALE is reserved".into());
    }
    let tailscale_route = profile_route(settings, profiles, tailscale_route)?;
    if let Some(ts) = tailscale_route {
        if !tailscale_socks_valid(&ts.socks_addr) {
            return Err("Rill: invalid Tailscale route configuration".into());
        }
        let mut nodes = nodes.clone();
        nodes.push(json!({
            "name": TAILSCALE_OUTBOUND,
            "args": ["socks5", "--server", ts.socks_addr],
            "env": [],
        }));
        pool["nodes"] = Value::Array(nodes);
    }
    let resolved_settings = settings_with_resolved_rules(settings, profiles);
    if let Some(routing) = routing_document(&resolved_settings, data_dir, tailscale_route)? {
        pool["routing"] = routing;
    }
    if let Some(dns) = pool_dns(settings) {
        pool["dns"] = dns;
    }
    append_proxy_domains_to_dns(&mut pool);
    if pool.to_string().len() > POOL_LIMIT {
        return Err("Rill pool configuration too large".into());
    }
    Ok(pool)
}

pub const TAILSCALE_PROFILE_FORMAT: &str = "Tailscale";

pub fn is_tailscale_profile(p: &Value) -> bool {
    p["format"] == TAILSCALE_PROFILE_FORMAT
}

pub fn active_is_tailscale(settings: &Value, profiles: &[Value]) -> bool {
    let Some(id) = settings["activeProfileId"].as_str().filter(|s| text(s)) else {
        return false;
    };
    profiles
        .iter()
        .any(|p| p["id"] == id && is_tailscale_profile(p))
}

/// True when no stored proxy subscription profile is selected at all (empty id,
/// an id that does not match any profile, or the built-in Tailscale profile
/// card). Broken or duplicated selections are not treated as missing, so their
/// own errors still surface.
pub fn no_active_profile(settings: &Value, profiles: &[Value]) -> bool {
    let Some(id) = settings["activeProfileId"].as_str().filter(|s| text(s)) else {
        return true;
    };
    match profiles.iter().find(|p| p["id"] == id) {
        None => true,
        Some(p) => is_tailscale_profile(p),
    }
}

/// Build a plan using the calling platform’s private rule-set directory.
pub fn routing_with_tailscale(
    root: &Path,
    settings: &Value,
    route: &TailscaleRouteConfig,
    tailscale_only: bool,
) -> Result<Value, String> {
    if tailscale_only {
        tailscale_only_routing(settings, root, route)
    } else {
        routing_document(settings, root, Some(route))?
            .ok_or_else(|| "Rill: invalid Tailscale route configuration".to_string())
    }
}

/// Routing document used by Tailscale-only mode. With an exit node configured
/// on the embedded helper, its loopback SOCKS5 outbound is a full internet
/// exit, so the stored routing mode and user rules decide what uses it
/// (`GLOBAL` resolves to the `TAILSCALE` primary). Without an exit node the
/// helper can only reach tailnet destinations: every other flow stays DIRECT
/// and stored rules are ignored.
fn tailscale_only_routing(
    settings: &Value,
    data_dir: &Path,
    tailscale_route: &TailscaleRouteConfig,
) -> Result<Value, String> {
    let source = if tailscale_route.exit_node {
        settings.clone()
    } else {
        json!({"mode": "direct", "rules": []})
    };
    routing_document(&source, data_dir, Some(tailscale_route))?
        .ok_or_else(|| "Rill: invalid Tailscale route configuration".to_string())
}

/// A subscription may suppress automatic coexistence, never start the helper
/// or displace a configured exit node. Tailscale-only mode has no override.
fn profile_route<'a>(
    settings: &Value,
    profiles: &[Value],
    route: Option<&'a TailscaleRouteConfig>,
) -> Result<Option<&'a TailscaleRouteConfig>, String> {
    if route.is_none() || no_active_profile(settings, profiles) {
        return Ok(route);
    }
    let preference = injection_override(active(settings, profiles)?)?;
    Ok(route.filter(|ts| ts.applies_to(preference)))
}

/// Worker plan when only the embedded Tailscale helper is enabled and no
/// subscription profile is selected: the reserved Tailscale destinations use
/// the helper's loopback SOCKS5 outbound. With an exit node the stored mode
/// and routing rules also apply to general traffic; without one every other
/// flow stays DIRECT.
pub fn tailscale_only_plan(
    settings: &Value,
    data_dir: &Path,
    tailscale_route: &TailscaleRouteConfig,
) -> Result<(Node, Value), String> {
    const POOL_LIMIT: usize = 2 * 1024 * 1024;
    if !tailscale_socks_valid(&tailscale_route.socks_addr) {
        return Err("Rill: invalid Tailscale route configuration".into());
    }
    // Rill rejects an unknown primary protocol, so the loopback Tailscale
    // outbound is the primary. `GLOBAL` routes therefore resolve to the
    // `TAILSCALE` outbound (and through the exit node when one is set).
    let node = Node {
        name: TAILSCALE_OUTBOUND.into(),
        args: vec![
            "socks5".into(),
            "--server".into(),
            tailscale_route.socks_addr.clone(),
        ],
        env: Vec::new(),
    };
    let routing = tailscale_only_routing(settings, data_dir, tailscale_route)?;
    let mut pool = json!({
        "primary": &node.name,
        "nodes": [{"name": &node.name, "args": &node.args, "env": &node.env}],
        "routing": routing,
    });
    if let Some(dns) = pool_dns(settings) {
        pool["dns"] = dns;
    }
    append_proxy_domains_to_dns(&mut pool);
    if pool.to_string().len() > POOL_LIMIT {
        return Err("Rill pool configuration too large".into());
    }
    Ok((node, pool))
}

/// Routing document the worker actually runs for these settings. In
/// Tailscale-only mode this is the exit-node-aware plan from
/// [`tailscale_only_routing`]; otherwise it is the regular routing document.
pub fn effective_routing_document(
    settings: &Value,
    profiles: &[Value],
    data_dir: &Path,
    tailscale_route: Option<&TailscaleRouteConfig>,
) -> Result<Option<Value>, String> {
    let resolved = settings_with_resolved_rules(settings, profiles);
    match profile_route(settings, profiles, tailscale_route)? {
        Some(route) if no_active_profile(settings, profiles) => {
            tailscale_only_routing(&resolved, data_dir, route).map(Some)
        }
        other => routing_document(&resolved, data_dir, other),
    }
}

/// Resolve the outbound plan for the worker. A selected profile always wins.
/// Only when no profile is selected at all may an enabled embedded Tailscale
/// helper run the worker in Tailscale-only mode.
pub fn worker_plan(
    settings: &Value,
    profiles: &[Value],
    data_dir: &Path,
    tailscale_route: Option<&TailscaleRouteConfig>,
) -> Result<(Node, Value), String> {
    if no_active_profile(settings, profiles) {
        let route = tailscale_route.ok_or(PROFILE)?;
        let resolved = settings_with_resolved_rules(settings, profiles);
        return tailscale_only_plan(&resolved, data_dir, route);
    }
    let node = selected(settings, profiles)?;
    let pool = match tailscale_route {
        Some(route) => {
            pool_document_with_tailscale(settings, profiles, &node, data_dir, Some(route))?
        }
        None => pool_document(settings, profiles, &node, data_dir)?,
    };
    Ok((node, pool))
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
    Some(dns_document(settings, fake_ip || tun_mode))
}

/// Stored DNS preferences in the form Rill's resolver reads.
pub fn dns_document(settings: &Value, fake_ip: bool) -> Value {
    let dns = settings.get("dns").and_then(Value::as_object);
    let mut out = serde_json::Map::new();
    out.insert("fakeIp".into(), json!(fake_ip));
    if let Some(range) = dns
        .and_then(|d| d.get("fakeIpRange"))
        .and_then(Value::as_str)
    {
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
    Value::Object(out)
}

fn endpoint_host(endpoint: &str) -> &str {
    if let Some(rest) = endpoint.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match endpoint.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => endpoint,
    }
}

/// Proxy server hostnames (non-IP `--server` endpoints) of every node in the
/// generated pool. These must bypass FakeIP so a proxy is never dialed by a
/// placeholder address.
fn proxy_server_domains(pool: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let Some(nodes) = pool["nodes"].as_array() else {
        return out;
    };
    for node in nodes {
        let Some(args) = node["args"].as_array() else {
            continue;
        };
        let mut iter = args.iter().filter_map(Value::as_str);
        while let Some(arg) = iter.next() {
            if arg != "--server" {
                continue;
            }
            let Some(endpoint) = iter.next() else {
                continue;
            };
            let host = endpoint_host(endpoint)
                .trim_matches(['[', ']'])
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if host.is_empty()
                || host.len() > 253
                || host.parse::<IpAddr>().is_ok()
                || host.contains(':')
                || host.split('.').any(|label| {
                    label.is_empty()
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
            {
                continue;
            }
            if seen.insert(host.clone()) {
                out.push(host);
            }
        }
    }
    out
}

/// Append every configured proxy server domain to `dns.fakeIpExclude` and
/// `dns.directDomains` (only when the pool actually carries a `dns` block),
/// deduplicated. Excluding them from FakeIP stops a proxy from ever being
/// dialed by a placeholder address, and resolving them directly breaks the
/// dependency on the tunnel they establish.
fn append_proxy_domains_to_dns(pool: &mut Value) {
    let domains = proxy_server_domains(pool);
    if domains.is_empty() {
        return;
    }
    let Some(dns) = pool.get_mut("dns").and_then(Value::as_object_mut) else {
        return;
    };
    for key in ["fakeIpExclude", "directDomains"] {
        let mut list: Vec<String> = dns
            .get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let mut seen: HashSet<String> = list.iter().map(|s| s.to_ascii_lowercase()).collect();
        for domain in &domains {
            if seen.insert(domain.clone()) {
                list.push(domain.clone());
            }
        }
        if !list.is_empty() {
            dns.insert(key.into(), json!(list));
        }
    }
}

// Convert a single wg-quick peer into the same validated private node as Clash.
// Reject unsupported directives instead of executing hooks or dropping policy.
fn wg_quick(raw: &str) -> Option<Value> {
    let mut node = json!({"name":"WireGuard", "type":"wireguard"});
    let mut section = 0;
    let mut seen = HashSet::new();
    for line in raw.lines() {
        let line = line.split('#').next()?.trim();
        if line.is_empty() {
            continue;
        }
        match (section, line) {
            (0, "[Interface]") => {
                section = 1;
                continue;
            }
            (1, "[Peer]") => {
                section = 2;
                continue;
            }
            _ => {}
        }
        let (key, value) = line.split_once('=')?;
        let (key, value) = (key.trim(), value.trim());
        if value.is_empty() || !seen.insert(key) {
            return None;
        }
        match (section, key) {
            (1, "DNS") => {
                node["dns"] = json!(value.split(',').map(str::trim).collect::<Vec<_>>());
                node["remote-dns-resolve"] = json!(true);
            }
            (1, "PrivateKey") => node["private-key"] = json!(value),
            (1, "MTU") => node["mtu"] = json!(value.parse::<u16>().ok()?),
            (1, "Address") => {
                for addr in value.split(',').map(str::trim) {
                    let field = if addr.contains(':') { "ipv6" } else { "ip" };
                    if node.get(field).is_some() {
                        return None;
                    }
                    node[field] = json!(addr);
                }
            }
            (2, "PresharedKey") => node["pre-shared-key"] = json!(value),
            (2, "PublicKey") => node["public-key"] = json!(value),
            (2, "AllowedIPs") => {
                node["allowed-ips"] = json!(value.split(',').map(str::trim).collect::<Vec<_>>())
            }
            (2, "PersistentKeepalive") => {
                node["persistent-keepalive"] = json!(value.parse::<u16>().ok()?)
            }
            (2, "Endpoint") => {
                let server = value.parse::<rill::model::Server>().ok()?;
                node["server"] = json!(server.host);
                node["port"] = json!(server.port);
            }
            _ => return None,
        }
    }
    if section != 2 || !seen.contains("AllowedIPs") {
        return None;
    }
    Some(json!({"proxies":[node]}))
}

fn clash(raw: &str) -> Option<Value> {
    if raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .is_some_and(|l| l.starts_with("[Interface]"))
    {
        return wg_quick(raw);
    }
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
    inspect_for_selector(raw, false)
}

pub(crate) fn inspect_for_selector(raw: &str, live_pool: bool) -> Result<ImportReport, String> {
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
    let mut saw_insecure = false;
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
        if !matches!(
            ty,
            "vless" | "hy2" | "hysteria2" | "ss" | "shadowsocks" | "trojan" | "vmess" | "wireguard"
        ) {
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
        if ty == "vmess" && vmess_legacy_alter_id(item, sing) {
            skipped.push(SkippedNode {
                name,
                protocol: protocol.clone(),
                reason: "暂不支持旧版非 AEAD VMess（alterId > 0）".into(),
            });
            continue;
        }
        let insecure = item.get("skip-cert-verify") == Some(&Value::Bool(true))
            || item.get("tls").and_then(|t| t.get("insecure")) == Some(&Value::Bool(true));
        if raw_name.is_empty()
            || !valid_name(raw_name)
            || (live_pool && !rill::pool::valid_node_name(raw_name))
        {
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
            if insecure {
                saw_insecure = true;
            }
        } else {
            skipped.push(SkippedNode {
                name,
                protocol,
                reason: "包含当前 Rill 暂不支持的传输或参数".into(),
            });
        }
    }
    if saw_insecure {
        warnings.push("部分节点启用了跳过证书校验（skip-cert-verify）".to_owned());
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

const META_KEYS: &[&str] = &[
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

fn allowed(m: &Value, specific: &[&str]) -> bool {
    m.as_object().is_some_and(|map| {
        map.keys().all(|key| {
            specific.contains(&key.as_str()) || {
                let normalized = key.replace('_', "-");
                META_KEYS.contains(&normalized.as_str())
            }
        })
    })
}

fn opt_bool(v: &Value, key: &str) -> Option<Option<bool>> {
    match v.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::Bool(b)) => Some(Some(*b)),
        _ => None,
    }
}

struct RealityRef<'a> {
    public_key: &'a str,
    short_id: &'a str,
}

struct SingTls<'a> {
    sni: &'a str,
    insecure: bool,
    reality: Option<RealityRef<'a>>,
}

fn valid_reality_key(s: &str) -> bool {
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

fn valid_short_id(s: &str) -> bool {
    s.len() <= 16 && s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse the optional sing-box TLS object. Outer None means malformed/unsupported.
fn sing_tls<'a>(m: &'a Value, server: &'a str, allow_reality: bool) -> Option<Option<SingTls<'a>>> {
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
enum TransportOpt<'a> {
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

fn grpc_service_name(raw: &str) -> Option<&str> {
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

fn sing_transport(m: &Value) -> Option<TransportOpt<'_>> {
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

fn endpoint_port(m: &Value, sing: bool) -> Option<u16> {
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

fn parse_rate(v: &Value) -> Option<u32> {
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

fn rate_field(m: &Value, key: &str) -> Option<Option<u32>> {
    match m.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(v) => parse_rate(v).map(Some),
    }
}

fn parse_uuid(s: &str) -> Option<&str> {
    let id = uuid::Uuid::parse_str(s).ok()?;
    (id != uuid::Uuid::nil() && id.to_string().eq_ignore_ascii_case(s)).then_some(s)
}

fn transport_value(m: &Value, sing: bool) -> Option<TransportOpt<'_>> {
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

fn clash_tls<'a>(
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

struct VlessOpts<'a> {
    tls: bool,
    tls_info: SingTls<'a>,
    transport: TransportOpt<'a>,
    flow: Option<&'a str>,
}

fn vless_options<'a>(m: &'a Value, server: &'a str, sing: bool) -> Option<VlessOpts<'a>> {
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

struct Hy2Opts<'a> {
    sni: &'a str,
    insecure: bool,
    obfs: Option<&'a str>,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
}

fn hy2_password(m: &Value) -> Option<&str> {
    let password = match m.get("password") {
        Some(v) if !v.is_null() => v.as_str()?,
        _ => m.get("auth")?.as_str()?,
    };
    text(password).then_some(password)
}

fn hy2_options<'a>(m: &'a Value, server: &'a str, sing: bool) -> Option<Hy2Opts<'a>> {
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

struct TrojanOpts<'a> {
    sni: &'a str,
    insecure: bool,
    transport: TransportOpt<'a>,
}

fn trojan_options<'a>(m: &'a Value, server: &'a str, sing: bool) -> Option<TrojanOpts<'a>> {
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

struct VmessOpts<'a> {
    tls: Option<SingTls<'a>>,
    transport: TransportOpt<'a>,
    cipher: &'static str,
}

fn vmess_cipher(m: &Value, key: &str) -> Option<&'static str> {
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

fn vmess_alter_id(m: &Value, sing: bool) -> Option<()> {
    let key = if sing { "alter_id" } else { "alterId" };
    match m.get(key) {
        None | Some(Value::Null) => Some(()),
        Some(Value::Number(n)) if n.as_u64() == Some(0) => Some(()),
        Some(Value::String(s)) if s.trim() == "0" => Some(()),
        _ => None,
    }
}

fn vmess_legacy_alter_id(m: &Value, sing: bool) -> bool {
    let key = if sing { "alter_id" } else { "alterId" };
    match m.get(key) {
        Some(Value::Number(n)) => n.as_u64().is_some_and(|v| v > 0),
        Some(Value::String(s)) => s.trim().parse::<u64>().is_ok_and(|v| v > 0),
        _ => false,
    }
}

fn vmess_options<'a>(m: &'a Value, server: &'a str, sing: bool) -> Option<VmessOpts<'a>> {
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

fn append_transport_args(
    args: &mut Vec<String>,
    env: &mut Vec<(String, String)>,
    transport: TransportOpt<'_>,
) -> Option<()> {
    match transport {
        TransportOpt::None => Some(()),
        TransportOpt::Ws(ws) => {
            let headers = &ws["headers"];
            let h = headers["Host"].as_str()?;
            let path = ws["path"].as_str()?;
            if !only(headers, &["Host"]) || !host(h) || h.contains(':') || !ws_path(path) {
                return None;
            }
            args.extend(["--ws-host".into(), h.into(), "--ws-path-env".into()]);
            env.push(("RILL_WS_PATH".into(), path.into()));
            Some(())
        }
        TransportOpt::Grpc { service } => {
            args.extend(["--grpc-service".into(), service.into()]);
            Some(())
        }
    }
}

fn parse_node(m: &Value, name: &str, sing: bool, dir: Option<&str>) -> Option<Node> {
    parse_node_info(m, name, sing, dir).map(|(node, _)| node)
}

const SS_CIPHERS: [&str; 3] = ["aes-256-gcm", "aes-128-gcm", "chacha20-poly1305"];

fn ss_cipher(m: &Value, sing: bool) -> Option<String> {
    let raw = m[if sing { "method" } else { "cipher" }].as_str()?;
    let normalized = match raw.to_ascii_lowercase().as_str() {
        // Clash Meta/sing-box name for the same ChaCha20-Poly1305 AEAD cipher.
        "chacha20-ietf-poly1305" => "chacha20-poly1305".to_owned(),
        other => other.to_owned(),
    };
    SS_CIPHERS
        .contains(&normalized.as_str())
        .then_some(normalized)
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
    let port = endpoint_port(m, sing)?;
    let endpoint = if server.contains(':') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    };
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
        let raw = Value::Object(opts).to_string();
        if sing
            || opt_bool(m, "udp")? == Some(false)
            || !rill::builtin::wireguard::valid_options(&raw)
        {
            return None;
        }
        return Some((
            Node {
                name: name.into(),
                args: vec!["wireguard".into(), "--server".into(), endpoint],
                env: vec![("RILL_WG_CONFIG".into(), raw)],
            },
            NodeSummary {
                name: name.into(),
                protocol: "WireGuard",
                udp: true,
                tls: false,
                ws: false,
            },
        ));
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
        let mut args = match dir {
            Some(d) => vec!["native-ss".to_string(), "--module-dir".into(), d.into()],
            None => vec!["ss".to_string()],
        };
        args.extend(["--server".into(), endpoint, "--cipher".into(), cipher]);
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
    match ty {
        "vless" => {
            let uuid = parse_uuid(m["uuid"].as_str()?)?;
            let opts = vless_options(m, server, sing)?;
            let mut args = match dir {
                Some(d) => vec!["native-vless".to_string(), "--module-dir".into(), d.into()],
                None => vec!["vless".to_string()],
            };
            args.extend(["--server".into(), endpoint]);
            if opts.tls {
                args.extend(["--sni".into(), opts.tls_info.sni.into()]);
                if opts.tls_info.insecure {
                    args.push("--insecure".into());
                }
            } else {
                if !server.parse::<IpAddr>().ok()?.is_loopback() {
                    return None;
                }
                args.push("--plain".into());
            }
            if let Some(flow) = opts.flow {
                args.extend(["--flow".into(), flow.into()]);
            }
            if let Some(reality) = opts.tls_info.reality {
                args.extend(["--reality-pbk".into(), reality.public_key.into()]);
                if !reality.short_id.is_empty() {
                    args.extend(["--reality-sid".into(), reality.short_id.into()]);
                }
            }
            let mut env = vec![("RILL_VLESS_UUID".into(), uuid.into())];
            append_transport_args(&mut args, &mut env, opts.transport)?;
            let summary = NodeSummary {
                name: name.into(),
                protocol: "VLESS",
                udp: !opts.transport.is_some(),
                tls: opts.tls,
                ws: opts.transport.is_ws(),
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
        "hy2" | "hysteria2" => {
            let auth = hy2_password(m)?;
            let opts = hy2_options(m, server, sing)?;
            let mut args = match dir {
                Some(d) => vec!["native-hy2".to_string(), "--module-dir".into(), d.into()],
                None => vec!["hy2".to_string()],
            };
            args.extend(["--server".into(), endpoint, "--sni".into(), opts.sni.into()]);
            if opts.insecure {
                args.push("--insecure".into());
            }
            if let Some(obfs) = opts.obfs {
                args.extend(["--obfs".into(), "salamander".into()]);
                let _ = obfs;
            }
            if let Some(up) = opts.up_mbps {
                args.extend(["--up-mbps".into(), up.to_string()]);
            }
            if let Some(down) = opts.down_mbps {
                args.extend(["--down-mbps".into(), down.to_string()]);
            }
            let mut env = vec![("RILL_HY2_AUTH".into(), auth.into())];
            if let Some(password) = opts.obfs {
                env.push(("RILL_HY2_OBFS_PASSWORD".into(), password.into()));
            }
            let summary = NodeSummary {
                name: name.into(),
                protocol: "Hysteria2",
                udp: true,
                tls: true,
                ws: false,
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
        "trojan" => {
            let password = m["password"].as_str().filter(|s| text(s))?;
            let opts = trojan_options(m, server, sing)?;
            let mut args = vec!["trojan".to_string()];
            args.extend(["--server".into(), endpoint, "--sni".into(), opts.sni.into()]);
            if opts.insecure {
                args.push("--insecure".into());
            }
            let mut env = vec![("RILL_TROJAN_PASSWORD".into(), password.into())];
            append_transport_args(&mut args, &mut env, opts.transport)?;
            let summary = NodeSummary {
                name: name.into(),
                protocol: "Trojan",
                udp: !opts.transport.is_some(),
                tls: true,
                ws: opts.transport.is_ws(),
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
        "vmess" => {
            let uuid = parse_uuid(m["uuid"].as_str()?)?;
            let opts = vmess_options(m, server, sing)?;
            let mut args = vec!["vmess".to_string(), "--server".into(), endpoint];
            if let Some(tls) = &opts.tls {
                args.push("--tls".into());
                args.extend(["--sni".into(), tls.sni.into()]);
                if tls.insecure {
                    args.push("--insecure".into());
                }
            }
            args.extend(["--cipher".into(), opts.cipher.into()]);
            let mut env = vec![("RILL_VMESS_UUID".into(), uuid.into())];
            append_transport_args(&mut args, &mut env, opts.transport)?;
            let summary = NodeSummary {
                name: name.into(),
                protocol: "VMess",
                udp: !opts.transport.is_some(),
                tls: opts.tls.is_some(),
                ws: opts.transport.is_ws(),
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
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn wireguard_import_and_build() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let private = STANDARD.encode([7u8; 32]);
        let public = STANDARD.encode([8u8; 32]);
        let conf = format!(
            "[Interface]\nAddress = 10.0.0.2/32, fd12::2/128\nPrivateKey = {private}\n[Peer]\nEndpoint = wg.example:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPublicKey = {public}\nPersistentKeepalive = 25"
        );
        let clash = format!(
            "proxies:\n  - name: wg\n    type: wireguard\n    server: wg.example\n    port: 51820\n    ip: 10.0.0.2\n    private-key: {private}\n    public-key: {public}\n    udp: true"
        );
        let psk = STANDARD.encode([9u8; 32]);
        let enhanced = format!(
            "{clash}\n    pre-shared-key: {psk}\n    dns: [10.0.0.1]\n    remote-dns-resolve: true\n    mtu: 1420\n    allowed-ips: [0.0.0.0/0]"
        );
        let quick = format!(
            "{}\nPresharedKey = {psk}",
            conf.replace("[Peer]", "DNS = 10.0.0.1, fd12::1\n[Peer]")
        );
        for raw in [&conf, &clash, &enhanced, &quick] {
            let report = super::inspect_import(raw).unwrap();
            assert_eq!(report.accepted.len(), 1);
            assert_eq!(report.accepted[0].protocol, "WireGuard");
            let nodes = super::subscription(raw).unwrap();
            let node = &nodes[0].0;
            assert!(!node.args.join(" ").contains(&private));
            assert!(!node.args.join(" ").contains(&psk));
            if raw.contains(&psk) {
                assert!(
                    node.env
                        .iter()
                        .any(|(_, v)| v.contains(&psk) && v.contains("10.0.0.1"))
                );
            }
            assert!(rill::pool::build_node(&node.args, &node.env).is_ok());
        }
        assert!(super::inspect_import(&format!("{conf}\n[Peer]")).is_err());
        assert!(
            super::inspect_import(&format!("{conf}\nPresharedKey = invalid"))
                .unwrap()
                .accepted
                .is_empty()
        );
        for bad in [
            enhanced.replace(&psk, "invalid"),
            enhanced.replace("[10.0.0.1]", "[]"),
            enhanced.replace("10.0.0.1]", "invalid]"),
            enhanced.replace("0.0.0.0/0", "192.0.2.0/24"),
        ] {
            assert!(super::inspect_import(&bad).unwrap().accepted.is_empty());
        }
        assert!(
            super::inspect_import(&clash.replace(&private, "bad"))
                .unwrap()
                .accepted
                .is_empty()
        );
    }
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
        assert!(select(&s, &[injected.clone()], Some("demo"), None).is_ok());
        injected["injectTailscale"] = json!("true");
        assert!(select(&s, &[injected], Some("demo"), None).is_err());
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
            assert_eq!(nodes.len(), 3);
            let unsafe_node = nodes.iter().find(|n| n["name"] == "Unsafe").unwrap();
            assert_eq!(
                unsafe_node["args"],
                json!([
                    "vless",
                    "--server",
                    "edge.example:443",
                    "--sni",
                    "tls.example",
                    "--insecure"
                ])
            );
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
                json!([
                    "hy2",
                    "--server",
                    "edge.example:8443",
                    "--sni",
                    "tls.example"
                ])
            );
            // Each node only carries its own credentials.
            assert!(!a.to_string().contains("node-b-auth"));
            assert!(!b.to_string().contains("11111111-2222"));
            let rendered = pool.to_string();
            assert!(!rendered.contains("SkipMe"));
            assert!(rendered.contains("Unsafe"));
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
            PLAIN.replace("demo", &"x".repeat(65)),
            WS.replace("tls: true", "tls: 'true'"),
            WS.replace("tls: true", "tls: false"),
            WS.replace("tls: true", "tls: true\n    flow: vision"),
            WS.replace("%20", "%zz"),
            WS.replace("Host:", "X: extra, Host:"),
            WS.replace("edge.example", "--plain"),
            format!("dns: {{}}\n{WS}"),
            format!("{WS}\n---\n{PLAIN}"),
            HY.replace("true", "false"),
            HY.replace("true", "true,\"insecure\":\"yes\""),
            HY.replace("443", "443,\"server_port\":443"),
            HY.replace("443", "65536"),
            HY.replace("synthetic-auth", "synthetic-auth\\n"),
            HY.replace("hysteria2", "direct"),
        ] {
            assert!(
                matches!(pick(&raw, Some("demo")), Err(e) if e == NODE || e == PROFILE),
                "{raw}"
            );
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
        assert_eq!(
            report
                .accepted
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>(),
            vec!["Good", "BadTLS", "Vision"]
        );
        let reasons: Vec<_> = report
            .skipped
            .iter()
            .map(|s| (s.name.as_str(), s.protocol.as_str(), s.reason.as_str()))
            .collect();
        assert_eq!(
            reasons,
            vec![
                (
                    "Shadowsocks",
                    "ss",
                    "不支持的 Shadowsocks 加密方式（仅支持 AEAD）"
                ),
                ("PlainPublic", "vless", "不安全选项：非本机地址必须启用 TLS"),
                ("Good", "vless", "节点名称重复，已跳过"),
            ]
        );
        assert_eq!(
            report.warnings,
            vec![
                "已忽略配置中的 DNS 段（Rill 暂不支持 DNS 覆写）".to_owned(),
                "已忽略订阅内分流规则/策略组（当前仅导入节点）".to_owned(),
                "部分节点启用了跳过证书校验（skip-cert-verify）".to_owned(),
            ]
        );
        let skipped = format!("{:?}", report.skipped);
        assert!(!skipped.contains("example"));
        assert!(!skipped.contains("11111111-2222"));
        // Sanitized payload must pass the strict subscription/selection parsers.
        let pairs = subscription(&report.sanitized_payload).unwrap();
        assert_eq!(pairs.len(), 3);
        let bad_tls = pairs.iter().find(|(n, _)| n.name == "BadTLS").unwrap();
        assert!(bad_tls.0.args.iter().any(|a| a == "--insecure"));
        let vision = pairs.iter().find(|(n, _)| n.name == "Vision").unwrap();
        assert!(
            vision
                .0
                .args
                .windows(2)
                .any(|w| w[0] == "--flow" && w[1] == "xtls-rprx-vision")
        );
        assert!(
            list_nodes(&json!({"format":"Clash","rawConfig":report.sanitized_payload})).is_ok()
        );
    }

    #[test]
    fn tolerant_import_accepts_empty_flow_cipher_alias_and_mport() {
        let raw = "proxies:
  - {name: EmptyFlow, type: vless, server: edge.example, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: true, servername: tls.example, flow: ''}
  - {name: ChaCha, type: ss, server: 192.0.2.5, port: 8388, cipher: chacha20-ietf-poly1305, password: synthetic-auth}
  - {name: Hopping, type: hysteria2, server: edge.example, port: 50000, ports: 50000-60000, mport: 50000-60000, password: synthetic-auth, sni: edge.example}";
        let report = inspect_import(raw).unwrap();
        assert_eq!(report.accepted.len(), 3);
        let pairs = subscription(&report.sanitized_payload).unwrap();
        let flow = pairs.iter().find(|(n, _)| n.name == "EmptyFlow").unwrap();
        assert!(!flow.0.args.iter().any(|a| a == "--flow"));
        let ss = pairs.iter().find(|(n, _)| n.name == "ChaCha").unwrap();
        assert!(
            ss.0.args
                .windows(2)
                .any(|w| w[0] == "--cipher" && w[1] == "chacha20-poly1305")
        );
        let hy = pairs.iter().find(|(n, _)| n.name == "Hopping").unwrap();
        assert!(
            hy.0.args
                .windows(2)
                .any(|w| w[0] == "--server" && w[1] == "edge.example:50000")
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
        assert_eq!(
            report
                .accepted
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>(),
            vec!["ok", "insecure"]
        );
        assert_eq!(report.skipped.len(), 2);
        assert_eq!(
            report.skipped[0].reason,
            "包含当前 Rill 暂不支持的传输或参数"
        );
        assert_eq!(report.skipped[1].reason, "暂不支持协议 direct");
        assert_eq!(report.warnings.len(), 4);
        assert!(report.warnings.iter().any(|w| w.contains("DNS")));
        assert!(report.warnings.iter().any(|w| w.contains("分流规则")));
        assert!(report.warnings.iter().any(|w| w.contains("入站")));
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("skip-cert-verify"))
        );
        assert!(!format!("{:?}", report.skipped).contains("auth-secret"));
        let pairs = subscription(&report.sanitized_payload).unwrap();
        assert_eq!(pairs.len(), 2);
        assert!(pairs[0].1.get("outbounds").is_some());
        let insecure = pairs.iter().find(|(n, _)| n.name == "insecure").unwrap();
        assert!(insecure.0.args.iter().any(|a| a == "--insecure"));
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
            [
                "ss",
                "--server",
                "192.0.2.5:8388",
                "--cipher",
                "aes-256-gcm"
            ]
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
            [
                "ss",
                "--server",
                "192.0.2.5:8388",
                "--cipher",
                "aes-128-gcm"
            ]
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

    #[test]
    fn pool_dns_excludes_proxy_server_domains_from_fakeip() {
        let settings = json!({
            "activeProfileId": "p",
            "mode": "global",
            "tunMode": true,
            "fakeIp": true,
            "dns": {"override": true, "fakeIpRange": "198.18.0.0/15"}
        });
        let node = pick(WS, Some("demo")).unwrap();
        let profiles = [profile(WS)];
        let pool = pool_document(
            &settings,
            &profiles,
            &node,
            Path::new("/nonexistent-lumi-data"),
        )
        .unwrap();
        let exclude: Vec<&str> = pool["dns"]["fakeIpExclude"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(exclude, vec!["edge.example"]);
        let direct: Vec<&str> = pool["dns"]["directDomains"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(direct, vec!["edge.example"]);

        // IP-literal server endpoints are not domains and are never emitted.
        let node = pick(PLAIN, Some("demo")).unwrap();
        let profiles = [profile(PLAIN)];
        let pool = pool_document(
            &settings,
            &profiles,
            &node,
            Path::new("/nonexistent-lumi-data"),
        )
        .unwrap();
        assert!(pool["dns"].get("fakeIpExclude").is_none());
        assert!(pool["dns"].get("directDomains").is_none());

        // Without a dns block nothing is appended.
        let settings = json!({"activeProfileId": "p", "mode": "global"});
        let node = pick(WS, Some("demo")).unwrap();
        let profiles = [profile(WS)];
        let pool = pool_document(
            &settings,
            &profiles,
            &node,
            Path::new("/nonexistent-lumi-data"),
        )
        .unwrap();
        assert!(pool.get("dns").is_none());
    }

    #[test]
    fn pool_injects_tailscale_outbound_and_split_rules() {
        let settings = json!({
            "activeProfileId": "p",
            "mode": "rule",
            "rules": [
                {"type": "DOMAIN-SUFFIX", "payload": "corp.example", "target": "DIRECT"},
                {"type": "MATCH", "payload": "", "target": "demo"}
            ]
        });
        let node = pick(PLAIN, Some("demo")).unwrap();
        let profiles = [profile(PLAIN)];
        let ts = TailscaleRouteConfig {
            socks_addr: "127.0.0.1:41000".into(),
            subnets: vec![
                "192.168.10.0/24".into(),
                "fd00:10::/64".into(),
                "bogus".into(),
                "10.0.0.0/33".into(),
                "0.0.0.0/0".into(),
                "192.168.10.0/24".into(),
            ],
            exit_node: false,
        };
        let pool = pool_document_with_tailscale(
            &settings,
            &profiles,
            &node,
            Path::new("/nonexistent-lumi-data"),
            Some(&ts),
        )
        .unwrap();
        let tailscale = pool["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["name"] == "TAILSCALE")
            .expect("TAILSCALE outbound injected");
        assert_eq!(
            tailscale["args"],
            json!(["socks5", "--server", "127.0.0.1:41000"])
        );
        assert_eq!(tailscale["env"], json!([]));
        assert_eq!(pool["routing"]["mode"], "rule");
        let rules = pool["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 7);
        assert_eq!(
            rules[0],
            json!({"type":"IP-CIDR","payload":"100.64.0.0/10","target":"TAILSCALE"})
        );
        assert_eq!(
            rules[1],
            json!({"type":"IP-CIDR6","payload":"fd7a:115c:a1e0::/48","target":"TAILSCALE"})
        );
        assert_eq!(
            rules[2],
            json!({"type":"DOMAIN-SUFFIX","payload":"ts.net","target":"TAILSCALE"})
        );
        assert_eq!(
            rules[3],
            json!({"type":"IP-CIDR","payload":"192.168.10.0/24","target":"TAILSCALE"})
        );
        assert_eq!(
            rules[4],
            json!({"type":"IP-CIDR6","payload":"fd00:10::/64","target":"TAILSCALE"})
        );
        assert_eq!(rules[5]["payload"], "corp.example");
        assert_eq!(rules[6]["type"], "MATCH");

        // Global / direct modes are preserved for every non-Tailscale flow via
        // a trailing MATCH while Tailscale rules stay first.
        let ts_empty = TailscaleRouteConfig {
            socks_addr: "127.0.0.1:41001".into(),
            subnets: vec![],
            exit_node: false,
        };
        for (mode, expected) in [("global", "GLOBAL"), ("direct", "DIRECT")] {
            let settings = json!({"activeProfileId":"p", "mode": mode});
            let pool = pool_document_with_tailscale(
                &settings,
                &profiles,
                &node,
                Path::new("/nonexistent-lumi-data"),
                Some(&ts_empty),
            )
            .unwrap();
            assert_eq!(pool["routing"]["mode"], "rule");
            let rules = pool["routing"]["rules"].as_array().unwrap();
            assert_eq!(rules.len(), 4);
            assert_eq!(rules[0]["target"], "TAILSCALE");
            assert_eq!(
                rules[3],
                json!({"type":"MATCH","payload":"","target":expected})
            );
        }

        // Invalid SOCKS addresses and reserved node names are rejected.
        for addr in ["0.0.0.0:41000", "127.0.0.1:0", "127.0.0.1", "::1:41000"] {
            let bad = TailscaleRouteConfig {
                socks_addr: addr.into(),
                subnets: vec![],
                exit_node: false,
            };
            assert!(
                pool_document_with_tailscale(
                    &json!({"activeProfileId":"p","mode":"global"}),
                    &profiles,
                    &node,
                    Path::new("/nonexistent-lumi-data"),
                    Some(&bad),
                )
                .is_err(),
                "expected invalid address rejection for {addr}"
            );
        }
        let reserved_raw = PLAIN.replace("name: demo", "name: TAILSCALE");
        let reserved = pick(&reserved_raw, Some("TAILSCALE")).unwrap();
        assert!(
            pool_document_with_tailscale(
                &json!({"activeProfileId":"p","mode":"global"}),
                &[profile(&reserved_raw)],
                &reserved,
                Path::new("/nonexistent-lumi-data"),
                Some(&ts_empty),
            )
            .is_err()
        );

        let mut opted_out = profile(&reserved_raw);
        opted_out["injectTailscale"] = json!(false);
        opted_out["injectTailscaleOverride"] = json!(true);
        assert!(
            pool_document_with_tailscale(
                &settings,
                &[opted_out],
                &reserved,
                Path::new("/nonexistent-lumi-data"),
                Some(&ts_empty),
            )
            .is_err()
        );

        // Without embedded Tailscale the document matches the legacy shape.
        let pool = pool_document_with_tailscale(
            &json!({"activeProfileId":"p","mode":"global"}),
            &profiles,
            &node,
            Path::new("/nonexistent-lumi-data"),
            None,
        )
        .unwrap();
        assert!(pool.get("routing").is_none());
        assert!(
            pool["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|n| n["name"] != "TAILSCALE")
        );
    }

    #[test]
    fn tailscale_only_worker_plan_requires_no_profile_and_routes_only_tailscale() {
        let dir = tempfile::tempdir().unwrap();
        let ts = TailscaleRouteConfig {
            socks_addr: "127.0.0.1:63294".into(),
            subnets: vec!["192.168.50.0/24".into(), "100.64.0.0/10".into()],
            exit_node: false,
        };
        // Without an exit node stored mode/rules must not leak into the
        // Tailscale-only plan: only tailnet destinations leave via the helper.
        let settings = json!({
            "activeProfileId": "",
            "mode": "rule",
            "rules": [{"type":"DOMAIN","payload":"blocked.example","target":"REJECT"}]
        });
        let (node, pool) = worker_plan(&settings, &[], dir.path(), Some(&ts)).unwrap();
        assert_eq!(node.name, "TAILSCALE");
        assert_eq!(node.args, ["socks5", "--server", "127.0.0.1:63294"]);
        assert_eq!(pool["primary"], "TAILSCALE");
        let names: Vec<_> = pool["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["TAILSCALE"]);
        let routing = &pool["routing"];
        assert_eq!(routing["mode"], "rule");
        let rules = routing["rules"].as_array().unwrap();
        // 3 fixed Tailscale rules + 1 new subnet (100.64.0.0/10 is a duplicate) + MATCH DIRECT.
        assert_eq!(rules.len(), 5);
        assert_eq!(rules[3]["payload"], "192.168.50.0/24");
        assert_eq!(rules[3]["target"], "TAILSCALE");
        assert_eq!(
            rules[4],
            json!({"type":"MATCH","payload":"","target":"DIRECT"})
        );
        let plan =
            rill::router::compile_routing_value(routing, rill::router::RoutingMode::Global, false)
                .unwrap();
        let ts_target = rill::Target::from_address("lumi.tailbcbb65.ts.net:443").unwrap();
        assert_eq!(
            plan.evaluate(rill::router::NetProto::Tcp, &ts_target)
                .action,
            rill::router::RuleAction::Outbound("TAILSCALE".into())
        );
        let other = rill::Target::from_address("example.com:443").unwrap();
        assert_eq!(
            plan.evaluate(rill::router::NetProto::Tcp, &other).action,
            rill::router::RuleAction::Direct
        );
        let blocked = rill::Target::from_address("blocked.example:443").unwrap();
        assert_eq!(
            plan.evaluate(rill::router::NetProto::Tcp, &blocked).action,
            rill::router::RuleAction::Direct
        );
        // TUN/FakeIP still forwards a DNS block in this mode.
        let mut tun = settings.clone();
        tun["fakeIp"] = json!(true);
        let (_, pool) = worker_plan(&tun, &[], dir.path(), Some(&ts)).unwrap();
        assert_eq!(pool["dns"]["fakeIp"], true);

        // Without an enabled Tailscale helper the missing profile is still an error.
        assert_eq!(
            worker_plan(&settings, &[], dir.path(), None)
                .err()
                .as_deref(),
            Some(PROFILE)
        );
        // A selected profile stays in charge, even if its config is broken.
        let broken = vec![json!({"id":"p","format":"Clash","rawConfig":"not: [valid"})];
        let mut selected = settings.clone();
        selected["activeProfileId"] = json!("p");
        assert!(!no_active_profile(&selected, &broken));
        assert!(worker_plan(&selected, &broken, dir.path(), Some(&ts)).is_err());

        // The reported routing document matches the Tailscale-only plan too.
        let (_, pool) = worker_plan(&settings, &[], dir.path(), Some(&ts)).unwrap();
        assert_eq!(
            effective_routing_document(&settings, &[], dir.path(), Some(&ts))
                .unwrap()
                .unwrap(),
            pool["routing"]
        );
    }

    #[test]
    fn tailscale_only_with_exit_node_applies_mode_and_user_rules() {
        let dir = tempfile::tempdir().unwrap();
        let ts = TailscaleRouteConfig {
            socks_addr: "127.0.0.1:63295".into(),
            subnets: vec!["192.168.50.0/24".into()],
            exit_node: true,
        };
        let eval = |plan: &rill::router::RulePlan, host: &str| {
            plan.evaluate(
                rill::router::NetProto::Tcp,
                &rill::Target::from_address(host).unwrap(),
            )
            .action
        };
        // Rule mode: Tailscale rules first, then user rules; the fallback
        // `GLOBAL` resolves to the primary TAILSCALE outbound → exit node.
        let settings = json!({
            "activeProfileId": "",
            "mode": "rule",
            "rules": [
                {"type":"DOMAIN-SUFFIX","payload":"cn.example","target":"DIRECT"},
                {"type":"DOMAIN","payload":"blocked.example","target":"REJECT"}
            ]
        });
        let (node, pool) = worker_plan(&settings, &[], dir.path(), Some(&ts)).unwrap();
        assert_eq!(node.name, "TAILSCALE");
        assert_eq!(pool["primary"], "TAILSCALE");
        let routing = &pool["routing"];
        assert_eq!(routing["mode"], "rule");
        let rules = routing["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 6); // 3 fixed + 1 subnet + 2 user rules
        assert_eq!(rules[4]["payload"], "cn.example");
        assert_eq!(rules[5]["payload"], "blocked.example");
        let plan =
            rill::router::compile_routing_value(routing, rill::router::RoutingMode::Global, false)
                .unwrap();
        assert_eq!(
            eval(&plan, "lumi.tailbcbb65.ts.net:443"),
            rill::router::RuleAction::Outbound("TAILSCALE".into())
        );
        assert_eq!(
            eval(&plan, "www.cn.example:443"),
            rill::router::RuleAction::Direct
        );
        assert_eq!(
            eval(&plan, "blocked.example:443"),
            rill::router::RuleAction::Reject
        );
        assert_eq!(
            eval(&plan, "www.google.com:443"),
            rill::router::RuleAction::Outbound("GLOBAL".into())
        );
        assert_eq!(
            effective_routing_document(&settings, &[], dir.path(), Some(&ts))
                .unwrap()
                .unwrap(),
            *routing
        );

        // Global mode: non-Tailscale traffic matches GLOBAL → the TAILSCALE
        // primary, which reaches the internet through the exit node.
        let global = json!({
            "activeProfileId": "",
            "mode": "global",
            "rules": [{"type":"DOMAIN","payload":"ignored.example","target":"DIRECT"}]
        });
        let (_, pool) = worker_plan(&global, &[], dir.path(), Some(&ts)).unwrap();
        let rules = pool["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 5); // 3 fixed + 1 subnet + MATCH GLOBAL
        assert_eq!(
            rules[4],
            json!({"type":"MATCH","payload":"","target":"GLOBAL"})
        );
        assert_eq!(pool["routing"]["mode"], "rule");

        // Direct mode: only Tailscale destinations leave via the helper.
        let direct = json!({"activeProfileId": "", "mode": "direct"});
        let (_, pool) = worker_plan(&direct, &[], dir.path(), Some(&ts)).unwrap();
        let rules = pool["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 5); // 3 fixed + 1 subnet + MATCH DIRECT
        assert_eq!(
            rules[4],
            json!({"type":"MATCH","payload":"","target":"DIRECT"})
        );
    }

    #[test]
    fn grpc_transport_parses_for_trojan_vmess_and_vless() {
        let clash = r#"
proxies:
  - name: TJ-GRPC
    type: trojan
    server: tj.example.com
    port: 443
    password: secret-password
    sni: tj.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: GunService
  - name: VM-GRPC
    type: vmess
    server: vm.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    alterId: 0
    cipher: auto
    tls: true
    servername: vm.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: /vm/gun
  - name: VL-GRPC
    type: vless
    server: vl.example.com
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    tls: true
    servername: vl.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: vless-svc
"#;
        let report = inspect_import(clash).unwrap();
        assert_eq!(report.accepted.len(), 3);
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        let doc: Value = serde_json::from_str(&report.sanitized_payload).unwrap();
        let proxies = doc["proxies"].as_array().unwrap();
        for (item, expected_svc) in proxies.iter().zip(["GunService", "vm/gun", "vless-svc"]) {
            let name = item["name"].as_str().unwrap();
            let node = parse_node(item, name, false, None).unwrap();
            assert!(
                node.args
                    .windows(2)
                    .any(|w| w == ["--grpc-service", expected_svc]),
                "{:?}",
                node.args
            );
            if item["type"] != "vless" {
                rill::pool::build_node(&node.args, &node.env).unwrap();
            }
        }

        let sing = json!({
            "outbounds": [
                {
                    "tag": "SB-TJ-GRPC",
                    "type": "trojan",
                    "server": "tj.example.com",
                    "server_port": 443,
                    "password": "secret-password",
                    "tls": {"enabled": true, "server_name": "tj.example.com"},
                    "transport": {
                        "type": "grpc",
                        "service_name": "GunService",
                        "idle_timeout": "15s",
                        "ping_timeout": "15s",
                        "permit_without_stream": false
                    }
                }
            ]
        })
        .to_string();
        let sb_report = inspect_import(&sing).unwrap();
        assert_eq!(sb_report.accepted.len(), 1);
        assert!(sb_report.skipped.is_empty(), "{:?}", sb_report.skipped);
        let sb_doc: Value = serde_json::from_str(&sb_report.sanitized_payload).unwrap();
        let sb_node = parse_node(&sb_doc["outbounds"][0], "SB-TJ-GRPC", true, None).unwrap();
        assert!(
            sb_node
                .args
                .windows(2)
                .any(|w| w == ["--grpc-service", "GunService"])
        );
        rill::pool::build_node(&sb_node.args, &sb_node.env).unwrap();
    }
}
