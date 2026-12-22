//! Validation of stored settings.
use super::*;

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

pub(super) fn network_flag(settings: &Value, key: &str) -> Result<bool, String> {
    match settings.get(key) {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err("invalid network policy".into()),
    }
}

pub(super) fn validate_ipv4_cidr(raw: &str) -> Result<(), String> {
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

pub(super) fn validate_dns(dns: &Value) -> Result<(), String> {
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
