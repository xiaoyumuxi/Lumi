//! Rule profiles and the routing document they compile to.
use super::*;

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

pub(super) const TAILSCALE_OUTBOUND: &str = "TAILSCALE";

pub(super) fn tailscale_socks_valid(addr: &str) -> bool {
    addr.parse::<SocketAddr>()
        .is_ok_and(|socket| socket.ip().is_loopback() && socket.port() != 0)
}

pub fn tailnet_rule_count(ts: &TailscaleRouteConfig) -> usize {
    tailscale_rule_values(ts).len()
}

pub(super) fn tailscale_rule_values(ts: &TailscaleRouteConfig) -> Vec<Value> {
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
    // Only a configured exit may carry Internet probes. The automatic
    // tailnet/subnet prefix is private traffic, never evidence about the exit.
    if let Some(ts) =
        tailscale_route.filter(|ts| ts.exit_node && mode != rill::router::RoutingMode::Direct)
    {
        doc["exitRuleStart"] = json!(tailnet_rule_count(ts));
    }
    if settings.get("protocolRouting").is_some()
        && (tailscale_route.is_none() || mode == rill::router::RoutingMode::Rule)
    {
        doc["protocolRouting"] = json!(rill::router::protocol_routing(settings)?);
    }
    Ok(Some(doc))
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
pub(super) fn tailscale_only_routing(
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
pub(super) fn profile_route<'a>(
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

/// Match the same profile override as the worker, not merely a running helper.
pub fn injects_tailnet(
    settings: &Value,
    profiles: &[Value],
    route: Option<&TailscaleRouteConfig>,
) -> bool {
    profile_route(settings, profiles, route).is_ok_and(|r| r.is_some())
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
