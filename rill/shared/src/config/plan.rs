//! The startup document: selected node, pool and fallback policy.
use super::*;

pub(super) fn environment(key: &str) -> Result<Option<String>, String> {
    env::var_os(key)
        .map(|v| v.into_string().map_err(|_| format!("invalid {key}")))
        .transpose()
}

/// Omitted fields mean strict, malformed fields never grant permission.
pub(super) fn policy(settings: &Value) -> Result<(bool, bool, &str), String> {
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

pub(super) fn active<'a>(settings: &Value, profiles: &'a [Value]) -> Result<&'a Value, String> {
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
    let primary = select(settings, profiles, name.as_deref(), dir.as_deref())?;
    failover(settings, profiles, &primary, dir.as_deref())?;
    Ok(primary)
}

/// Fallback policy handed to Rill next to the nodes it refers to.
pub(super) fn failover(
    settings: &Value,
    profiles: &[Value],
    primary: &Node,
    dir: Option<&str>,
) -> Result<Option<Failover>, String> {
    let (auto_switch, direct_fallback, backup) = policy(settings)?;
    if !auto_switch && !direct_fallback && settings["exitRoute"].is_null() {
        return Ok(None);
    }
    let backup = if auto_switch {
        if primary.name == backup {
            return Err("backup must differ from primary".into());
        }
        Some(select(settings, profiles, Some(backup), dir)?)
    } else {
        None
    };
    // Resolve references only from the active profile. The UI never supplies
    // module paths or alternate credentials.
    let mut names = HashSet::new();
    let mut route_nodes = Vec::new();
    for route in rill::exit_route::parse_routes(&settings["exitRoute"])? {
        if let Some(name) = route.node
            && names.insert(name.clone())
        {
            route_nodes.push(select(settings, profiles, Some(&name), dir)?);
        }
    }
    Ok(Some(Failover {
        auto_switch,
        direct_fallback,
        backup,
        direct: direct_fallback.then(|| NodeConfig::Direct {
            module_dir: dir.map(Into::into),
        }),
        exit_route: settings["exitRoute"].clone(),
        route_nodes,
    }))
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
        present |= node.name == primary.name;
        nodes.push(node);
    }
    if !present {
        return Err(NODE.into());
    }
    let mut pool = json!({"primary": primary.name, "nodes": nodes});
    if let Some(failover) = failover(settings, profiles, primary, dir.as_deref())? {
        pool["failover"] = json!(failover);
    }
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
        nodes.push(json!(tailscale_node(ts)?));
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

/// The embedded helper's loopback proxy as an outbound.
pub fn tailscale_node(route: &TailscaleRouteConfig) -> Result<Node, String> {
    Ok(Node {
        name: TAILSCALE_OUTBOUND.into(),
        config: NodeConfig::Socks5 {
            server: route.socks_addr.parse()?,
        },
    })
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
    let node = tailscale_node(tailscale_route)?;
    let routing = tailscale_only_routing(settings, data_dir, tailscale_route)?;
    let mut pool = json!({
        "primary": &node.name,
        "nodes": [&node],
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
