//! Resolver settings, and keeping proxy servers out of FakeIP.
use super::*;

/// Build the `dns` block forwarded to `rill` through `--lumi-pool-stdin`.
/// Only emitted when FakeIP, TUN or DNS override is enabled.
pub(super) fn pool_dns(settings: &Value) -> Option<Value> {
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

/// Proxy server hostnames (not IP addresses) of every node in the
/// generated pool. These must bypass FakeIP so a proxy is never dialed by a
/// placeholder address.
pub(super) fn proxy_server_domains(pool: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let Some(nodes) = pool["nodes"].as_array() else {
        return out;
    };
    for node in nodes {
        let Some(server) = node["config"]["server"]
            .as_str()
            .and_then(|raw| raw.parse::<rill::model::Server>().ok())
        else {
            continue;
        };
        let host = server.host.trim_end_matches('.').to_ascii_lowercase();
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
    out
}

/// Append every configured proxy server domain to `dns.fakeIpExclude` and
/// `dns.directDomains` (only when the pool actually carries a `dns` block),
/// deduplicated. Excluding them from FakeIP stops a proxy from ever being
/// dialed by a placeholder address, and resolving them directly breaks the
/// dependency on the tunnel they establish.
pub(super) fn append_proxy_domains_to_dns(pool: &mut Value) {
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
