//! Reading subscriptions: formats, tolerant import and node lists.
use super::*;

// Convert a single wg-quick peer into the same validated private node as Clash.
// Reject unsupported directives instead of executing hooks or dropping policy.
pub(super) fn wg_quick(raw: &str) -> Option<Value> {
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

pub(super) fn clash(raw: &str) -> Option<Value> {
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

pub(super) fn select(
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

pub(super) fn summaries(profile: &Value) -> Result<Vec<NodeSummary>, String> {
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

pub(super) fn display_text(s: &str, max: usize) -> String {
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

pub(super) fn protocol_label(s: &str) -> String {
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
