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
        ],
    ) || settings["mode"] != "global"
        || !["systemProxy", "tunMode", "allowLan", "fakeIp"]
            .iter()
            .all(|key| off(settings, key))
    {
        return Err(
            "Rill requires global loopback mode without system proxy, TUN or FakeIP".into(),
        );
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
    if settings.get("dns").is_some_and(|dns| {
        !only(
            dns,
            &[
                "override",
                "directServer",
                "remoteServer",
                "strategy",
                "fakeIpv4Range",
                "fakeIpv6Range",
                "sniff",
                "hosts",
            ],
        ) || !off(dns, "override")
            || dns
                .get("hosts")
                .is_some_and(|h| !h.is_null() && !h.as_array().is_some_and(Vec::is_empty))
    }) {
        return Err("Rill does not support DNS overrides".into());
    }
    match (port(&settings["mixedPort"]), port(&settings["apiPort"])) {
        (Some(a), Some(b)) if a != b => Ok(()),
        _ => Err("Rill requires distinct valid mixed and API ports".into()),
    }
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
    let server = m["server"].as_str().filter(|s| host(s))?;
    let port = port(&m[if sing { "server_port" } else { "port" }])?;
    let (protocol, key, auth) = match m["type"].as_str()? {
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
    let endpoint = if server.contains(':') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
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
    Some(Node {
        name: name.into(),
        args,
        env,
    })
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
        for patch in [
            json!({"mode":"rule"}),
            json!({"mixedPort":65535}),
            json!({"apiPort":0}),
            json!({"mixedPort":65536}),
            json!({"apiPort":"9000"}),
            json!({"systemProxy":true}),
            json!({"allowLan":true}),
            json!({"fakeIp":true}),
            json!({"tunMode":true}),
            json!({"systemProxy":"false"}),
            json!({"dns":{"override":true}}),
            json!({"dns":{"hosts":["localhost=127.0.0.1"]}}),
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
}
