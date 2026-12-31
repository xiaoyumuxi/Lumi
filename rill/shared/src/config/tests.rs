fn view(node: &Node) -> Value {
    json!(node.config)
}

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
        let shown = format!("{node:?}");
        assert!(!shown.contains(&private) && !shown.contains(&psk));
        if raw.contains(&psk) {
            let options = &view(node)["options"];
            assert_eq!(options["pre-shared-key"], json!(psk));
            assert!(options["dns"].to_string().contains("10.0.0.1"));
        }
        assert!(node.config.clone().build().is_ok());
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
    assert_eq!(
        view(&n),
        json!({
            "type": "vless", "server": "edge.example:8443",
            "uuid": "11111111-2222-4333-8444-555555555555",
            "tls": {"sni": "tls.example"},
            "transport": {"type": "ws", "host": "ws.example", "path": "/private?t=abc%20d"}
        })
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
    assert_eq!(
        view(&pick(PLAIN, Some("demo")).unwrap()),
        json!({"type": "vless", "server": "127.0.0.1:443", "uuid": "11111111-2222-4333-8444-555555555555"})
    );
    let s = json!({"activeProfileId":"p"});
    let profiles = [profile(HY)];
    let dir = if cfg!(windows) {
        r"C:\modules"
    } else {
        "/modules"
    };
    let n = select(&s, &profiles, Some("demo"), Some(dir)).unwrap();
    assert_eq!(
        view(&n),
        json!({
            "type": "hysteria2", "server": "[::1]:443", "auth": "synthetic-auth",
            "tls": {"sni": "tls.example"}, "moduleDir": dir
        })
    );
    assert!(select(&s, &profiles, None, Some("relative")).is_err());
    let hy2 = pick(
        "proxies: [{name: demo, type: hy2, server: edge.example, port: 443, password: example}]",
        None,
    )
    .unwrap();
    assert_eq!(
        view(&hy2),
        json!({"type": "hysteria2", "server": "edge.example:443", "auth": "example",
                "tls": {"sni": "edge.example"}})
    );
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
            unsafe_node["config"],
            json!({"type": "vless", "server": "edge.example:443", "uuid": "11111111-2222-4333-8444-555555555555",
                    "tls": {"sni": "tls.example", "insecure": true}})
        );
        let a = nodes.iter().find(|n| n["name"] == "A").unwrap();
        assert_eq!(
            a["config"],
            json!({"type": "vless", "server": "127.0.0.1:443", "uuid": "11111111-2222-4333-8444-555555555555"})
        );
        let b = nodes.iter().find(|n| n["name"] == "B").unwrap();
        assert_eq!(
            b["config"],
            json!({"type": "hysteria2", "server": "edge.example:8443", "auth": "node-b-auth",
                    "tls": {"sni": "tls.example"}})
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
    assert!(bad_tls.0.config.tls().unwrap().insecure);
    let vision = pairs.iter().find(|(n, _)| n.name == "Vision").unwrap();
    assert_eq!(view(&vision.0)["flow"], "xtls-rprx-vision");
    assert!(list_nodes(&json!({"format":"Clash","rawConfig":report.sanitized_payload})).is_ok());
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
    assert!(view(&flow.0).get("flow").is_none());
    let ss = pairs.iter().find(|(n, _)| n.name == "ChaCha").unwrap();
    assert_eq!(view(&ss.0)["cipher"], "chacha20-poly1305");
    let hy = pairs.iter().find(|(n, _)| n.name == "Hopping").unwrap();
    assert_eq!(view(&hy.0)["server"], "edge.example:50000");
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
    assert!(insecure.0.config.tls().unwrap().insecure);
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
            view(&node),
            json!({"type": "shadowsocks", "server": "192.0.2.5:8388", "cipher": normalized,
                    "password": "ss-test-pass"})
        );
        assert!(!format!("{node:?}").contains("ss-test-pass"));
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
        view(&node),
        json!({"type": "shadowsocks", "server": "edge.example:8388", "cipher": "aes-256-gcm",
                    "password": "ss-test-pass", "moduleDir": dir})
    );

    let sing = r#"{"outbounds":[{"tag":"ss1","type":"shadowsocks","server":"::1","server_port":8388,"method":"aes-128-gcm","password":"ss-test-pass"}]}"#;
    let node = pick(sing, Some("ss1")).unwrap();
    assert_eq!(
        view(&node),
        json!({"type": "shadowsocks", "server": "[::1]:8388", "cipher": "aes-128-gcm",
                    "password": "ss-test-pass"})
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
        view(&pairs[0].0),
        json!({"type": "shadowsocks", "server": "192.0.2.5:8388", "cipher": "aes-256-gcm",
                    "password": "ss-test-pass"})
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
        view(&pairs[0].0),
        json!({"type": "shadowsocks", "server": "192.0.2.5:8388", "cipher": "aes-128-gcm",
                    "password": "ss-test-pass"})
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
        view(&pairs[2].0),
        json!({"type": "shadowsocks", "server": "192.0.2.5:8388", "cipher": "chacha20-poly1305",
                    "password": "ss-test-pass"})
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
        tailscale["config"],
        json!({"type": "socks5", "server": "127.0.0.1:41000"})
    );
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

    assert!(pool["routing"].get("exitRuleStart").is_none());
    let with_exit = TailscaleRouteConfig {
        exit_node: true,
        ..ts.clone()
    };
    for mode in ["global", "direct", "rule"] {
        let doc = routing_document(&json!({"mode":mode}), Path::new("."), Some(&with_exit))
            .unwrap()
            .unwrap();
        assert_eq!(
            doc["exitRuleStart"].as_u64(),
            (mode != "direct").then_some(5)
        );
        crate::runtime::compile(&doc).unwrap();
    }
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
    assert_eq!(
        view(&node),
        json!({"type": "socks5", "server": "127.0.0.1:63294"})
    );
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
fn tailscale_subscription_binding_affects_public_traffic_only_with_an_exit_node() {
    use rill::router::{NetProto, RuleAction};

    let dir = tempfile::tempdir().unwrap();
    let mut profiles = Vec::new();
    let (id, _) = crate::state::ensure_tailscale(&mut profiles, 1);
    let settings = json!({
        "activeProfileId": id, "mode": "rule",
        "rules": [{"type":"MATCH","payload":"","target":"DIRECT"}],
        "ruleProfiles": [{"id":"work","name":"Work","rules":[
            {"type":"DOMAIN","payload":"work.example","target":"GLOBAL"}
        ]}]
    });
    let target = rill::Target::from_address("work.example:443").unwrap();
    for (binding, exit_node, expected) in [
        ("work", false, RuleAction::Direct),
        ("work", true, RuleAction::Outbound("GLOBAL".into())),
        ("", true, RuleAction::Direct),
    ] {
        crate::state::bind_rule_profile(&settings, &mut profiles[0], binding).unwrap();
        let ts = TailscaleRouteConfig {
            socks_addr: "127.0.0.1:63295".into(),
            subnets: vec![],
            exit_node,
        };
        let (_, pool) = worker_plan(&settings, &profiles, dir.path(), Some(&ts)).unwrap();
        let live = effective_routing_document(&settings, &profiles, dir.path(), Some(&ts))
            .unwrap()
            .unwrap();
        assert_eq!(live, pool["routing"]);
        let plan = crate::runtime::compile(&live).unwrap();
        assert_eq!(plan.evaluate(NetProto::Tcp, &target).action, expected);
    }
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
        assert_eq!(view(&node)["transport"]["service"], expected_svc);
        if item["type"] != "vless" {
            node.config.build().unwrap();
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
    assert_eq!(view(&sb_node)["transport"]["service"], "GunService");
    sb_node.config.build().unwrap();
}
