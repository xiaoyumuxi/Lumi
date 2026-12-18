use super::*;
use axum::body::Bytes;
use std::{net::TcpListener, path::Path};

const CLASH: &str = "proxies:
  - {name: A, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}
  - {name: B, type: vless, server: 127.0.0.1, port: 8443, uuid: 11111111-2222-4333-8444-555555555555}";
const SING: &str = r#"{"outbounds":[{"tag":"C","type":"vless","server":"127.0.0.1","server_port":443,"uuid":"11111111-2222-4333-8444-555555555555"}]}"#;

fn fixture(dir: &Path) -> Shared {
    let listeners = [(); 4].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let [listen, ipc, mixed, api] = listeners.each_ref().map(|s| s.local_addr().unwrap());
    let (mut settings, _) = config::load(dir).unwrap();
    settings["mixedPort"] = json!(mixed.port());
    settings["apiPort"] = json!(api.port());
    settings["webdav"] = json!({"url":"private-marker"});
    let profiles = vec![json!({"id":"legacy", "rawConfig":"private-marker"})];
    save(&dir.join("profiles.json"), &json!(profiles)).unwrap();
    save(&dir.join("settings.json"), &settings).unwrap();
    Shared::new(tokio::sync::Mutex::new(Daemon {
        dir: dir.to_owned(),
        listen,
        ipc,
        settings,
        profiles,
        worker: None,
        started: 0,
        restarts: 0,
        error: String::new(),
        logs: crate::logs::LogBuffer::new(),
        speed: crate::metrics::SpeedMeter::default(),
    }))
}

fn public(value: &V) {
    let text = value.to_string();
    for marker in ["11111111-2222", "private-marker", "payload"] {
        assert!(!text.contains(marker));
    }
}

#[tokio::test]
async fn preview_and_select_validate_the_entire_list() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let encoded = base64::engine::general_purpose::STANDARD.encode(CLASH);
    let result = preview(Json(json!({"input": encoded}))).await.unwrap().0;
    assert_eq!(result["names"], json!(["A", "B"]));
    assert_eq!(result["skipped"], json!([]));
    assert_eq!(result["warnings"], json!([]));
    let payload = result["payload"].as_str().unwrap();
    assert_ne!(payload, CLASH);
    assert_eq!(subscription::nodes(payload).unwrap().len(), 2);
    let sing = subscription::preview(SING).unwrap();
    assert_eq!(sing["names"], json!(["C"]));
    assert_eq!(
        subscription::nodes(sing["payload"].as_str().unwrap()).unwrap().len(),
        1
    );

    let dup = preview(Json(json!({"input": CLASH.replace("name: A", "name: B")})))
        .await
        .unwrap()
        .0;
    assert_eq!(dup["names"], json!(["B"]));
    assert_eq!(dup["skipped"][0]["reason"], json!("节点名称重复，已跳过"));
    let direct = preview(Json(json!({"input": CLASH.replace("name: A", "name: DIRECT")})))
        .await
        .unwrap()
        .0;
    assert_eq!(direct["names"], json!(["B"]));
    assert_eq!(direct["skipped"][0]["name"], json!("DIRECT"));
    assert_eq!(direct["skipped"][0]["reason"], json!("节点名称不合法"));
    let extra = preview(Json(
        json!({"input": format!("{CLASH}\nrules: []\ndns: {{}}\n")}),
    ))
    .await
    .unwrap()
    .0;
    assert_eq!(extra["names"], json!(["A", "B"]));
    let warnings = extra["warnings"].as_array().unwrap();
    assert!(warnings.iter().any(|w| w.as_str().unwrap().contains("DNS")));
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap().contains("分流规则"))
    );
    assert!(subscription::nodes(extra["payload"].as_str().unwrap()).is_ok());

    for raw in [
        "http://invalid.example/private-marker".to_string(),
        "https://private-marker@invalid.example/".to_string(),
        "x".repeat(subscription::LIMIT + 1),
        "proxies: [{name: demo, type: direct}]".to_string(),
    ] {
        let (_, Json(error)) = preview(Json(json!({"input": raw}))).await.unwrap_err();
        public(&error);
    }
    for raw in [
        CLASH.replace("name: A", "name: B"),
        CLASH.replace("name: A", "name: DIRECT"),
        format!("{CLASH}\nrules: []"),
    ] {
        let (_, Json(error)) = select(State(s.clone()), Json(json!({"payload": raw, "name": "B"})))
            .await
            .unwrap_err();
        public(&error);
    }
    assert!(
        select(
            State(s.clone()),
            Json(json!({"payload": CLASH, "name": "missing"}))
        )
        .await
        .is_err()
    );
    assert_eq!(s.lock().await.profiles.len(), 1);
}

#[tokio::test]
async fn failed_launch_rolls_back_and_keeps_permissions_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let mut d = s.lock().await;
    d.settings["autoSwitch"] = json!(true);
    d.settings["directFallback"] = json!(true);
    d.settings["backupNode"] = json!("old");
    d.settings["mixedPort"] = json!(d.listen.port());
    let old = d.profiles.clone();
    drop(d);
    let (_, Json(error)) = select(State(s.clone()), Json(json!({"payload":CLASH,"name":"B"})))
        .await
        .unwrap_err();
    public(&error);
    let (settings, profiles) = config::load(dir.path()).unwrap();
    assert_eq!(profiles, old);
    assert_eq!(settings["activeProfileId"], "");
    assert_eq!(settings["autoSwitch"], false);
    assert_eq!(settings["directFallback"], false);
    let mut d = s.lock().await;
    assert_eq!(d.profiles, old);
    assert!(d.worker.is_none());
    public(&d.status());
}

#[test]
fn subscription_userinfo_header_parsing() {
    assert_eq!(
        subscription::parse_userinfo("upload=100; download=200; total=1000; expire=1799999999"),
        subscription::UserInfo {
            used: Some(300),
            total: Some(1000),
            expire: Some(1_799_999_999_000),
        }
    );
    assert_eq!(
        subscription::parse_userinfo(
            "UPLOAD = 1 ;Download=2; TOTAL=10; EXPIRE=1799999999000; unknown=x; foo=bar"
        ),
        subscription::UserInfo {
            used: Some(3),
            total: Some(10),
            expire: Some(1_799_999_999_000),
        }
    );
    assert_eq!(
        subscription::parse_userinfo(""),
        subscription::UserInfo::default()
    );
    assert_eq!(
        subscription::parse_userinfo("upload=1; download=2"),
        subscription::UserInfo::default()
    );
    assert_eq!(
        subscription::parse_userinfo("upload=1; total=0"),
        subscription::UserInfo::default()
    );
    assert_eq!(
        subscription::parse_userinfo("upload=-1; download=2; total=10; expire=abc"),
        subscription::UserInfo {
            used: Some(2),
            total: Some(10),
            expire: None,
        }
    );
    assert_eq!(
        subscription::parse_userinfo(
            "upload=99999999999999999999999999; download=2; total=10; expire=99999999999999999999999999"
        ),
        subscription::UserInfo {
            used: Some(2),
            total: Some(10),
            expire: None,
        }
    );
    assert_eq!(
        subscription::parse_userinfo("upload=18446744073709551615; download=5; total=10"),
        subscription::UserInfo {
            used: Some(u64::MAX),
            total: Some(10),
            expire: None,
        }
    );
}

#[tokio::test]
async fn nodes_endpoint_lists_and_switches_without_leaking() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    {
        let mut d = s.lock().await;
        d.profiles.push(json!({
            "id":"active","kind":"local","name":"Active","format":"Clash",
            "nodes":2,"rawConfig":CLASH,"selectedNode":"A"
        }));
        d.settings["activeProfileId"] = json!("active");
        d.settings["backupNode"] = json!("B");
        d.settings["autoSwitch"] = json!(true);
        save(&dir.path().join("profiles.json"), &V::Array(d.profiles.clone())).unwrap();
    }
    let Json(nodes) = nodes_list(State(s.clone())).await;
    public(&nodes);
    assert_eq!(nodes["activeProfileId"], "active");
    assert_eq!(nodes["selectedNode"], "A");
    assert_eq!(nodes["backupNode"], "B");
    assert_eq!(nodes["autoSwitch"], true);
    assert_eq!(nodes["directFallback"], false);
    assert_eq!(
        nodes["nodes"],
        json!([
            {"name":"A","protocol":"VLESS","udp":true,"tls":false,"ws":false},
            {"name":"B","protocol":"VLESS","udp":true,"tls":false,"ws":false}
        ])
    );
    let Json(status) = nodes_select(State(s.clone()), Json(json!({"name":"B"})))
        .await
        .unwrap();
    assert_eq!(status["selectedNode"], "B");
    assert_eq!(status["settings"]["backupNode"], "");
    assert_eq!(status["settings"]["autoSwitch"], false);
    let (settings, profiles) = config::load(dir.path()).unwrap();
    assert_eq!(settings["backupNode"], "");
    assert_eq!(settings["autoSwitch"], false);
    assert_eq!(
        profiles
            .iter()
            .find(|p| p["id"] == "active")
            .unwrap()["selectedNode"],
        "B"
    );
    let (code, _) = nodes_select(State(s.clone()), Json(json!({"name":"missing"})))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);
    {
        let mut d = s.lock().await;
        d.settings["activeProfileId"] = json!("");
    }
    let Json(empty) = nodes_list(State(s.clone())).await;
    assert_eq!(empty["activeProfileId"], "");
    assert_eq!(empty["selectedNode"], "");
    assert_eq!(empty["nodes"], json!([]));
    let (code, _) = nodes_select(State(s.clone()), Json(json!({"name":"A"})))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn profile_raw_patch_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    {
        let mut d = s.lock().await;
        d.profiles.push(json!({
            "id":"p1","kind":"local","name":"One","format":"Clash",
            "nodes":2,"rawConfig":CLASH,"selectedNode":"A"
        }));
        save(&dir.path().join("profiles.json"), &V::Array(d.profiles.clone())).unwrap();
    }
    let Json(raw) = raw_profile(State(s.clone()), RoutePath("p1".into()))
        .await
        .unwrap();
    assert_eq!(raw["rawConfig"], CLASH);
    assert_eq!(raw["selectedNode"], "A");
    assert_eq!(raw["hasUrl"], false);
    let (code, _) = raw_profile(State(s.clone()), RoutePath("missing".into()))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::NOT_FOUND);

    let Json(patched) = patch_profile(
        State(s.clone()),
        RoutePath("p1".into()),
        Json(json!({"name":"Renamed"})),
    )
    .await
    .unwrap();
    assert_eq!(patched["name"], "Renamed");
    assert_eq!(patched["format"], "Clash");

    let Json(patched) = patch_profile(
        State(s.clone()),
        RoutePath("p1".into()),
        Json(json!({"rawConfig": SING})),
    )
    .await
    .unwrap();
    assert_eq!(patched["format"], "sing-box");
    assert_eq!(patched["nodes"], 1);

    for bad_body in [
        json!({"name":""}),
        json!({"name":"bad\nname"}),
        json!({"rawConfig":"proxies: [{name: demo, type: direct}]"}),
        json!({"rawConfig":"{}"}),
        json!({"unknown":1}),
        json!({}),
    ] {
        let (code, _) = patch_profile(State(s.clone()), RoutePath("p1".into()), Json(bad_body))
            .await
            .unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }
    let (_, _) = patch_profile(State(s.clone()), RoutePath("missing".into()), Json(json!({"name":"X"})))
        .await
        .unwrap_err();

    // Active profile: rawConfig replacement that drops the selected node must roll back.
    {
        let mut d = s.lock().await;
        let p = d.profiles.iter_mut().find(|p| p["id"] == "p1").unwrap();
        p["rawConfig"] = json!(CLASH);
        p["format"] = json!("Clash");
        p["nodes"] = json!(2);
        p["selectedNode"] = json!("A");
        d.settings["activeProfileId"] = json!("p1");
        save(&dir.path().join("profiles.json"), &V::Array(d.profiles.clone())).unwrap();
    }
    let (code, _) = patch_profile(
        State(s.clone()),
        RoutePath("p1".into()),
        Json(json!({"rawConfig": SING})),
    )
    .await
    .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let (_, profiles) = config::load(dir.path()).unwrap();
    let stored = profiles.iter().find(|p| p["id"] == "p1").unwrap();
    assert_eq!(stored["rawConfig"], CLASH);
    assert_eq!(stored["selectedNode"], "A");

    {
        let mut d = s.lock().await;
        d.settings["autoSwitch"] = json!(true);
        d.settings["backupNode"] = json!("B");
        d.settings["directFallback"] = json!(true);
        d.settings["exitRoute"] = json!({"node":"A","rules":["example.org"]});
        save(&dir.path().join("settings.json"), &d.settings).unwrap();
    }
    let (code, _) = delete_profile(State(s.clone()), RoutePath("missing".into()))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::NOT_FOUND);
    let Json(deleted) = delete_profile(State(s.clone()), RoutePath("p1".into()))
        .await
        .unwrap();
    assert_eq!(deleted["deleted"], "p1");
    assert_eq!(deleted["activeProfileId"], "");
    assert_eq!(deleted["status"]["coreState"], "stopped");
    let (settings, profiles) = config::load(dir.path()).unwrap();
    assert_eq!(settings["activeProfileId"], "");
    assert_eq!(settings["autoSwitch"], false);
    assert_eq!(settings["directFallback"], false);
    assert_eq!(settings["backupNode"], "");
    assert!(settings["exitRoute"].is_null());
    assert!(!profiles.iter().any(|p| p["id"] == "p1"));
}

#[tokio::test]
async fn remote_profile_summary_and_update_guards() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    // Credentials in subscription URLs are rejected before any state change.
    let (code, _) = select(
        State(s.clone()),
        Json(json!({
            "payload": CLASH,
            "name": "A",
            "profileName": "Remote",
            "url": "https://user@invalid.example/sub"
        })),
    )
    .await
    .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let (code, _) = select(
        State(s.clone()),
        Json(json!({
            "payload": CLASH,
            "name": "A",
            "url": "http://subscribe.example/a"
        })),
    )
    .await
    .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);

    {
        let mut d = s.lock().await;
        d.profiles.push(json!({
            "id":"remote","kind":"remote","name":"Remote","format":"Clash",
            "nodes":2,"rawConfig":CLASH,"selectedNode":"A",
            "url":"https://subscribe.example/a?token=secret",
            "used":10,"total":100,"expire":1799999999000u64
        }));
        d.profiles.push(json!({
            "id":"badurl","kind":"remote","name":"Bad","format":"Clash",
            "nodes":2,"rawConfig":CLASH,"selectedNode":"A",
            "url":"http://subscribe.example/a"
        }));
        save(&dir.path().join("profiles.json"), &V::Array(d.profiles.clone())).unwrap();
    }
    let listed = {
        let d = s.lock().await;
        Json(json!({
            "profiles": d.profiles.iter().map(summary).collect::<Vec<_>>(),
            "activeProfileId": d.settings["activeProfileId"],
        }))
    };
    public(&listed);
    let row = listed["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "remote")
        .unwrap();
    assert_eq!(row["hasUrl"], true);
    assert_eq!(row["selectedNode"], "A");
    assert!(row.get("url").is_none());
    let Json(raw) = raw_profile(State(s.clone()), RoutePath("remote".into()))
        .await
        .unwrap();
    assert_eq!(raw["hasUrl"], true);
    assert!(raw.get("url").is_none());
    assert_eq!(raw["rawConfig"], CLASH);

    let (code, _) = update_profile(State(s.clone()), RoutePath("legacy".into()))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let (code, _) = update_profile(State(s.clone()), RoutePath("badurl".into()))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let (code, _) = update_profile(State(s.clone()), RoutePath("missing".into()))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::NOT_FOUND);
    s.lock().await.stop().await.unwrap();
}

#[tokio::test]
async fn rules_list_and_match_cover_priority_and_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    {
        let mut d = s.lock().await;
        d.profiles.push(json!({
            "id":"active","kind":"local","name":"Active","format":"Clash",
            "nodes":2,"rawConfig":CLASH,"selectedNode":"B"
        }));
        d.settings["activeProfileId"] = json!("active");
        d.settings["exitRoute"] = json!([
            {"node":"B","rules":["example.org","192.0.2.0/24","203.0.113.7"]},
            {"port":1055,"rules":["exact.example.net","2001:db8::/32"]}
        ]);
        d.settings["autoSwitch"] = json!(false);
        d.settings["directFallback"] = json!(true);
    }
    let Json(rules) = rules_list(State(s.clone())).await.unwrap();
    let list = rules["rules"].as_array().unwrap();
    assert_eq!(list.len(), 6);
    assert_eq!(
        list[0],
        json!({
            "index":1,"group":1,"type":"DOMAIN-SUFFIX","payload":"example.org",
            "target":"B","targetKind":"node"
        })
    );
    assert_eq!(list[1]["type"], "IP-CIDR");
    assert_eq!(list[2]["type"], "IP");
    assert_eq!(list[3]["payload"], "exact.example.net");
    assert_eq!(list[3]["targetKind"], "tailscale");
    assert_eq!(list[3]["type"], "DOMAIN-SUFFIX");
    assert_eq!(list[4]["payload"], "2001:db8::/32");
    assert_eq!(list[4]["target"], "Tailscale 127.0.0.1:1055");
    assert_eq!(list[4]["targetKind"], "tailscale");
    assert_eq!(list[4]["type"], "IP-CIDR");
    assert_eq!(list[5]["type"], "MATCH");
    assert_eq!(list[5]["payload"], "*");
    assert_eq!(list[5]["target"], "B");
    assert_eq!(list[5]["targetKind"], "default");

    let matched = |query: &'static str| {
        let s = s.clone();
        async move {
            rules_match(State(s), Json(json!({"query": query})))
                .await
                .unwrap()
                .0
        }
    };
    let suffix = matched("api.example.org:8443").await;
    assert_eq!(suffix["matched"], true);
    assert_eq!(suffix["ruleIndex"], 1);
    assert_eq!(suffix["target"], "B");
    assert_eq!(suffix["targetKind"], "node");
    assert_eq!(suffix["policy"], "仅走指定出口，失败即断开");
    let exact = matched("exact.example.net").await;
    assert_eq!(exact["matched"], true);
    assert_eq!(exact["ruleIndex"], 4);
    assert_eq!(exact["targetKind"], "tailscale");
    let cidr = matched("192.0.2.9:80").await;
    assert_eq!(cidr["matched"], true);
    assert_eq!(cidr["ruleIndex"], 2);
    let ip = matched("203.0.113.7").await;
    assert_eq!(ip["matched"], true);
    assert_eq!(ip["ruleIndex"], 3);
    let cidr6 = matched("[2001:db8::1]:443").await;
    assert_eq!(cidr6["matched"], true);
    assert_eq!(cidr6["ruleIndex"], 5);
    assert_eq!(cidr6["target"], "Tailscale 127.0.0.1:1055");
    assert_eq!(cidr6["targetKind"], "tailscale");
    let v6 = matched("2001:db8::99").await;
    assert_eq!(v6["matched"], true);
    assert_eq!(v6["ruleIndex"], 5);
    let miss = matched("198.51.100.1").await;
    assert_eq!(miss["query"], "198.51.100.1");
    assert_eq!(miss["matched"], false);
    assert_eq!(miss["ruleIndex"], V::Null);
    assert_eq!(miss["target"], "B");
    assert_eq!(miss["targetKind"], "default");
    assert_eq!(miss["policy"], "允许直连");
    // No DNS resolution: a single label is simply unmatched.
    assert_eq!(matched("localhost").await["matched"], false);

    // Order priority: the first matching group wins.
    {
        let mut d = s.lock().await;
        d.settings["exitRoute"] = json!([
            {"node":"B","rules":["example.org"]},
            {"port":1055,"rules":["example.org"]}
        ]);
    }
    let first = matched("sub.example.org").await;
    assert_eq!(first["ruleIndex"], 1);
    assert_eq!(first["target"], "B");
    assert_eq!(first["targetKind"], "node");

    for (auto_switch, direct, expected) in [
        (false, false, "严格模式"),
        (true, false, "仅备用节点"),
        (true, true, "备用后允许直连"),
    ] {
        {
            let mut d = s.lock().await;
            d.settings["autoSwitch"] = json!(auto_switch);
            d.settings["directFallback"] = json!(direct);
        }
        assert_eq!(matched("198.51.100.1").await["policy"], expected);
    }

    for bad_query in [
        json!({"query": ""}),
        json!({"query": "   "}),
        json!({"query": "https://example.org"}),
        json!({"query": "example.org:abc"}),
        json!({"query": "x".repeat(261)}),
        json!({}),
    ] {
        let (code, _) = rules_match(State(s.clone()), Json(bad_query))
            .await
            .unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }
    // No exit route: only the MATCH fallback row is present.
    {
        let mut d = s.lock().await;
        d.settings["exitRoute"] = V::Null;
    }
    let Json(rules) = rules_list(State(s.clone())).await.unwrap();
    assert_eq!(rules["rules"].as_array().unwrap().len(), 1);
    assert_eq!(rules["rules"][0]["type"], "MATCH");
}

#[tokio::test]
#[ignore = "build rill and set LUMI_RILL_BIN to its absolute path"]
async fn real_worker_selection_restart_backup_and_reset() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let choose = |payload: &str, name: &str| {
        select(
            State(s.clone()),
            Json(json!({"payload":payload,"name":name})),
        )
    };
    let Json(status) = choose(CLASH, "B").await.unwrap();
    public(&status);
    assert_eq!(status["selectedNode"], "B");
    assert_eq!(status["coreState"], "running");
    assert_eq!(status["settings"]["autoSwitch"], false);
    assert_eq!(status["settings"]["directFallback"], false);
    let Json(settings) = patch(
        State(s.clone()),
        Json(json!({"backupNode":"A","autoSwitch":true,"directFallback":true})),
    )
    .await
    .unwrap();
    public(&settings);
    let mut d = s.lock().await;
    d.stop().await.unwrap();
    (d.settings, d.profiles) = config::load(dir.path()).unwrap();
    assert_eq!(d.settings["backupNode"], "A");
    assert_eq!(d.settings["webdav"]["url"], "private-marker");
    assert_eq!(d.profiles[0]["id"], "legacy");
    public(&summary(&d.profiles[1]));
    d.start().await.unwrap();
    assert_eq!(d.status()["selectedNode"], "B");
    let proxies = d.worker.as_ref().unwrap().proxies().await.unwrap();
    public(&proxies);
    assert_eq!(proxies["proxies"]["GLOBAL"]["now"], "B");
    drop(d);
    let Json(status) = choose(SING, "C").await.unwrap();
    public(&status);
    assert_eq!(status["selectedNode"], "C");
    assert_eq!(status["settings"]["autoSwitch"], false);
    assert_eq!(status["settings"]["directFallback"], false);
    assert_eq!(status["settings"]["backupNode"], "");
    s.lock().await.stop().await.unwrap();
}

#[tokio::test]
async fn logs_endpoints_query_filter_and_clear() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let logs = s.lock().await.logs.clone();
    logs.push("info", "daemon", "first line\nsecond");
    logs.push("error", "rill", "boom");
    logs.push("warn", "tailscale", "careful");

    let request = |uri: &str| {
        Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let Json(page) = logs_get(
        State(s.clone()),
        request("/api/v1/logs?after=1&level=error&limit=10"),
    )
    .await
    .unwrap();
    let entries = page["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["message"], "boom");
    assert_eq!(entries[0]["source"], "rill");
    assert_eq!(entries[0]["level"], "error");
    assert_eq!(entries[0]["id"], 2);
    assert_eq!(page["lastId"], 3);

    let Json(limited) =
        logs_get(State(s.clone()), request("/api/v1/logs?after=0&limit=1"))
            .await
            .unwrap();
    assert_eq!(limited["entries"].as_array().unwrap().len(), 1);
    assert_eq!(limited["entries"][0]["message"], "first linesecond");

    let Json(defaulted) = logs_get(
        State(s.clone()),
        request("/api/v1/logs?after=abc&limit=9999&level=debug"),
    )
    .await
    .unwrap();
    assert_eq!(defaulted["entries"].as_array().unwrap().len(), 3);

    let Json(cleared) = logs_clear(State(s.clone())).await.unwrap();
    assert_eq!(cleared["ok"], true);
    let Json(empty) = logs_get(State(s.clone()), request("/api/v1/logs"))
        .await
        .unwrap();
    assert_eq!(empty["entries"], json!([]));
    assert_eq!(empty["lastId"], 3);
}

#[tokio::test]
async fn connectivity_and_delay_report_stopped_without_worker() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let Json(list) = connectivity_get().await;
    let targets = list["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 16);
    assert!(targets.iter().any(|t| t["id"] == "youtube-premium"));
    assert!(targets.iter().any(|t| t["id"] == "google"));
    for target in targets {
        assert!(target["name"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(target["url"].as_str().unwrap().starts_with("https://"));
    }

    let Json(stopped) =
        connectivity_probe(State(s.clone()), Json(json!({"id": "google"})))
            .await
            .unwrap();
    assert_eq!(stopped["id"], "google");
    assert_eq!(stopped["url"], "https://www.google.com/");
    assert_eq!(stopped["status"], "stopped");
    assert_eq!(stopped["httpStatus"], 0);
    assert_eq!(stopped["latencyMs"], 0);
    assert_eq!(stopped["detail"], "核心未运行");
    assert!(stopped["checkedAt"].as_u64().unwrap() > 0);

    let Json(custom) = connectivity_probe(
        State(s.clone()),
        Json(json!({"url": "https://example.com/"})),
    )
    .await
    .unwrap();
    assert_eq!(custom["id"], "custom");
    assert_eq!(custom["status"], "stopped");

    for bad_body in [
        json!({}),
        json!({"id": "missing"}),
        json!({"id": "google", "url": "https://example.com/"}),
        json!({"url": "http://example.com/"}),
        json!({"url": "https://127.0.0.1/"}),
        json!({"url": "https://localhost/"}),
        json!({"url": "https://user@example.com/"}),
        json!({"id": 1}),
        json!({"url": 2}),
        json!("string"),
    ] {
        let (code, _) = connectivity_probe(State(s.clone()), Json(bad_body))
            .await
            .unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }

    let (code, Json(error)) = node_delay(State(s.clone()), Bytes::new()).await.unwrap_err();
    assert_eq!(code, StatusCode::CONFLICT);
    assert_eq!(error["error"], "核心未运行");
}

#[tokio::test]
async fn backup_export_and_import_roundtrip_and_validation() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    {
        let mut d = s.lock().await;
        d.profiles = vec![json!({
            "id": "p1", "kind": "local", "name": "Primary", "format": "Clash",
            "nodes": 2, "rawConfig": CLASH, "selectedNode": "A"
        })];
        d.settings["activeProfileId"] = json!("p1");
        d.settings["webdav"] = json!({"url": "https://private-marker"});
        d.settings["autoSwitch"] = json!(false);
        d.settings["directFallback"] = json!(false);
        d.settings["backupNode"] = json!("");
        save(&dir.path().join("profiles.json"), &V::Array(d.profiles.clone())).unwrap();
        save(&dir.path().join("settings.json"), &d.settings).unwrap();
    }
    let response = backup_export(State(s.clone())).await;
    assert_eq!(response.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let exported: V = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(exported["schema"], 1);
    assert_eq!(exported["app"], "Lumi");
    assert!(exported["exportedAt"].as_u64().unwrap() > 0);
    assert_eq!(exported["settings"]["engine"], "rill");
    assert!(exported["settings"].get("webdav").is_none());
    assert!(!exported.to_string().contains("private-marker"));
    assert_eq!(exported["profiles"].as_array().unwrap().len(), 1);

    // Mutate live state, then restore the exported backup.
    {
        let mut d = s.lock().await;
        d.profiles.clear();
        d.settings["activeProfileId"] = json!("");
        save(&dir.path().join("profiles.json"), &V::Array(d.profiles.clone())).unwrap();
        save(&dir.path().join("settings.json"), &d.settings).unwrap();
    }
    for bad in [
        json!({}),
        json!({"schema": 2, "app": "Lumi", "settings": exported["settings"], "profiles": exported["profiles"]}),
        json!({"schema": 1, "app": "Other", "settings": exported["settings"], "profiles": exported["profiles"]}),
        json!({"schema": 1, "app": "Lumi", "settings": {"mode": "rule"}, "profiles": exported["profiles"]}),
        json!({"schema": 1, "app": "Lumi", "settings": exported["settings"], "profiles": [{"id": "x"}]}),
        json!({"schema": 1, "app": "Lumi", "settings": exported["settings"], "profiles": [{"id": "p1", "name": "A", "format": "Clash", "rawConfig": "proxies: [{name: A, type: direct}]"}]}),
    ] {
        let (code, _) = backup_import(State(s.clone()), Json(bad)).await.unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }
    let (stored_settings, stored_profiles) = config::load(dir.path()).unwrap();
    assert!(stored_profiles.is_empty());
    assert_eq!(stored_settings["activeProfileId"], "");

    let mut tampered = exported.clone();
    tampered["settings"]["webdav"] = json!({"url": "https://private-marker"});
    let Json(restored) = backup_import(State(s.clone()), Json(tampered)).await.unwrap();
    assert_eq!(restored["restoredProfiles"], 1);
    assert_eq!(restored["status"]["activeProfileId"], "p1");
    let (stored_settings, stored_profiles) = config::load(dir.path()).unwrap();
    assert_eq!(stored_settings["activeProfileId"], "p1");
    assert!(stored_settings.get("webdav").is_none());
    assert_eq!(stored_profiles.len(), 1);
    assert_eq!(stored_profiles[0]["id"], "p1");
    assert_eq!(stored_profiles[0]["selectedNode"], "A");
}

#[tokio::test]
async fn import_file_tolerates_extra_sections_and_picks_first_node() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let raw = "proxies:
  - {name: A, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}
  - {name: B, type: vless, server: 127.0.0.1, port: 8443, uuid: 11111111-2222-4333-8444-555555555555}
  - {name: SkipMe, type: ss, server: 192.0.2.1, port: 443, password: example}
dns: {}
rules: []";
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
    let Json(imported) = import(
        State(s.clone()),
        Json(json!({"dataBase64": encoded, "name": "Multi"})),
    )
    .await
    .unwrap();
    assert_eq!(imported["nodes"], 2);
    assert_eq!(imported["skippedCount"], 1);
    assert!(
        imported["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("DNS"))
    );
    let env_match = std::env::var("LUMI_RILL_NODE")
        .ok()
        .filter(|name| name == "A" || name == "B");
    let expected = env_match.unwrap_or_else(|| "A".to_owned());
    assert_eq!(imported["selectedNode"], expected.as_str());

    let d = s.lock().await;
    let id = imported["id"].as_str().unwrap();
    let profile = d.profiles.iter().find(|p| p["id"] == id).unwrap();
    let saved = profile["rawConfig"].as_str().unwrap();
    assert!(!saved.contains("type: ss"));
    assert!(!saved.contains("SkipMe"));
    assert!(!saved.contains("dns"));
    assert_eq!(profile["selectedNode"], expected.as_str());
    let settings = json!({
        "activeProfileId": id, "mode": "global", "mixedPort": 7890, "apiPort": 9090,
        "systemProxy": false, "tunMode": false, "allowLan": false, "fakeIp": false
    });
    let node = config::selected(&settings, std::slice::from_ref(profile)).unwrap();
    assert_eq!(node.name, expected);

    // A document with no usable nodes is still rejected.
    let none = base64::engine::general_purpose::STANDARD
        .encode("proxies: [{name: A, type: direct}]");
    let (code, _) = import(
        State(s.clone()),
        Json(json!({"dataBase64": none, "name": "Nothing"})),
    )
    .await
    .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let bad = base64::engine::general_purpose::STANDARD.encode("not: [valid");
    let (code, _) = import(State(s.clone()), Json(json!({"dataBase64": bad, "name": "Bad"})))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn connections_and_batch_delays_report_stopped_without_worker() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());

    let Json(empty) = connections_get(State(s.clone())).await.unwrap();
    assert_eq!(
        empty,
        json!({
            "uploadTotal": 0, "downloadTotal": 0, "activeCount": 0,
            "shards": 0, "connections": []
        })
    );
    let (code, Json(error)) = connections_close_all(State(s.clone())).await.unwrap_err();
    assert_eq!(code, StatusCode::CONFLICT);
    assert_eq!(error["error"], "核心未运行");
    let (code, Json(error)) = connection_close(State(s.clone()), RoutePath("1".into()))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::CONFLICT);
    assert_eq!(error["error"], "核心未运行");
    for bad in ["0", "abc", "+1", "-1", "", "18446744073709551616"] {
        let (code, _) = connection_close(State(s.clone()), RoutePath(bad.into()))
            .await
            .unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST, "{bad}");
    }

    let (code, Json(error)) = nodes_delays(State(s.clone()), Bytes::new()).await.unwrap_err();
    assert_eq!(code, StatusCode::CONFLICT);
    assert_eq!(error["error"], "核心未运行");
    let (code, Json(error)) = nodes_delays(State(s.clone()), Bytes::from_static(b"{}"))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::CONFLICT);
    assert_eq!(error["error"], "核心未运行");
    for bad in [
        "not json",
        "[]",
        r#"{"names":[1]}"#,
        r#"{"names":"A"}"#,
        r#"{"timeoutMs":0}"#,
        r#"{"timeoutMs":"5"}"#,
        r#"{"url":"http://example.com/"}"#,
        r#"{"url":5}"#,
    ] {
        let (code, _) = nodes_delays(State(s.clone()), Bytes::from(bad.as_bytes().to_vec()))
            .await
            .unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST, "{bad}");
    }

    for (body, expected) in [
        ("", StatusCode::CONFLICT),
        (r#"{"timeoutMs":0}"#, StatusCode::BAD_REQUEST),
        (r#"{"url":"http://example.com/"}"#, StatusCode::BAD_REQUEST),
        (r#"{"name":""}"#, StatusCode::BAD_REQUEST),
    ] {
        let (code, _) = node_delay(State(s.clone()), Bytes::from(body.as_bytes().to_vec()))
            .await
            .unwrap_err();
        assert_eq!(code, expected, "{body}");
    }
}

#[tokio::test]
#[ignore = "build rill and set LUMI_RILL_BIN to its absolute path"]
async fn real_worker_hot_switch_connections_and_batch_delays() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let Json(started) = select(
        State(s.clone()),
        Json(json!({"payload": CLASH, "name": "A"})),
    )
    .await
    .unwrap();
    assert_eq!(started["coreState"], "running");
    let pid = started["workerPid"].as_u64().unwrap();

    // Hot switch keeps the worker process alive and persists the selection.
    let Json(switched) = nodes_select(State(s.clone()), Json(json!({"name": "B"})))
        .await
        .unwrap();
    assert_eq!(switched["workerPid"].as_u64().unwrap(), pid);
    assert_eq!(switched["selectedNode"], "B");
    let (settings, profiles) = config::load(dir.path()).unwrap();
    let active = profiles
        .iter()
        .find(|p| p["id"] == settings["activeProfileId"])
        .unwrap();
    assert_eq!(active["selectedNode"], "B");
    let logs = s.lock().await.logs.clone();
    let rendered = serde_json::to_string(&logs.query(0, Some("info"), 100)).unwrap();
    assert!(rendered.contains("热切换节点: B"));
    let proxies = s
        .lock()
        .await
        .worker
        .as_ref()
        .unwrap()
        .proxies()
        .await
        .unwrap();
    assert_eq!(proxies["proxies"]["GLOBAL"]["now"], "B");

    let Json(st) = status(State(s.clone())).await;
    assert_eq!(st["selectedNode"], "B");
    assert!(st["shards"].as_u64().unwrap() >= 1);
    assert_eq!(st["poolSize"], 2);
    assert_eq!(st["uploadTotal"], 0);
    assert_eq!(st["activeConnections"], 0);

    let Json(conns) = connections_get(State(s.clone())).await.unwrap();
    assert_eq!(conns["activeCount"], 0);
    assert_eq!(conns["shards"].as_u64().unwrap() >= 1, true);
    assert_eq!(conns["connections"], json!([]));
    let Json(closed) = connections_close_all(State(s.clone())).await.unwrap();
    assert_eq!(closed["closed"], 0);
    let Json(closed) = connection_close(State(s.clone()), RoutePath("1".into()))
        .await
        .unwrap();
    assert_eq!(closed["closed"], false);

    // Plaintext delay URL is rejected before dialing; results stay normalized.
    let Json(delays) = nodes_delays(
        State(s.clone()),
        Bytes::from_static(br#"{"names":["A"],"url":"http://example.com/","timeoutMs":1000}"#),
    )
    .await
    .unwrap();
    let row = &delays["results"][0];
    assert_eq!(row["node"], "A");
    assert_eq!(row["ok"], false);
    assert_eq!(row["delayMs"], 0);
    assert_eq!(row["httpStatus"], 0);
    assert_eq!(row["error"], "invalid url");
    assert!(row["checkedAt"].as_u64().unwrap() > 0);

    // Switching back is also hot.
    let Json(back) = nodes_select(State(s.clone()), Json(json!({"name": "A"})))
        .await
        .unwrap();
    assert_eq!(back["workerPid"].as_u64().unwrap(), pid);
    assert_eq!(back["selectedNode"], "A");
    s.lock().await.stop().await.unwrap();
}
