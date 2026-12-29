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
    Shared::new(crate::Core::new(Daemon {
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
        sysproxy: crate::sysproxy::SysProxyManager::with_dry_run(true),
        tun_service: crate::tun_service::TunServiceClient::with_dry_run(true),
        dns_listen: None,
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
        subscription::nodes(sing["payload"].as_str().unwrap())
            .unwrap()
            .len(),
        1
    );

    let dup = preview(Json(json!({"input": CLASH.replace("name: A", "name: B")})))
        .await
        .unwrap()
        .0;
    assert_eq!(dup["names"], json!(["B"]));
    assert_eq!(dup["skipped"][0]["reason"], json!("节点名称重复，已跳过"));
    let direct = preview(Json(
        json!({"input": CLASH.replace("name: A", "name: DIRECT")}),
    ))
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
    public(&json!(d.status()));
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
        save(
            &dir.path().join("profiles.json"),
            &V::Array(d.profiles.clone()),
        )
        .unwrap();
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
        profiles.iter().find(|p| p["id"] == "active").unwrap()["selectedNode"],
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
async fn tailscale_profile_http_routes() {
    async fn request(req: reqwest::RequestBuilder, expected: StatusCode) -> V {
        let origin = "http://localhost:8790";
        let res = req.header(header::ORIGIN, origin).send().await.unwrap();
        assert_eq!(res.status(), expected);
        assert_eq!(res.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], origin);
        serde_json::from_slice(&res.bytes().await.unwrap()).unwrap()
    }

    fn tailscale(profiles: &[V]) -> &V {
        profiles.iter().find(|p| p["id"] == "tailscale").unwrap()
    }

    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let load = || config::load(dir.path()).unwrap();
    let original = load();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(axum::serve(listener, app(s, addr)).into_future());
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let profiles = format!("http://{addr}/api/v1/profiles");
    let url = format!("{profiles}/tailscale");
    let patch = |id: &str| {
        client
            .patch(&url)
            .header(header::CONTENT_TYPE, "application/json")
            .body(json!({"ruleProfileId": id}).to_string())
    };
    let create = client
        .post(&url)
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({"activate": false}).to_string());
    let created = request(create, StatusCode::OK).await;
    assert_eq!(created["profile"]["id"], "tailscale");
    assert_eq!(created["status"]["coreState"], "stopped");
    assert_eq!(created["status"]["activeProfileId"], "");

    let stored = load();
    assert_eq!(tailscale(&stored.1)["kind"], "tailscale");
    let plan = rill::router::BUILTIN_CN_DIRECT_PROFILE;
    let bound = request(patch(plan), StatusCode::OK).await;
    assert_eq!(bound["id"], "tailscale");
    assert_eq!(bound["ruleProfileId"], plan);
    request(patch("missing"), StatusCode::BAD_REQUEST).await;
    let listed = request(client.get(&profiles), StatusCode::OK).await;
    assert_eq!(tailscale(listed["profiles"].as_array().unwrap()), &bound);
    assert_eq!(tailscale(&load().1)["ruleProfileId"], plan);

    let cleared = request(patch(""), StatusCode::OK).await;
    assert!(cleared.get("ruleProfileId").is_none());
    assert_eq!(cleared, created["profile"]);
    let listed = request(client.get(&profiles), StatusCode::OK).await;
    assert_eq!(tailscale(listed["profiles"].as_array().unwrap()), &cleared);
    assert_eq!(load(), stored);

    let deleted = request(client.delete(&url), StatusCode::OK).await;
    assert_eq!(deleted["deleted"], "tailscale");
    request(client.delete(&url), StatusCode::NOT_FOUND).await;
    assert_eq!(load(), original);
    server.abort();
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
        save(
            &dir.path().join("profiles.json"),
            &V::Array(d.profiles.clone()),
        )
        .unwrap();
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
    let (_, _) = patch_profile(
        State(s.clone()),
        RoutePath("missing".into()),
        Json(json!({"name":"X"})),
    )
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
        save(
            &dir.path().join("profiles.json"),
            &V::Array(d.profiles.clone()),
        )
        .unwrap();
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

#[test]
fn subscription_injection_startup_and_live_decisions_agree() {
    use rill::router::{NetProto, RuleAction};
    let dir = tempfile::tempdir().unwrap();
    let ts = config::TailscaleRouteConfig {
        socks_addr: "127.0.0.1:41000".into(),
        subnets: vec!["10.1.0.0/16".into()],
        exit_node: false,
    };
    let exit = config::TailscaleRouteConfig {
        exit_node: true,
        ..ts.clone()
    };
    let base = json!({"id":"p","format":"Clash","rawConfig":CLASH,"selectedNode":"A"});
    for (preference, route, injected) in [
        (json!({}), Some(&ts), true),
        (json!({"injectTailscale":false}), Some(&ts), true),
        (json!({"injectTailscale":true}), Some(&ts), true),
        (json!({"injectTailscale":true}), None, false),
        (
            json!({"injectTailscale":false,"injectTailscaleOverride":true}),
            Some(&ts),
            false,
        ),
        (
            json!({"injectTailscale":false,"injectTailscaleOverride":true}),
            Some(&exit),
            true,
        ),
    ] {
        let mut p = base.clone();
        p.as_object_mut()
            .unwrap()
            .extend(preference.as_object().unwrap().clone());
        let profiles = [
            json!({"id":"other","injectTailscale":false,"injectTailscaleOverride":true}),
            p,
        ];
        for mode in ["global", "direct", "rule"] {
            let mut settings = json!({"activeProfileId":"p", "mode":mode});
            if mode == "rule" {
                settings["rules"] = json!([{"type":"MATCH","payload":"","target":"REJECT"}]);
            }
            let (_, pool) = config::worker_plan(&settings, &profiles, dir.path(), route).unwrap();
            assert_eq!(pool["primary"], "A");
            assert_eq!(
                pool["nodes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|node| node["name"] == "TAILSCALE")
                    .count(),
                usize::from(injected)
            );
            let (plan, doc) =
                compiled_routing_for(dir.path(), &settings, &profiles, route).unwrap();
            if let Some(startup) = pool.get("routing") {
                assert_eq!(&doc, startup);
            } else {
                assert_eq!(doc["mode"], "global");
                assert_eq!(doc["rules"], json!([]));
            }
            let decide = |host| {
                plan.evaluate(NetProto::Tcp, &parse_target(host).unwrap())
                    .action
            };
            let normal = decide("example.invalid");
            assert_ne!(normal, RuleAction::Outbound("TAILSCALE".into()));
            for host in [
                "100.64.0.7",
                "[fd7a:115c:a1e0::7]",
                "peer.ts.net",
                "10.1.1.2",
            ] {
                let expected = if injected {
                    RuleAction::Outbound("TAILSCALE".into())
                } else {
                    normal.clone()
                };
                assert_eq!(decide(host), expected, "{host} {mode}");
            }
        }
    }
}

#[tokio::test]
async fn subscription_injection_patch_persists_and_rejects_invalid_edits() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let path = || RoutePath("p".to_owned());
    let patch = |body| patch_profile(State(s.clone()), path(), Json(body));
    {
        let mut d = s.lock().await;
        d.settings["activeProfileId"] = json!("p");
        d.profiles
            .push(json!({"id":"p","format":"Clash","rawConfig":CLASH,
            "selectedNode":"A","injectTailscale":false}));
    }
    for (body, choice) in [
        (json!({"name":"rename"}), None),
        (json!({"injectTailscale":true}), Some(true)),
        (json!({"injectTailscale":false}), Some(false)),
        (json!({"name":"other"}), Some(false)),
        (json!({"injectTailscaleOverride":false}), None),
    ] {
        let Json(saved) = patch(body).await.unwrap();
        public(&saved);
        let Json(editor) = profile_editor(State(s.clone()), path()).await.unwrap();
        assert_eq!(editor["injectTailscaleOverride"], choice.is_some());
        assert_eq!(editor["injectTailscale"], choice.unwrap_or(false));
        let stored = config::load(dir.path()).unwrap().1;
        assert_eq!(config::injection_override(&stored[1]).unwrap(), choice);
        assert_eq!(stored, s.lock().await.profiles);
        assert!(s.lock().await.worker.is_none());
    }
    let before = s.lock().await.profiles.clone();
    for body in [
        json!({"injectTailscale":null}),
        json!({"injectTailscale":"true"}),
        json!({"injectTailscaleOverride":1}),
        json!({"injectTailscale":true,"injectTailscaleOverride":false}),
        json!({"injectTailscale":true,"rawConfig":CLASH.replace("name: A", "name: C")}),
    ] {
        assert!(patch(body).await.is_err());
        assert_eq!(config::load(dir.path()).unwrap().1, before);
        assert_eq!(s.lock().await.profiles, before);
    }
    s.lock().await.dir = dir.path().join("absent");
    assert!(patch(json!({"injectTailscale":true})).await.is_err());
    assert_eq!(s.lock().await.profiles, before);
}

#[tokio::test]
async fn subscription_injection_refresh_cannot_change_user_preference() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let remote = json!({"id":"r", "kind":"remote", "format":"Clash", "selectedNode":"A",
        "rawConfig":CLASH, "url":"https://example.invalid/private-marker"});
    s.lock().await.profiles.push(remote);
    let path = || RoutePath("r".to_owned());
    let Json(saved) = patch_profile(
        State(s.clone()),
        path(),
        Json(json!({"injectTailscale": false})),
    )
    .await
    .unwrap();
    public(&saved);
    assert_eq!(saved["injectTailscaleOverride"], true);
    let before = s.lock().await.profiles[1].clone();
    let payload = format!("{CLASH}\ninjectTailscale: true\ninjectTailscaleOverride: false");
    let Json(updated) =
        subscription_refresh::install(s.clone(), "r".into(), before, &payload, Default::default())
            .await
            .unwrap();
    public(&updated);
    for view in [
        updated,
        profile_preview(State(s.clone()), path()).await.unwrap().0,
        profile_editor(State(s.clone()), path()).await.unwrap().0,
    ] {
        public(&view);
        assert_eq!(view["injectTailscaleOverride"], true);
        assert_eq!(view["injectTailscale"], false);
    }
    assert_eq!(
        config::injection_override(&config::load(dir.path()).unwrap().1[1]).unwrap(),
        Some(false)
    );
}

#[tokio::test]
async fn subscription_minutes_persist_and_reveal_requires_a_gesture() {
    use axum::response::IntoResponse;
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let path = || RoutePath("minutes".to_string());
    let url = "https://example.invalid/private-marker";
    s.lock().await.profiles.push(json!({
        "id":"minutes", "kind":"remote", "name":"Example", "format":"Clash",
        "nodes":2, "rawConfig":CLASH, "selectedNode":"A", "updated":42, "url":url
    }));
    let Json(saved) = patch_profile(
        State(s.clone()),
        path(),
        Json(json!({
            "description":"示例", "timeoutSeconds":31, "intervalMinutes":17
        })),
    )
    .await
    .unwrap();
    public(&saved);
    assert_eq!(saved["autoUpdate"], true);
    let (_, profiles) = config::load(dir.path()).unwrap();
    let p = profiles.iter().find(|p| p["id"] == "minutes").unwrap();
    assert_eq!(p["intervalMinutes"], 17);
    assert_eq!(p["timeoutSeconds"], 31);
    let Json(editor) = profile_editor(State(s.clone()), path()).await.unwrap();
    assert_eq!(editor["description"], "示例");
    assert!(!editor.to_string().contains("private-marker"));
    assert!(
        profile_link(State(s.clone()), path(), Json(json!({})))
            .await
            .is_err()
    );
    let response = profile_link(State(s), path(), Json(json!({"reveal":true})))
        .await
        .unwrap()
        .into_response();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(serde_json::from_slice::<V>(&bytes).unwrap()["url"], url);
}

#[tokio::test]
async fn subscription_offline_edit_refresh_and_preview() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    subscription_refresh::check_reservation(&s);
    let p = json!({"id":"r","kind":"remote","name":"Other","format":"Clash",
        "nodes":2,"rawConfig":CLASH,"selectedNode":"A","updated":1,
        "url":"https://example.invalid/private-marker"});
    assert_eq!(summary(&p).auto_update, Some(false));
    s.lock().await.profiles.push(p.clone());
    let path = || RoutePath("r".to_string());
    for body in [
        json!({"autoUpdate":1}),
        json!({"intervalHours":0}),
        json!({"intervalHours":7}),
        json!({"userAgent":"bad\r\nheader"}),
        json!({"url":"http://example.invalid"}),
    ] {
        assert!(
            patch_profile(State(s.clone()), path(), Json(body))
                .await
                .is_err()
        );
    }
    assert!(s.lock().await.profiles.last() == Some(&p));
    let Json(saved) = patch_profile(
        State(s.clone()),
        path(),
        Json(json!({
        "autoUpdate":true,"intervalHours":6,"userAgent":"Desktop/2"})),
    )
    .await
    .unwrap();
    public(&saved);
    assert_eq!(saved["autoUpdate"], true);
    let (_, profiles) = config::load(dir.path()).unwrap();
    let before = profiles.last().unwrap().clone();
    assert_eq!(before["updated"], 1);
    assert_eq!(subscription_refresh::agent(&before).unwrap(), "Desktop/2");
    let install = |old, payload| {
        subscription_refresh::install(s.clone(), "r".into(), old, payload, Default::default())
    };
    assert!(install(p, CLASH).await.is_err());
    assert!(install(before.clone(), "proxies: []").await.is_err());
    assert!(s.lock().await.profiles.last() == Some(&before));
    let source = format!(
        "{CLASH}\nproxy-groups: [{{name: Group, type: select}}]\nrule-providers: {{one: {{}}, two: {{}}}}\nrules: [MATCH]"
    );
    let stats = json!({"groups":1,"ruleSets":2,"rules":1});
    assert_eq!(
        subscription::preview(&source).unwrap()["sourceStats"],
        stats
    );
    let Json(updated) = install(before, &source).await.unwrap();
    assert_eq!(updated["sourceStats"], stats);
    let Json(detail) = profile_preview(State(s.clone()), path()).await.unwrap();
    public(&detail);
    assert_eq!(detail["nodes"][1]["name"], "B");
    assert!(!detail.to_string().contains("127.0.0.1"));
    assert!(detail["config"].as_str().unwrap().contains("proxies"));
    assert_ne!(s.lock().await.settings["activeProfileId"], "r");
    let Json(editor) = profile_editor(State(s.clone()), path()).await.unwrap();
    public(&editor);
    assert_eq!(editor["userAgent"], "Desktop/2");
    assert_eq!(editor["rawConfig"], "");
    let Json(local) = patch_profile(State(s.clone()), path(), Json(json!({"url":""})))
        .await
        .unwrap();
    assert_eq!(local["hasUrl"], false);
    assert_eq!(local["kind"], "local");
    assert!(local.get("autoUpdate").is_none());
    assert!(
        patch_profile(State(s.clone()), path(), Json(json!({"autoUpdate":true})))
            .await
            .is_err()
    );
    let Json(detail) = profile_preview(State(s.clone()), path()).await.unwrap();
    assert_eq!(detail["count"], 2);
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
        save(
            &dir.path().join("profiles.json"),
            &V::Array(d.profiles.clone()),
        )
        .unwrap();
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
async fn rules_list_separates_compiled_rules_and_legacy_tailscale_routes() {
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
        d.settings["rules"] = json!([
            {"type":"DOMAIN-SUFFIX","payload":"blocked.invalid","target":"REJECT"},
            {"type":"DOMAIN","payload":"direct.invalid","target":"DIRECT"},
            {"type":"DOMAIN-KEYWORD","payload":"ads","target":"A"}
        ]);
        d.settings["mode"] = json!("rule");
        d.settings["autoSwitch"] = json!(false);
        d.settings["directFallback"] = json!(true);
    }
    let Json(rules) = rules_list(State(s.clone())).await.unwrap();
    assert_eq!(rules["mode"], "rule");
    let list = rules["rules"].as_array().unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(list[0]["index"], 0);
    assert_eq!(list[0]["type"], "DOMAIN-SUFFIX");
    assert_eq!(list[0]["payload"], "blocked.invalid");
    assert_eq!(list[0]["target"], "REJECT");
    assert_eq!(list[0]["action"], "REJECT");
    assert_eq!(list[0]["label"], "DOMAIN-SUFFIX,blocked.invalid");
    assert_eq!(list[2]["target"], "A");
    let rule_sets = rules["ruleSets"].as_array().unwrap();
    assert_eq!(rule_sets.len(), 1);
    assert_eq!(rule_sets[0]["name"], rill::router::BUILTIN_CN_DIRECT_SET);
    assert_eq!(rule_sets[0]["builtin"], true);
    let routes = rules["tailscaleRoutes"].as_array().unwrap();
    assert_eq!(routes.len(), 6);
    assert_eq!(
        routes[0],
        json!({
            "index":1,"group":1,"type":"DOMAIN-SUFFIX","payload":"example.org",
            "target":"B","targetKind":"node"
        })
    );
    assert_eq!(routes[1]["type"], "IP-CIDR");
    assert_eq!(routes[2]["type"], "IP");
    assert_eq!(routes[3]["payload"], "exact.example.net");
    assert_eq!(routes[3]["targetKind"], "tailscale");
    assert_eq!(routes[4]["target"], "Tailscale 127.0.0.1:1055");
    assert_eq!(routes[5]["type"], "MATCH");
    assert_eq!(routes[5]["targetKind"], "default");

    let matched = |query: &'static str| {
        let s = s.clone();
        async move {
            rules_match(State(s), Json(json!({"query": query})))
                .await
                .unwrap()
                .0
        }
    };
    let reject = matched("api.blocked.invalid:8443").await;
    assert_eq!(reject["mode"], "rule");
    assert_eq!(reject["network"], "tcp");
    assert_eq!(reject["matched"], true);
    assert_eq!(reject["ruleIndex"], 0);
    assert_eq!(reject["rule"], "DOMAIN-SUFFIX,blocked.invalid");
    assert_eq!(reject["target"], "REJECT");
    assert_eq!(reject["targetKind"], "reject");
    assert_eq!(reject["policy"], "拒绝连接");
    let direct = matched("direct.invalid").await;
    assert_eq!(direct["matched"], true);
    assert_eq!(direct["ruleIndex"], 1);
    assert_eq!(direct["rule"], "DOMAIN,direct.invalid");
    assert_eq!(direct["target"], "DIRECT");
    assert_eq!(direct["targetKind"], "direct");
    let node = matched("www.ads.example:443").await;
    assert_eq!(node["matched"], true);
    assert_eq!(node["ruleIndex"], 2);
    assert_eq!(node["target"], "A");
    assert_eq!(node["targetKind"], "node");
    // Legacy exitRoute rows are reported separately and never decide matches.
    let miss = matched("example.org:443").await;
    assert_eq!(miss["matched"], false);
    assert_eq!(miss["rule"], "MATCH");
    assert_eq!(miss["ruleIndex"], V::Null);
    assert_eq!(miss["target"], "B");
    assert_eq!(miss["targetKind"], "default");
    assert_eq!(miss["policy"], "允许直连");

    for (mode, expected_rule, expected_kind, expected_target) in [
        ("direct", "DIRECT", "direct", "DIRECT"),
        ("global", "GLOBAL", "default", "B"),
    ] {
        {
            let mut d = s.lock().await;
            d.settings["mode"] = json!(mode);
        }
        let result = matched("api.blocked.invalid:8443").await;
        assert_eq!(result["mode"], mode);
        assert_eq!(result["matched"], false);
        assert_eq!(result["rule"], expected_rule);
        assert_eq!(result["targetKind"], expected_kind);
        assert_eq!(result["target"], expected_target);
    }
    {
        let mut d = s.lock().await;
        d.settings["mode"] = json!("rule");
    }
    let udp = rules_match(
        State(s.clone()),
        Json(json!({"query": "api.blocked.invalid", "network": "udp"})),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(udp["network"], "udp");
    assert_eq!(udp["matched"], true);
    assert_eq!(udp["ruleIndex"], 0);

    for bad in [
        json!({"query": ""}),
        json!({"query": "   "}),
        json!({"query": "https://example.org"}),
        json!({"query": "example.org:abc"}),
        json!({"query": "x".repeat(261)}),
        json!({}),
        json!({"query":"example.org:443","network":"icmp"}),
        json!({"query":"example.org:443","network":1}),
    ] {
        let (code, _) = rules_match(State(s.clone()), Json(bad)).await.unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }
    // No exit route: only the MATCH fallback row is present.
    {
        let mut d = s.lock().await;
        d.settings["exitRoute"] = V::Null;
    }
    let Json(rules) = rules_list(State(s.clone())).await.unwrap();
    assert_eq!(rules["tailscaleRoutes"].as_array().unwrap().len(), 1);
    assert_eq!(rules["tailscaleRoutes"][0]["type"], "MATCH");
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
    public(&json!(summary(&d.profiles[1])));
    d.start().await.unwrap();
    assert_eq!(d.status().selected_node, "B");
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

    let Json(limited) = logs_get(State(s.clone()), request("/api/v1/logs?after=0&limit=1"))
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
    assert_eq!(defaulted["entries"], json!([]));
    assert_eq!(defaulted["captureLevel"], "info");
    let Json(tail) = logs_get(State(s.clone()), request("/api/v1/logs?tail=1&limit=1"))
        .await
        .unwrap();
    assert_eq!(tail["entries"][0]["id"], 3);
    assert_eq!(tail["firstId"], 1);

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

    let Json(stopped) = connectivity_probe(State(s.clone()), Json(json!({"id": "google"})))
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

    let (code, Json(error)) = node_delay(State(s.clone()), Bytes::new())
        .await
        .unwrap_err();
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
        save(
            &dir.path().join("profiles.json"),
            &V::Array(d.profiles.clone()),
        )
        .unwrap();
        save(&dir.path().join("settings.json"), &d.settings).unwrap();
    }
    let response = backup_export(State(s.clone())).await;
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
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
        save(
            &dir.path().join("profiles.json"),
            &V::Array(d.profiles.clone()),
        )
        .unwrap();
        save(&dir.path().join("settings.json"), &d.settings).unwrap();
    }
    for bad in [
        json!({}),
        json!({"schema": 2, "app": "Lumi", "settings": exported["settings"], "profiles": exported["profiles"]}),
        json!({"schema": 1, "app": "Other", "settings": exported["settings"], "profiles": exported["profiles"]}),
        json!({"schema": 1, "app": "Lumi", "settings": {"mode": "invalid"}, "profiles": exported["profiles"]}),
        json!({"schema": 1, "app": "Lumi", "settings": exported["settings"], "profiles": [{"id": "x"}]}),
        json!({"schema": 1, "app": "Lumi", "settings": exported["settings"], "profiles": [{"id": "p1", "name": "A", "format": "Clash", "rawConfig": "proxies: [{name: A, type: direct}]"}]}),
    ] {
        let (code, _) = backup_import(State(s.clone()), Json(bad))
            .await
            .unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }
    let (stored_settings, stored_profiles) = config::load(dir.path()).unwrap();
    assert!(stored_profiles.is_empty());
    assert_eq!(stored_settings["activeProfileId"], "");

    let mut tampered = exported.clone();
    tampered["settings"]["webdav"] = json!({"url": "https://private-marker"});
    let Json(restored) = backup_import(State(s.clone()), Json(tampered))
        .await
        .unwrap();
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
    let none =
        base64::engine::general_purpose::STANDARD.encode("proxies: [{name: A, type: direct}]");
    let (code, _) = import(
        State(s.clone()),
        Json(json!({"dataBase64": none, "name": "Nothing"})),
    )
    .await
    .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let bad = base64::engine::general_purpose::STANDARD.encode("not: [valid");
    let (code, _) = import(
        State(s.clone()),
        Json(json!({"dataBase64": bad, "name": "Bad"})),
    )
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

    let (code, Json(error)) = nodes_delays(State(s.clone()), Bytes::new())
        .await
        .unwrap_err();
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
#[ignore = "requires LUMI_RILL_BIN and LUMI_TAILSCALE_DRY_RUN=1"]
async fn real_worker_tailnet_hot_routes_and_profile_switch() {
    assert_eq!(std::env::var("LUMI_TAILSCALE_DRY_RUN").as_deref(), Ok("1"));
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let _ = add_tailscale_profile(State(s.clone()), None).await.unwrap();
    {
        let mut d = s.lock().await;
        let worker = d.worker.as_ref().unwrap();
        let pid = worker.pid();
        let route = d.tailscale().route_config().unwrap();
        assert_eq!(worker.tailnet_socket.as_ref(), Some(&route.socks_addr));
        let before = worker.match_rule("100.70.1.2:443", "tcp").await.unwrap();
        assert_eq!(before["ruleIndex"], 0);
        assert_eq!(before["resolvedOutbound"], "TAILSCALE");
        let public = "example.org:443";
        assert_eq!(
            worker.match_rule(public, "tcp").await.unwrap()["action"],
            "DIRECT"
        );
        let change =
            lumi_shared::tailscale::parse_config_body(&json!({"exitNode":"100.70.1.2"})).unwrap();
        let manager = d.tailscale();
        let (_, changed) =
            lumi_shared::tailscale::TailscaleManager::apply_config(&manager, change).unwrap();
        assert!(changed);
        d.refresh_after_tailscale_change().await;
        let worker = d.worker.as_ref().unwrap();
        assert_eq!(worker.pid(), pid);
        assert_eq!(
            worker.match_rule(public, "tcp").await.unwrap()["resolvedOutbound"],
            "TAILSCALE"
        );
    }
    let _ = select(State(s.clone()), Json(json!({"payload":CLASH,"name":"A"})))
        .await
        .unwrap();
    let _ = save_rules(State(s.clone()), Json(json!({"mode":"rule","rules":[{"type":"DOMAIN","payload":"example.org","target":"DIRECT"}]}))).await.unwrap();
    let user = rules_match(State(s.clone()), Json(json!({"query":"example.org"})))
        .await
        .unwrap()
        .0;
    assert_eq!(user["userRuleIndex"], 0);
    assert_eq!(user["ruleIndex"], 3);
    let auto = rules_match(
        State(s.clone()),
        Json(json!({"query":"100.70.1.2","network":"udp"})),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(auto["automaticTailnet"], true);
    assert_eq!(auto["viaTailnet"], true);
    assert!(auto["userRuleIndex"].is_null());
    let mut d = s.lock().await;
    assert!(d.tailscale().route_config().is_some());
    d.stop().await.unwrap();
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
    let st = json!(st);
    assert_eq!(st["selectedNode"], "B");
    assert!(st["shards"].as_u64().unwrap() >= 1);
    assert_eq!(st["poolSize"], 2);
    assert_eq!(st["uploadTotal"], 0);
    assert_eq!(st["activeConnections"], 0);

    let Json(conns) = connections_get(State(s.clone())).await.unwrap();
    assert_eq!(conns["activeCount"], 0);
    assert!(conns["shards"].as_u64().unwrap() >= 1);
    assert_eq!(conns["connections"], json!([]));
    let Json(closed) = connections_close_all(State(s.clone())).await.unwrap();
    assert_eq!(closed["closed"], 0);
    let Json(closed) = connection_close(State(s.clone()), RoutePath("1".into()))
        .await
        .unwrap();
    assert_eq!(closed["closed"], false);

    // URL policy is enforced at the daemon boundary before dialing, even when running.
    let (code, Json(error)) = nodes_delays(
        State(s.clone()),
        Bytes::from_static(br#"{"names":["A"],"url":"http://example.com/","timeoutMs":1000}"#),
    )
    .await
    .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"], "无效的测速地址");
    let Json(delays) = nodes_delays(
        State(s.clone()),
        Bytes::from_static(br#"{"names":["A"],"url":"https://example.invalid/","timeoutMs":1000}"#),
    )
    .await
    .unwrap();
    let row = &delays["results"][0];
    assert_eq!(row["node"], "A");
    assert_eq!(row["ok"], false);
    assert_eq!(row["httpStatus"], 0);
    assert!(row["checkedAt"].as_u64().unwrap() > 0);
    assert!(!row["error"].as_str().unwrap().is_empty());

    // Switching back is also hot.
    let Json(back) = nodes_select(State(s.clone()), Json(json!({"name": "A"})))
        .await
        .unwrap();
    assert_eq!(back["workerPid"].as_u64().unwrap(), pid);
    assert_eq!(back["selectedNode"], "A");
    s.lock().await.stop().await.unwrap();
}

#[tokio::test]
async fn desktop_protocol_patch_preserves_rules() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let body = json!({"mode":"rule","rules":[{"type":"MATCH","target":"REJECT"}]});
    let _ = save_rules(State(s.clone()), Json(body.clone()))
        .await
        .unwrap();
    let _ = save_rules(
        State(s.clone()),
        Json(json!({"protocolRouting":{"protocol":"WireGuard","enabled":false}})),
    )
    .await
    .unwrap();
    let Json(data) = rules_list(State(s.clone())).await.unwrap();
    assert_eq!(data["protocolRouting"]["WireGuard"], false);
    let stored: V =
        serde_json::from_slice(&std::fs::read(dir.path().join("settings.json")).unwrap()).unwrap();
    assert_eq!(stored["rules"], body["rules"]);
    let (plan, _) = compiled_routing(dir.path(), &stored).unwrap();
    let dst = rill::Target::from_address("example.org:443").unwrap();
    assert_eq!(
        plan.evaluate_for("WireGuard", rill::router::NetProto::Tcp, &dst)
            .action
            .label(),
        "GLOBAL"
    );
    assert_eq!(
        plan.evaluate_for("VLESS", rill::router::NetProto::Tcp, &dst)
            .action
            .label(),
        "REJECT"
    );
}

#[tokio::test]
async fn rulesets_and_rules_api_cover_validation_modes_and_delete_guard() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let Json(empty) = rulesets_list(State(s.clone())).await;
    let initial_sets = empty["ruleSets"].as_array().unwrap();
    assert_eq!(initial_sets.len(), 1);
    assert_eq!(initial_sets[0]["name"], rill::router::BUILTIN_CN_DIRECT_SET);
    assert_eq!(initial_sets[0]["builtin"], true);

    let source = "\
# test rule set
DOMAIN-SUFFIX,blocked.invalid
DOMAIN,exact.blocked.invalid
IP-CIDR,192.0.2.0/24,no-resolve
";
    let Json(created) = rulesets_create(
        State(s.clone()),
        Json(json!({"name": "blocked", "source": source})),
    )
    .await
    .unwrap();
    assert_eq!(created["name"], "blocked");
    assert_eq!(created["accepted"], 3);
    assert_eq!(created["domainSuffixes"], 1);
    assert_eq!(created["exactDomains"], 1);
    assert_eq!(created["ipv4Ranges"], 1);
    assert!(dir.path().join("rulesets/blocked.rrs").is_file());

    let mut builder = rill::router::RrsBuilder::new();
    builder.add_domain("exact.invalid").unwrap();
    let extra_bytes = builder.compile().unwrap();
    let Json(extra) = rulesets_create(
        State(s.clone()),
        Json(json!({
            "name": "extra",
            "rrsBase64": rill::router::encode_base64(&extra_bytes)
        })),
    )
    .await
    .unwrap();
    assert_eq!(extra["name"], "extra");
    assert_eq!(extra["exactDomains"], 1);

    let Json(listed) = rulesets_list(State(s.clone())).await;
    let sets = listed["ruleSets"].as_array().unwrap();
    assert_eq!(sets.len(), 3);
    assert_eq!(sets[0]["name"], rill::router::BUILTIN_CN_DIRECT_SET);
    assert_eq!(sets[1]["name"], "blocked");
    assert_eq!(sets[2]["name"], "extra");

    for bad_body in [
        json!({}),
        json!({"name": "../escape", "source": source}),
        json!({"name": ".hidden", "source": source}),
        json!({"name": "bad/name", "source": source}),
        json!({"name": "bad", "source": source, "rrsBase64": "AAAA"}),
        json!({"name": "bad"}),
        json!({"name": "bad", "source": 5}),
        json!({"name": "bad", "rrsBase64": 5}),
        json!({"name": "bad", "source": source, "extra": 1}),
        json!({"name": "bad", "rrsBase64": "!!!!"}),
        json!({"name": "bad", "rrsBase64": rill::router::encode_base64(b"bad")}),
    ] {
        let (code, _) = rulesets_create(State(s.clone()), Json(bad_body))
            .await
            .unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }
    assert!(!dir.path().join("rulesets/bad.rrs").exists());

    let valid_rules = json!([
        {"type":"RULE-SET","payload":"blocked","target":"REJECT"},
        {"type":"DOMAIN-SUFFIX","payload":"direct.invalid","target":"DIRECT"}
    ]);
    for bad in [
        json!({"rules":[{"type":"RULE-SET","payload":"missing","target":"REJECT"}]}),
        json!({"rules":"not-an-array"}),
        json!({"rules":{}}),
        json!({"rules":valid_rules,"mode":"invalid"}),
        json!({"rules":valid_rules,"extra":1}),
        json!({"mode":"rule"}),
    ] {
        let (code, _) = save_rules(State(s.clone()), Json(bad)).await.unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }
    let Json(saved) = save_rules(
        State(s.clone()),
        Json(json!({"rules": valid_rules, "mode": "rule"})),
    )
    .await
    .unwrap();
    assert_eq!(saved["mode"], "rule");
    assert_eq!(saved["ruleCount"], 2);
    assert_eq!(saved["rules"].as_array().unwrap().len(), 2);
    assert_eq!(saved["rules"][0]["type"], "RULE-SET");
    assert_eq!(saved["rules"][0]["payload"], "blocked");
    assert_eq!(saved["rules"][0]["target"], "REJECT");
    assert_eq!(saved["rules"][1]["target"], "DIRECT");
    let (persisted, _) = config::load(dir.path()).unwrap();
    assert_eq!(persisted["mode"], "rule");
    assert_eq!(persisted["rules"].as_array().unwrap().len(), 2);

    // All three modes switch cleanly and report status/rule count.
    for mode in ["direct", "global", "rule"] {
        let Json(status) = set_mode(State(s.clone()), Json(json!({"mode": mode})))
            .await
            .unwrap();
        assert_eq!(status["mode"], mode);
        assert_eq!(status["settings"]["mode"], mode);
        assert_eq!(status["ruleCount"], 2);
        assert_eq!(status["warnings"], json!([]));
        let (stored, _) = config::load(dir.path()).unwrap();
        assert_eq!(stored["mode"], mode);
    }
    for bad in [json!({}), json!({"mode":"invalid"}), json!({"mode":1})] {
        let (code, _) = set_mode(State(s.clone()), Json(bad)).await.unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }

    // PATCH mode-only persists without touching rules.
    let Json(patched) = patch(State(s.clone()), Json(json!({"mode": "direct"})))
        .await
        .unwrap();
    assert_eq!(patched["mode"], "direct");
    assert_eq!(patched["rules"].as_array().unwrap().len(), 2);
    let (stored, _) = config::load(dir.path()).unwrap();
    assert_eq!(stored["mode"], "direct");

    // PATCH with rules validates disk references and persists.
    let Json(patched) = patch(
        State(s.clone()),
        Json(json!({"mode":"rule","rules":valid_rules})),
    )
    .await
    .unwrap();
    assert_eq!(patched["mode"], "rule");
    assert_eq!(patched["rules"].as_array().unwrap().len(), 2);
    for bad in [
        json!({"rules":[{"type":"RULE-SET","payload":"missing","target":"REJECT"}]}),
        json!({"rules":"broken"}),
        json!({"mode":"invalid"}),
    ] {
        let (code, _) = patch(State(s.clone()), Json(bad)).await.unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }
    let (stored, _) = config::load(dir.path()).unwrap();
    assert_eq!(stored["mode"], "rule");

    let (code, Json(error)) = rulesets_delete(State(s.clone()), RoutePath("blocked".into()))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::CONFLICT);
    assert_eq!(error["error"], "该规则集正在被规则引用，请先移除相关规则");
    let (code, _) = rulesets_delete(State(s.clone()), RoutePath("../x".into()))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let (code, _) = rulesets_delete(State(s.clone()), RoutePath("missing".into()))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::NOT_FOUND);

    // Unreferenced sets delete at once.
    let Json(deleted_extra) = rulesets_delete(State(s.clone()), RoutePath("extra".into()))
        .await
        .unwrap();
    assert_eq!(deleted_extra["deleted"], "extra");

    // Clearing rules removes the reference guard.
    let Json(cleared) = save_rules(State(s.clone()), Json(json!({"rules": []})))
        .await
        .unwrap();
    assert_eq!(cleared["ruleCount"], 0);
    assert_eq!(cleared["mode"], "rule");
    let Json(deleted) = rulesets_delete(State(s.clone()), RoutePath("blocked".into()))
        .await
        .unwrap();
    assert_eq!(deleted["deleted"], "blocked");
    assert!(!dir.path().join("rulesets/blocked.rrs").exists());
    let Json(listed) = rulesets_list(State(s.clone())).await;
    let remaining = listed["ruleSets"].as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["name"], rill::router::BUILTIN_CN_DIRECT_SET);
}

#[tokio::test]
async fn per_subscription_rule_profiles_and_builtin_cn_direct_routing() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    {
        let mut d = s.lock().await;
        d.settings["mode"] = json!("rule");
        d.settings["activeProfileId"] = json!("p1");
        d.profiles = vec![
            json!({"id": "p1", "name": "First", "format": "Clash", "selectedNode": "A", "rawConfig": CLASH}),
            json!({"id": "p2", "name": "Second", "format": "Clash", "selectedNode": "A", "rawConfig": CLASH}),
        ];
    }

    // Create a custom rule profile.
    let Json(saved) = rule_profiles_save(
        State(s.clone()),
        Json(json!({
            "id": "work",
            "name": "办公分流",
            "description": "公司域名直连",
            "rules": [
                {"type": "DOMAIN-SUFFIX", "payload": "corp.invalid", "target": "DIRECT"},
                {"type": "MATCH", "payload": "", "target": "GLOBAL"}
            ]
        })),
    )
    .await
    .unwrap();
    assert!(
        saved["ruleProfiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "work" && p["name"] == "办公分流")
    );

    // Bind p1 to built-in CN direct, p2 to custom "work".
    let p1_id = {
        s.lock().await.profiles[0]["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let Json(p1_sum) = patch_profile(
        State(s.clone()),
        RoutePath(p1_id.clone()),
        Json(json!({"ruleProfileId": rill::router::BUILTIN_CN_DIRECT_PROFILE})),
    )
    .await
    .unwrap();
    assert_eq!(
        p1_sum["ruleProfileId"],
        rill::router::BUILTIN_CN_DIRECT_PROFILE
    );
    let Json(p2_sum) = patch_profile(
        State(s.clone()),
        RoutePath("p2".into()),
        Json(json!({"ruleProfileId": "work"})),
    )
    .await
    .unwrap();
    assert_eq!(p2_sum["ruleProfileId"], "work");

    // With p1 active (builtin-cn-direct): baidu.com -> DIRECT, google.com -> proxy ("A").
    let Json(cn_match) = rules_match(State(s.clone()), Json(json!({"query": "www.baidu.com"})))
        .await
        .unwrap();
    assert_eq!(cn_match["target"], "DIRECT");
    let Json(ext_match) = rules_match(State(s.clone()), Json(json!({"query": "www.google.com"})))
        .await
        .unwrap();
    assert_eq!(ext_match["target"], "A");

    // Switch active profile to p2 ("work"): corp.invalid -> DIRECT, baidu.com -> proxy ("A").
    {
        let mut d = s.lock().await;
        d.settings["activeProfileId"] = json!("p2");
    }
    let Json(work_match) =
        rules_match(State(s.clone()), Json(json!({"query": "git.corp.invalid"})))
            .await
            .unwrap();
    assert_eq!(work_match["target"], "DIRECT");
    let Json(baidu_on_work) =
        rules_match(State(s.clone()), Json(json!({"query": "www.baidu.com"})))
            .await
            .unwrap();
    assert_eq!(baidu_on_work["target"], "A");

    // Deleting a rule profile in use by p2 is rejected with 409 Conflict.
    let (code, _) = rule_profiles_delete(State(s.clone()), RoutePath("work".into()))
        .await
        .unwrap_err();
    assert_eq!(code, StatusCode::CONFLICT);

    // Unbind p2 -> now deletion succeeds.
    let _ = patch_profile(
        State(s.clone()),
        RoutePath("p2".into()),
        Json(json!({"ruleProfileId": ""})),
    )
    .await
    .unwrap();
    let Json(deleted) = rule_profiles_delete(State(s.clone()), RoutePath("work".into()))
        .await
        .unwrap();
    assert_eq!(deleted["deleted"], "work");
}

#[test]
fn pool_document_embeds_routing_with_only_referenced_rule_sets() {
    let dir = tempfile::tempdir().unwrap();
    crate::rulesets::save_from_source(dir.path(), "blocked", "DOMAIN-SUFFIX,blocked.invalid\n")
        .unwrap();
    crate::rulesets::save_from_source(dir.path(), "unused", "DOMAIN-SUFFIX,unused.invalid\n")
        .unwrap();
    let profiles = vec![json!({
        "id":"p","kind":"local","name":"P","format":"Clash",
        "nodes":2,"rawConfig":CLASH,"selectedNode":"A"
    })];
    let mut settings = json!({
        "activeProfileId":"p","mode":"global","mixedPort":7890,"apiPort":9090,
        "systemProxy":false,"tunMode":false,"allowLan":false,"fakeIp":false,
        "rules":[]
    });
    let node = config::selected(&settings, &profiles).unwrap();
    let pool = config::pool_document(&settings, &profiles, &node, dir.path()).unwrap();
    assert!(pool.get("routing").is_none());

    settings["mode"] = json!("rule");
    settings["rules"] = json!([{"type":"RULE-SET","payload":"blocked","target":"REJECT"}]);
    let pool = config::pool_document(&settings, &profiles, &node, dir.path()).unwrap();
    let routing = &pool["routing"];
    assert_eq!(routing["mode"], "rule");
    assert_eq!(routing["rules"].as_array().unwrap().len(), 1);
    assert!(routing["ruleSets"]["blocked"].is_string());
    assert!(routing["ruleSets"].get("unused").is_none());
    let plan =
        rill::router::compile_routing_value(routing, rill::router::RoutingMode::Global, false)
            .unwrap();
    let target = rill::Target::from_address("blocked.invalid:443").unwrap();
    assert_eq!(
        plan.evaluate(rill::router::NetProto::Tcp, &target).action,
        rill::router::RuleAction::Reject
    );

    settings["mode"] = json!("direct");
    settings["rules"] = json!([]);
    let pool = config::pool_document(&settings, &profiles, &node, dir.path()).unwrap();
    assert_eq!(pool["routing"]["mode"], "direct");

    settings["mode"] = json!("rule");
    settings["rules"] = json!([{"type":"RULE-SET","payload":"missing","target":"REJECT"}]);
    assert!(config::pool_document(&settings, &profiles, &node, dir.path()).is_err());
}

#[tokio::test]
async fn ss_aead_import_pool_isolation_and_public_summaries() {
    let dir = tempfile::tempdir().unwrap();
    let s = fixture(dir.path());
    let raw = "proxies:
  - {name: V, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}
  - {name: H, type: hy2, server: edge.example, port: 8443, password: hy-test-pass, sni: tls.example}
  - {name: S, type: ss, server: 192.0.2.5, port: 8388, cipher: AES-256-GCM, password: ss-test-pass}";
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
    let Json(imported) = import(
        State(s.clone()),
        Json(json!({"dataBase64": encoded, "name": "Mixed"})),
    )
    .await
    .unwrap();
    assert_eq!(imported["nodes"], 3);
    assert_eq!(imported["skippedCount"], 0);
    assert!(!imported.to_string().contains("ss-test-pass"));
    assert!(!imported.to_string().contains("192.0.2.5"));

    let d = s.lock().await;
    let id = imported["id"].as_str().unwrap().to_owned();
    let mut profile = d.profiles.iter().find(|p| p["id"] == id).unwrap().clone();
    assert!(profile["rawConfig"].as_str().unwrap().contains("type: ss"));
    profile["selectedNode"] = json!("S");
    let profiles = vec![profile];
    let settings = json!({
        "activeProfileId": id, "mode": "global", "mixedPort": 7890, "apiPort": 9090,
        "systemProxy": false, "tunMode": false, "allowLan": false, "fakeIp": false
    });
    let nodes = config::list_nodes(&profiles[0]).unwrap();
    assert_eq!(
        nodes.iter().map(|n| n.protocol).collect::<Vec<_>>(),
        vec!["VLESS", "Hysteria2", "Shadowsocks"]
    );
    let ss = &nodes[2];
    assert_eq!(ss.name, "S");
    assert!(ss.udp && !ss.tls && !ss.ws);
    assert!(!format!("{nodes:?}").contains("ss-test-pass"));

    let node = config::selected(&settings, &profiles).unwrap();
    assert_eq!(node.name, "S");
    let ss_config = json!({"type": "shadowsocks", "server": "192.0.2.5:8388",
        "cipher": "aes-256-gcm", "password": "ss-test-pass"});
    assert_eq!(json!(node.config), ss_config);
    assert!(!format!("{node:?}").contains("ss-test-pass"));

    let pool = config::pool_document(&settings, &profiles, &node, dir.path()).unwrap();
    assert_eq!(pool["primary"], "S");
    assert!(pool.get("routing").is_none());
    let pool_nodes = pool["nodes"].as_array().unwrap();
    assert_eq!(pool_nodes.len(), 3);
    let ss_node = pool_nodes.iter().find(|n| n["name"] == "S").unwrap();
    assert_eq!(ss_node["config"], ss_config);
    let h = pool_nodes.iter().find(|n| n["name"] == "H").unwrap();
    assert_eq!(h["config"]["auth"], "hy-test-pass");
    assert!(!h.to_string().contains("ss-test-pass"));
    let v = pool_nodes.iter().find(|n| n["name"] == "V").unwrap();
    assert!(!v.to_string().contains("ss-test-pass"));
}

#[tokio::test]
async fn wave5b_clash_airport_all_protocols_reality_obfs_insecure() {
    let uuid = "11111111-2222-4333-8444-555555555555";
    let pbk = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let raw = format!(
        r#"proxies:
  - name: "🇭🇰 香港01 | 专线"
    type: vless
    server: edge.example
    port: 443
    uuid: {uuid}
    tls: true
    servername: sni.example
    flow: xtls-rprx-vision
    reality-opts:
      public-key: {pbk}
      short-id: "01ab"
    client-fingerprint: chrome
    alpn: [h2, http/1.1]
    udp: true
  - name: "🇯🇵 Trojan WS"
    type: trojan
    server: trojan.example
    port: 443
    password: trojan-secret-pass
    sni: tls.example
    skip-cert-verify: true
    network: ws
    ws-opts:
      path: /ws?ed=2048
      headers:
        Host: ws.example
    udp: true
  - name: "🇸🇬 VMess AEAD"
    type: vmess
    server: vmess.example
    port: 443
    uuid: {uuid}
    alterId: 0
    cipher: auto
    tls: true
    servername: vmess.example
    network: ws
    ws-opts:
      path: /vm
      headers:
        Host: vm-ws.example
    tfo: true
  - name: "🇺🇸 HY2 Salamander"
    type: hy2
    server: hy2.example
    ports: "20000-30000"
    password: hy2-secret-pass
    sni: hy2.example
    obfs: salamander
    obfs-password: obfs-pass-1234
    up: "100 Mbps"
    down: 250
    skip-cert-verify: true
  - name: "🇬🇧 Legacy VMess"
    type: vmess
    server: old.example
    port: 443
    uuid: {uuid}
    alterId: 64
    cipher: auto
  - name: "🇩🇪 SS UDP"
    type: ss
    server: ss.example
    port: 8388
    cipher: aes-256-gcm
    password: ss-secret-pass
    udp: true
    tfo: true
    mptcp: false
  - name: "🇫🇷 Unsupported"
    type: wireguard
    server: wg.example
    port: 51820
"#
    );
    let report = config::inspect_import(&raw).unwrap();
    assert_eq!(
        report
            .accepted
            .iter()
            .map(|n| (n.name.as_str(), n.protocol, n.tls, n.ws, n.udp))
            .collect::<Vec<_>>(),
        vec![
            ("🇭🇰 香港01 | 专线", "VLESS", true, false, true),
            ("🇯🇵 Trojan WS", "Trojan", true, true, false),
            ("🇸🇬 VMess AEAD", "VMess", true, true, false),
            ("🇺🇸 HY2 Salamander", "Hysteria2", true, false, true),
            ("🇩🇪 SS UDP", "Shadowsocks", false, false, true),
        ]
    );
    assert_eq!(report.skipped.len(), 2);
    assert_eq!(
        report.skipped[0].reason,
        "暂不支持旧版非 AEAD VMess（alterId > 0）"
    );
    assert_eq!(
        report.skipped[1].reason,
        "包含当前 Rill 暂不支持的传输或参数"
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w == "部分节点启用了跳过证书校验（skip-cert-verify）")
    );
    let public = format!("{:?}{:?}", report.accepted, report.skipped);
    for secret in [
        "trojan-secret-pass",
        "hy2-secret-pass",
        "obfs-pass-1234",
        "ss-secret-pass",
        "11111111-2222",
    ] {
        assert!(!public.contains(secret), "{secret}");
    }
    // Sanitized payload passes strict subscription parsing.
    let pairs = config::subscription(&report.sanitized_payload).unwrap();
    assert_eq!(pairs.len(), 5);
    let idx = |name: &str| {
        pairs
            .iter()
            .position(|(node, _)| node.name == name)
            .unwrap()
    };

    let reality = &pairs[idx("🇭🇰 香港01 | 专线")].0;
    assert_eq!(
        json!(reality.config),
        json!({"type": "vless", "server": "edge.example:443", "uuid": uuid,
            "tls": {"sni": "sni.example"}, "flow": "xtls-rprx-vision",
            "reality": {"publicKey": pbk.trim_end_matches('='), "shortId": "01ab000000000000"}})
    );

    let trojan = &pairs[idx("🇯🇵 Trojan WS")].0;
    assert_eq!(
        json!(trojan.config),
        json!({"type": "trojan", "server": "trojan.example:443", "password": "trojan-secret-pass",
            "tls": {"sni": "tls.example", "insecure": true},
            "transport": {"type": "ws", "host": "ws.example", "path": "/ws?ed=2048"}})
    );

    let vmess = &pairs[idx("🇸🇬 VMess AEAD")].0;
    assert_eq!(
        json!(vmess.config),
        json!({"type": "vmess", "server": "vmess.example:443", "uuid": uuid, "cipher": "auto",
            "tls": {"sni": "vmess.example"},
            "transport": {"type": "ws", "host": "vm-ws.example", "path": "/vm"}})
    );

    let hy2 = &pairs[idx("🇺🇸 HY2 Salamander")].0;
    assert_eq!(
        json!(hy2.config),
        json!({"type": "hysteria2", "server": "hy2.example:20000", "auth": "hy2-secret-pass",
            "tls": {"sni": "hy2.example", "insecure": true}, "obfs": "obfs-pass-1234",
            "upMbps": 100, "downMbps": 250})
    );
    let ss = &pairs[idx("🇩🇪 SS UDP")].0;
    assert_eq!(
        json!(ss.config),
        json!({"type": "shadowsocks", "server": "ss.example:8388", "cipher": "aes-256-gcm",
            "password": "ss-secret-pass"})
    );
    for node in [reality, trojan, vmess, hy2, ss] {
        let shown = format!("{node:?}");
        for secret in [
            uuid,
            "trojan-secret-pass",
            "hy2-secret-pass",
            "obfs-pass-1234",
            "ss-secret-pass",
        ] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
}

#[tokio::test]
async fn wave5b_sing_box_all_protocols_reality_obfs_insecure() {
    let uuid = "11111111-2222-4333-8444-555555555555";
    let pbk = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
    let raw = serde_json::json!({
        "outbounds": [
            {
                "tag": "S-Reality",
                "type": "vless",
                "server": "edge.example",
                "server_port": 443,
                "uuid": uuid,
                "flow": "xtls-rprx-vision",
                "packet_encoding": "xudp",
                "domain_strategy": "prefer_ipv4",
                "tls": {
                    "enabled": true,
                    "server_name": "sni.example",
                    "reality": {"enabled": true, "public_key": pbk, "short_id": "ab"}
                }
            },
            {
                "tag": "S-Trojan",
                "type": "trojan",
                "server": "trojan.example",
                "server_port": 8443,
                "password": "sing-trojan-pass",
                "tls": {"enabled": true, "server_name": "trojan-tls.example", "insecure": true}
            },
            {
                "tag": "S-VMess",
                "type": "vmess",
                "server": "vmess.example",
                "server_port": 80,
                "uuid": uuid,
                "security": "chacha20-poly1305",
                "alter_id": 0,
                "transport": {"type": "ws", "path": "/sm", "headers": {"Host": "vm-ws.example"}}
            },
            {
                "tag": "S-HY2",
                "type": "hysteria2",
                "server": "hy2.example",
                "server_port": 443,
                "password": "sing-hy2-pass",
                "obfs": {"type": "salamander", "password": "sing-obfs-1234"},
                "up_mbps": 50,
                "down_mbps": 80,
                "tls": {"enabled": true, "server_name": "hy2.example", "insecure": true}
            },
            {
                "tag": "S-Legacy",
                "type": "vmess",
                "server": "old.example",
                "server_port": 443,
                "uuid": uuid,
                "alter_id": 4
            },
            {"tag": "S-Direct", "type": "direct"}
        ],
        "route": {"rules": []}
    })
    .to_string();
    let report = config::inspect_import(&raw).unwrap();
    assert_eq!(report.format, "sing-box");
    assert_eq!(
        report
            .accepted
            .iter()
            .map(|n| (n.name.as_str(), n.protocol, n.tls, n.ws))
            .collect::<Vec<_>>(),
        vec![
            ("S-Reality", "VLESS", true, false),
            ("S-Trojan", "Trojan", true, false),
            ("S-VMess", "VMess", false, true),
            ("S-HY2", "Hysteria2", true, false),
        ]
    );
    assert_eq!(
        report.skipped[0].reason,
        "暂不支持旧版非 AEAD VMess（alterId > 0）"
    );
    assert_eq!(report.skipped[1].reason, "暂不支持协议 direct");
    assert!(report.warnings.iter().any(|w| w.contains("分流规则")));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w == "部分节点启用了跳过证书校验（skip-cert-verify）")
    );
    let pairs = config::subscription(&report.sanitized_payload).unwrap();
    let idx = |name: &str| {
        pairs
            .iter()
            .position(|(node, _)| node.name == name)
            .unwrap()
    };
    assert_eq!(
        json!(pairs[idx("S-Reality")].0.config),
        json!({"type": "vless", "server": "edge.example:443", "uuid": uuid,
            "tls": {"sni": "sni.example"}, "flow": "xtls-rprx-vision",
            "reality": {"publicKey": pbk.replace('+', "-").replace('/', "_").trim_end_matches('='),
                "shortId": "ab00000000000000"}})
    );
    let trojan = &pairs[idx("S-Trojan")].0;
    assert_eq!(
        json!(trojan.config),
        json!({"type": "trojan", "server": "trojan.example:8443", "password": "sing-trojan-pass",
            "tls": {"sni": "trojan-tls.example", "insecure": true}})
    );
    let vmess = &pairs[idx("S-VMess")].0;
    assert_eq!(
        json!(vmess.config),
        json!({"type": "vmess", "server": "vmess.example:80", "uuid": uuid,
            "cipher": "chacha20-poly1305",
            "transport": {"type": "ws", "host": "vm-ws.example", "path": "/sm"}})
    );
    let hy2 = &pairs[idx("S-HY2")].0;
    assert_eq!(
        json!(hy2.config),
        json!({"type": "hysteria2", "server": "hy2.example:443", "auth": "sing-hy2-pass",
            "tls": {"sni": "hy2.example", "insecure": true}, "obfs": "sing-obfs-1234",
            "upMbps": 50, "downMbps": 80})
    );
    for node in [trojan, vmess, hy2] {
        let shown = format!("{node:?}");
        for secret in [uuid, "sing-trojan-pass", "sing-hy2-pass", "sing-obfs-1234"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
}
