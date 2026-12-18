use super::*;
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
    let result = preview(Json(json!({"input": encoded}))).await.unwrap();
    assert_eq!(result.0, json!({"names":["A","B"],"payload":CLASH}));
    assert_eq!(subscription::preview(SING).unwrap()["names"], json!(["C"]));
    for raw in [
        CLASH.replace("name: A", "name: B"),
        CLASH.replace("name: A", "name: DIRECT"),
        format!("{CLASH}\nrules: []"),
        "http://invalid.example/private-marker".to_string(),
        "https://private-marker@invalid.example/".to_string(),
        "x".repeat(subscription::LIMIT + 1),
    ] {
        let (_, Json(error)) = preview(Json(json!({"input":raw}))).await.unwrap_err();
        public(&error);
        let (_, Json(error)) = select(State(s.clone()), Json(json!({"payload":raw,"name":"B"})))
            .await
            .unwrap_err();
        public(&error);
    }
    assert!(
        select(
            State(s.clone()),
            Json(json!({"payload":CLASH,"name":"missing"}))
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
