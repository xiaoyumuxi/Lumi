use super::*;

const RAW: &str = "proxies:
  - {name: A, type: hy2, server: hidden.invalid, port: 443, password: test-marker}
  - {name: B, type: hy2, server: hidden.invalid, port: 443, password: test-marker}";

/// Import the sample subscription and return its id.
fn import(dir: &Path) -> String {
    let mut report: Value = serde_json::from_str(&profile::preview(RAW).unwrap()).unwrap();
    report["sourceUrl"] = json!("https://example.invalid/sub?key=private-marker");
    report["used"] = json!(123);
    profile::import(dir, &report.to_string(), "A").unwrap();
    let db = store::read(dir).unwrap();
    db.settings["activeProfileId"].as_str().unwrap().to_owned()
}

#[test]
fn import_all_reveal_explicitly_and_toggle() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let id = import(dir);
    let snap = request(dir, &json!({"op":"snapshot","tab":2})).unwrap();
    assert!(!snap.to_string().contains("private-marker"));
    assert_eq!(snap["nodes"]["nodes"].as_array().unwrap().len(), 2);
    let link = request(dir, &json!({"op":"profile_link", "id":id})).unwrap();
    assert!(link["url"].as_str().unwrap().ends_with("private-marker"));
    let targets = request(dir, &json!({"op":"snapshot", "tab":7})).unwrap();
    assert_eq!(targets["targets"]["targets"].as_array().unwrap().len(), lumi_shared::CONNECTIVITY_TARGETS.len());
    for op in ["deactivate", "activate"] {
        let rev = store::read(dir).unwrap().revision;
        request(dir,&json!({"op":op,"id":id,"revision":rev})).unwrap();
        assert_eq!(store::read(dir).unwrap().active().is_some(), op == "activate");
    }
}

#[test]
fn mobile_rrs_survives_rotation_and_restarts() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = &tmp.path().join("files");
    std::fs::create_dir(dir).unwrap();
    let first = import(dir);
    let send = |mut v: Value| {
        v["revision"] = json!(store::read(dir).unwrap().revision);
        request(dir, &v)
    };
    send(json!({"op":"setImport","name":"work","source":"DOMAIN-SUFFIX,internal.example"}))
        .unwrap();
    let file = tmp.path().join("no_backup/rulesets/work.rrs");
    assert!(file.is_file());
    send(json!({"op":"planCreate","id":"office","name":"工作"})).unwrap();
    send(json!({"op":"planBind","profile":first,"id":"office"})).unwrap();
    send(json!({"op":"rules","rules":[{"type":"RULE-SET","payload":"work","target":"REJECT"}]}))
        .unwrap();
    send(json!({"op":"mode","mode":"rule"})).unwrap();
    let check =
        || send(json!({"op":"match","host":"a.internal.example"})).unwrap()["action"].clone();
    assert_eq!(check(), "REJECT");
    let db = store::read(dir).unwrap();
    let pool = store::pool(dir, &db, None).unwrap();
    assert_eq!(
        pool.router()
            .snapshot()
            .evaluate_for(
                pool.primary_protocol(),
                NetProto::Tcp,
                &Target::from_address("a.internal.example:443").unwrap()
            )
            .action
            .label(),
        "REJECT"
    );
    let backup = send(json!({"op":"backup_export"})).unwrap();
    let restored = tempfile::tempdir().unwrap();
    request(
        restored.path(),
        &json!({"op":"backup_import","raw":backup["backup"]}),
    )
    .unwrap();
    let restored_db = store::read(restored.path()).unwrap();
    assert_eq!(
        request(
            restored.path(),
            &json!({"op":"match","host":"a.internal.example","revision":restored_db.revision})
        )
        .unwrap()["action"],
        "REJECT"
    );
    let mut corrupt: Value = serde_json::from_str(backup["backup"].as_str().unwrap()).unwrap();
    corrupt["settings"]["defaultRuleProfile"] = json!("missing");
    let clean = tempfile::tempdir().unwrap();
    assert!(
        request(
            clean.path(),
            &json!({"op":"backup_import","raw":corrupt.to_string()})
        )
        .is_err()
    );
    assert!(!clean.path().join("rulesets/work.rrs").exists());
    assert!(send(json!({"op":"planDelete","id":"office"})).is_err());
    assert!(send(json!({"op":"setDelete","name":"work"})).is_err());
    assert!(
        send(json!({"op":"setImport","name":"bad","source":"http://example.invalid"})).is_err()
    );
    assert!(send(json!({"op":"setImport","name":"../bad","source":"example.org"})).is_err());
    assert!(send(json!({"op":"setImport","name":"bad","source":"base64:!"})).is_err());
    assert_eq!(check(), "REJECT");
    let mut db = store::read(dir).unwrap();
    mutate(
        dir,
        &mut db,
        &json!({"op":"update","id":first}),
        None,
        Some(profile::report(RAW).unwrap()),
    )
    .unwrap();
    assert_eq!(check(), "REJECT");
    import(dir);
    assert_eq!(check(), "GLOBAL");
    send(json!({"op":"planDefault","id":"office"})).unwrap();
    assert_eq!(check(), "REJECT");
    send(json!({"op":"planDefault","id":"global"})).unwrap();
    send(json!({"op":"activate","id":first})).unwrap();
    assert_eq!(check(), "REJECT");
    send(json!({"op":"planBind","profile":first,"id":""})).unwrap();
    assert!(send(json!({"op":"setDelete","name":"work"})).is_err());
    send(json!({"op":"planDelete","id":"office"})).unwrap();
    send(json!({"op":"setDelete","name":"work"})).unwrap();
    assert!(!file.exists());
}

#[test]
fn protocol_routing_reload_and_preview() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    import(dir);
    let send = |mut v: Value| {
        v["revision"] = json!(store::read(dir).unwrap().revision);
        request(dir, &v).unwrap()
    };
    send(json!({"op":"rules","rules":[{"type":"MATCH","target":"REJECT"}]}));
    send(json!({"op":"mode","mode":"rule"}));
    for (enabled, expected) in [(false, "GLOBAL"), (true, "REJECT")] {
        send(json!({"op":"protocolRouting","protocol":"Hysteria2","enabled":enabled}));
        let result = send(json!({"op":"match","host":"example.org"}));
        assert_eq!(result["action"], expected);
    }
}

#[test]
fn abi_snapshots_are_public_and_revision_checked() {
    extern "C" fn copy(ctx: *mut libc::c_void, p: *const u8, n: usize) {
        unsafe { (*ctx.cast::<Vec<u8>>()).extend_from_slice(std::slice::from_raw_parts(p, n)) }
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let id = import(dir);
    let invoke = |bytes: &[u8]| -> Value {
        let mut out = Vec::<u8>::new();
        unsafe {
            lumi_mobile_v1(
                bytes.as_ptr(),
                bytes.len(),
                (&mut out as *mut Vec<u8>).cast(),
                copy,
            )
        };
        let s = String::from_utf8(out).unwrap();
        for marker in [
            "private-marker",
            "test-marker",
            "hidden.invalid",
            "rawConfig",
            "example.invalid/sub",
        ] {
            assert!(!s.contains(marker));
        }
        serde_json::from_str(&s).unwrap()
    };
    assert!(invoke(b"{")["error"].is_string());
    for tab in 0..=9 {
        let data = invoke(
            json!({"dir":dir,"op":"snapshot","tab":tab})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(data["profiles"]["profiles"][0]["used"], 123);
        assert_eq!(data["status"]["revision"], 1);
    }
    let q = json!({"op":"select","name":"B","revision":1});
    request(dir, &q).unwrap();
    assert!(request(dir, &q).is_err());
    let db = store::read(dir).unwrap();
    assert_eq!(db.active().unwrap()["selectedNode"], "B");
    request(dir, &json!({"op":"delete","id":id,"revision":2})).unwrap();
    assert!(store::read(dir).unwrap().active().is_none());
}

#[test]
fn migration_and_delete_do_not_resurrect_credentials() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("files");
    fs::create_dir(&dir).unwrap();
    let legacy = dir.join("rill-mobile-node.json");
    let old = profile::subscription::nodes(RAW).unwrap().remove(0).1;
    fs::write(&legacy, old.to_string()).unwrap();
    let db = store::read(&dir).unwrap();
    assert_eq!(db.active().unwrap()["selectedNode"], "A");
    assert!(!legacy.exists());
    let path = tmp.path().join("no_backup/rill-mobile-v2.json");
    let v2 = dir.join("rill-mobile-v2.json");
    fs::rename(&path, &v2).unwrap();
    assert_eq!(store::read(&dir).unwrap(), db);
    assert!(!v2.exists());
    request(
        &dir,
        &json!({"op":"delete","id":db.settings["activeProfileId"],"revision":db.revision}),
    )
    .unwrap();
    assert!(!fs::read_to_string(&path).unwrap().contains("test-marker"));
    assert_eq!(store::read(&dir).unwrap().profiles, Vec::<Value>::new());
    fs::write(&path, r#"{"profiles":[],"routing":{"rules":[]}}"#).unwrap();
    assert!(store::read(&dir).is_err());
}

#[test]
fn session_snapshot_limits_history_and_connection_visibility() {
    let tmp = tempfile::tempdir().unwrap();
    import(tmp.path());
    let db = store::read(tmp.path()).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = rt.enter();
    let live = Live::new(store::pool(tmp.path(), &db, None).unwrap());
    let flow = live.tracker.register(
        0,
        "tcp",
        "192.0.2.1:4000".into(),
        "destination.invalid:443".into(),
        "A".into(),
        "GLOBAL".into(),
    );
    flow.counters.add_upload(42);
    let mut last = (0, 0);
    for n in 1..=26 {
        live.up.fetch_add(n, Relaxed);
        last = live.sample(last, Duration::from_secs(1));
    }
    let (stop, rx) = oneshot::channel();
    let task = thread::spawn(move || {
        let _ = rx.blocking_recv();
    });
    let fd = std::os::unix::net::UnixDatagram::unbound().unwrap().into();
    let session = Session {
        live,
        stop,
        task,
        fd,
    };
    let home = snapshot(tmp.path(), &db, Some(&session), 0);
    assert_eq!(home["status"]["coreState"], "running");
    assert_eq!(home["status"]["samples"].as_array().unwrap().len(), 24);
    assert_eq!(home["status"]["samples"][0][0], 3);
    assert_eq!(home["status"]["uploadSpeed"], 26);
    assert!(!home.to_string().contains("destination.invalid"));
    assert!(home["status"].get("networkHealth").is_none());
    session.live.tracker.network_offline();
    let offline = snapshot(tmp.path(), &db, Some(&session), 0);
    assert_eq!(offline["status"]["networkHealth"]["state"], "local_offline");
    session.live.tracker.reset_network_health();
    let restored = snapshot(tmp.path(), &db, Some(&session), 0);
    assert!(restored["status"].get("networkHealth").is_none());
    let rows = snapshot(tmp.path(), &db, Some(&session), 5);
    assert_eq!(rows["connections"]["connections"][0]["upload"], 42);
    drop(flow);
    assert_eq!(
        snapshot(tmp.path(), &db, Some(&session), 5)["connections"]["connections"],
        json!([])
    );
    session.stop.send(()).unwrap();
    session.task.join().unwrap();
}

#[test]
fn dns_and_rules_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let dns = json!({"fakeIp":true,"fakeIpRange":"198.18.0.0/16","directServer":"192.0.2.1:5353","remoteServer":"192.0.2.2:53"});
    request(dir, &json!({"op":"dns","dns":dns,"revision":0})).unwrap();
    let db = store::read(dir).unwrap();
    assert_eq!(db.dns(), dns);
    for mut q in [
        json!({"op":"dns","dns":{"fakeIpRange":"bad"}}),
        json!({"op":"dns","dns":{"remoteServer":"192.0.2.2:0"}}),
        json!({"op":"mode","mode":"unknown"}),
        json!({"op":"rules","rules":[{"type":"MATCH","target":"unknown"}]}),
        json!({"op":"match","host":"https://example.invalid"}),
        json!({"op":"probe","target":"unlisted","name":"A"}),
    ] {
        q["revision"] = json!(1);
        assert!(request(dir, &q).is_err());
        assert_eq!(store::read(dir).unwrap(), db);
    }
}

#[tokio::test]
async fn offline_refresh_preserves_active_selection_and_other_profiles() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let first = import(dir);
    let second = import(dir);
    assert_ne!(first, second);
    let q = |id: &str| json!({"op":"update","id":id});
    let missing = || Some(profile::report(&RAW.replace("name: A", "name: C")).unwrap());
    let mut db = store::read(dir).unwrap();
    let report = profile::report(&RAW.replace("name: B", "name: X/Y")).unwrap();
    assert_eq!(report["names"], json!(["A"]));
    mutate(dir, &mut db, &q(&first), None, Some(report)).unwrap();
    assert_eq!(db.settings["activeProfileId"], second);
    // The active profile keeps its node or nothing changes at all.
    let before = db.clone();
    assert!(mutate(dir, &mut db, &q(&second), None, missing()).is_err());
    assert_eq!(db, before);
    assert_eq!(store::read(dir).unwrap(), before);
    // An inactive one falls back to the first node, as on desktop.
    mutate(dir, &mut db, &q(&first), None, missing()).unwrap();
    assert_eq!(db.profiles[0]["selectedNode"], "C");
    assert_eq!(db.profiles[1], before.profiles[1]);
    request(
        dir,
        &json!({"op":"activate","id":first,"revision":db.revision}),
    )
    .unwrap();
    let pool = store::pool(dir, &store::read(dir).unwrap(), None).unwrap();
    assert_eq!(pool.active_name(), "C");
}

#[tokio::test]
async fn hot_changes_commit_before_switching() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    import(dir);
    let mut db = store::read(dir).unwrap();
    let live = Live::new(store::pool(tmp.path(), &db, None).unwrap());
    let q = json!({"op":"select","name":"B"});
    assert!(mutate(&dir.join("missing"), &mut db, &q, Some(&live), None).is_err());
    assert_eq!(live.pool.active_name(), "A");
    let mut db = store::read(dir).unwrap();
    mutate(dir, &mut db, &q, Some(&live), None).unwrap();
    assert_eq!(live.pool.active_name(), "B");
    for q in [
        json!({"op":"mode","mode":"rule"}),
        json!({"op":"rules","rules":[{"type":"DOMAIN","payload":"demo.invalid","target":"REJECT"}]}),
    ] {
        mutate(dir, &mut db, &q, Some(&live), None).unwrap();
    }
    let target = Target::from_address("demo.invalid:443").unwrap();
    assert_eq!(
        live.pool
            .router()
            .snapshot()
            .evaluate(NetProto::Tcp, &target)
            .action
            .label(),
        "REJECT"
    );
    assert_eq!(
        request(
            dir,
            &json!({"op":"match","host":"demo.invalid","revision":4})
        )
        .unwrap()["action"],
        "REJECT"
    );
    for op in ["activate", "delete", "update", "dns"] {
        assert_eq!(
            mutate(dir, &mut db, &json!({"op":op}), Some(&live), None).unwrap_err(),
            INVALID
        );
    }
    live.up.store(32, Relaxed);
    live.down.store(64, Relaxed);
    live.sample((0, 0), Duration::from_secs(2));
    assert_eq!(live.samples.lock().unwrap()[0], (16, 32));
}

/// Profile, subscription and DNS changes take over an open tunnel; one that
/// cannot start leaves the previous configuration running.
#[test]
fn profile_changes_keep_the_tunnel_open() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let first = import(dir);
    let second = import(dir);
    let mut db = store::read(dir).unwrap();
    let (fd, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    let mut session = Some(launch(dir, fd.into()).unwrap());
    let running = |session: &Option<Session>| {
        let s = session.as_ref().unwrap();
        assert!(!s.task.is_finished());
        Arc::as_ptr(&s.live)
    };
    let mut live = running(&session);
    let update = |id: &str| json!({"op":"update","id":id});
    let mut apply = |session: &mut Option<Session>, q: Value, report, restarts: bool| {
        change(dir, &mut db, &q, report, session).unwrap();
        let now = running(session);
        assert_eq!(now != live, restarts, "{q}");
        live = now;
        assert_eq!(store::read(dir).unwrap(), db);
    };
    apply(&mut session, json!({"op":"select","name":"B"}), None, false);
    // Refreshing another subscription does not touch the tunnel.
    let same = || Some(profile::report(RAW).unwrap());
    let moved = profile::report(&RAW.replace("port: 443", "port: 8443")).unwrap();
    apply(&mut session, update(&first), same(), false);
    apply(&mut session, update(&second), Some(moved), true);
    assert_eq!(session.as_ref().unwrap().live.pool.active_name(), "B");
    apply(
        &mut session,
        json!({"op":"activate","id":first}),
        None,
        true,
    );
    assert_eq!(session.as_ref().unwrap().live.pool.active_name(), "A");
    let dns = json!({"fakeIp":true,"directServer":"192.0.2.1:53"});
    apply(&mut session, json!({"op":"dns","dns":dns}), None, true);
    apply(
        &mut session,
        json!({"op":"delete","id":second}),
        None,
        false,
    );

    // The active subscription must stay; without a helper binary the
    // Tailscale card cannot start and the subscription comes back.
    let mut db = store::read(dir).unwrap();
    let before = db.clone();
    let q = json!({"op":"delete","id":first});
    assert!(change(dir, &mut db, &q, None, &mut session).is_err());
    let q = json!({"op":"add_tailscale_profile"});
    let error = change(dir, &mut db, &q, None, &mut session).unwrap_err();
    assert_eq!(error, "新配置无法启动，已恢复原来的配置");
    running(&session);
    let after = store::read(dir).unwrap();
    assert_eq!(after.settings, before.settings);
    assert_eq!(after.profiles, before.profiles);
    let status = tailscale::manager(dir).unwrap().status_snapshot().0;
    assert_eq!(status["enabled"], false);
    let session = session.unwrap();
    session.stop.send(()).unwrap();
    session.task.join().unwrap();
}

#[test]
fn tailscale_profile_card_switches_and_disables_helper() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let first = import(dir);
    let enabled = || {
        let status = tailscale::manager(dir).unwrap().status_snapshot().0;
        status["enabled"] == true
    };

    let db = store::read(dir).unwrap();
    assert!(!db.active_is_tailscale());
    let rev = db.revision;

    // Add Tailscale profile card and activate it.
    request(
        dir,
        &json!({"op": "add_tailscale_profile", "revision": rev}),
    )
    .unwrap();
    let db = store::read(dir).unwrap();
    assert!(db.active_is_tailscale());
    assert_eq!(db.profiles.len(), 2);
    let ts_id = db.settings["activeProfileId"].as_str().unwrap().to_owned();
    assert_eq!(
        db.active().unwrap()["format"],
        config::TAILSCALE_PROFILE_FORMAT
    );
    assert!(enabled());

    // Calling add_tailscale_profile again reuses the existing card.
    let rev = db.revision;
    request(
        dir,
        &json!({"op": "add_tailscale_profile", "revision": rev}),
    )
    .unwrap();
    let db = store::read(dir).unwrap();
    assert_eq!(db.profiles.len(), 2);
    assert_eq!(db.settings["activeProfileId"], ts_id);

    // Snapshot reports tailscaleOnly = true.
    let snap = request(dir, &json!({"op": "snapshot", "tab": 0})).unwrap();
    assert_eq!(snap["status"]["tailscaleOnly"], true);
    assert_eq!(snap["status"]["activeProfileId"], ts_id);

    // Verify rule routing with/without Exit Node in Tailscale-only mode.
    let rev = db.revision;
    request(dir, &json!({"op": "mode", "mode": "rule", "revision": rev})).unwrap();
    let rev = store::read(dir).unwrap().revision;
    request(
        dir,
        &json!({
            "op": "rules",
            "rules": [{"type": "DOMAIN-SUFFIX", "payload": "cn.example", "target": "DIRECT"}],
            "revision": rev
        }),
    )
    .unwrap();
    let db = store::read(dir).unwrap();
    let ts_no_exit = config::TailscaleRouteConfig {
        socks_addr: "127.0.0.1:1055".into(),
        exit_node: false,
        subnets: vec![],
    };
    // Global/direct must not bypass higher priority tailnet rules.
    for (mode, fallback) in [("global", "GLOBAL"), ("direct", "DIRECT")] {
        let mut proxy = db.clone();
        proxy.settings["activeProfileId"] = json!(first);
        proxy.settings["mode"] = json!(mode);
        let plan = store::plan(dir, &proxy, Some(&ts_no_exit)).unwrap();
        for (host, expected) in [
            ("box.tail.ts.net:443", "TAILSCALE"),
            ("example.org:443", fallback),
        ] {
            assert_eq!(
                plan.evaluate(NetProto::Tcp, &Target::from_address(host).unwrap())
                    .action
                    .label(),
                expected
            );
        }
    }
    let plan_no_exit = store::plan(dir, &db, Some(&ts_no_exit)).unwrap();
    assert_eq!(
        plan_no_exit
            .evaluate(
                NetProto::Tcp,
                &Target::from_address("global.example:443").unwrap()
            )
            .action
            .label(),
        "DIRECT"
    );
    assert_eq!(
        plan_no_exit
            .evaluate(
                NetProto::Tcp,
                &Target::from_address("box.tail.ts.net:443").unwrap()
            )
            .action
            .label(),
        "TAILSCALE"
    );

    let ts_with_exit = config::TailscaleRouteConfig {
        exit_node: true,
        ..ts_no_exit
    };
    let plan_with_exit = store::plan(dir, &db, Some(&ts_with_exit)).unwrap();
    assert_eq!(
        plan_with_exit
            .evaluate(
                NetProto::Tcp,
                &Target::from_address("sub.cn.example:443").unwrap()
            )
            .action
            .label(),
        "DIRECT"
    );
    assert_eq!(
        plan_with_exit
            .evaluate(
                NetProto::Tcp,
                &Target::from_address("global.example:443").unwrap()
            )
            .action
            .label(),
        "GLOBAL"
    );

    // Switching back to normal subscription disables Tailscale helper automatically.
    let rev = db.revision;
    request(
        dir,
        &json!({"op": "activate", "id": first, "revision": rev}),
    )
    .unwrap();
    let db = store::read(dir).unwrap();
    assert!(!db.active_is_tailscale());
    assert!(!enabled());
    let snap = request(dir, &json!({"op": "snapshot", "tab": 0})).unwrap();
    assert_eq!(snap["status"]["tailscaleOnly"], false);

    // Re-activating then deleting the Tailscale card cleans up and disables helper.
    let rev = db.revision;
    request(
        dir,
        &json!({"op": "activate", "id": ts_id, "revision": rev}),
    )
    .unwrap();
    assert!(enabled());
    let rev = store::read(dir).unwrap().revision;
    request(dir, &json!({"op": "delete", "id": ts_id, "revision": rev})).unwrap();
    let db = store::read(dir).unwrap();
    assert_eq!(db.profiles.len(), 1);
    assert_eq!(db.settings["activeProfileId"], "");
    assert!(!enabled());
}

/// A document written by the previous release opens unchanged, keeps working
/// after its first edit, and its backups can still be restored.
#[test]
fn previous_release_documents_are_migrated() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let payload = profile::report(RAW).unwrap()["payload"].clone();
    let nodes = json!([{"name":"A","protocol":"Hysteria2"},{"name":"B","protocol":"Hysteria2"}]);
    let old = json!({
        "profiles": [{"id":"m4","name":"m4 · B","format":"Clash","payload":payload,
            "source":"https://example.invalid/sub?key=private-marker","hasUrl":true,"nodes":2,
            "items":nodes,"selected":"B","expire":null,"total":100,"used":123,"skipped":1,
            "ruleProfileId":"office"}],
        "active":"m4","next":5,"revision":41,
        "routing":{"mode":"rule","rules":[],"protocolRouting":{"VLESS":false},
            "ruleProfiles":[{"id":"office","name":"工作",
                "rules":[{"type":"MATCH","target":"REJECT"}]}]},
        "dns":{"fakeIp":true,"fakeIpRange":"198.18.0.0/16",
            "directServer":"192.0.2.1:53","remoteServer":"192.0.2.2:53"}
    });
    let file = dir.join("rill-mobile-v2.json");
    std::fs::write(&file, old.to_string()).unwrap();
    let db = store::read(dir).unwrap();
    assert_eq!(db.revision, 41);
    assert_eq!(db.dns(), old["dns"]);
    // Reading alone does not rewrite the file.
    assert_eq!(std::fs::read_to_string(&file).unwrap(), old.to_string());
    let snap = request(dir, &json!({"op":"snapshot","tab":2})).unwrap();
    let card = &snap["profiles"]["profiles"][0];
    assert_eq!(card["items"], nodes);
    assert_eq!(card["hasUrl"], true);
    assert_eq!(card["used"], 123);
    assert_eq!(snap["nodes"]["selectedNode"], "B");
    assert!(!snap.to_string().contains("private-marker"));
    let check = json!({"op":"match","host":"example.org","revision":41});
    assert_eq!(request(dir, &check).unwrap()["action"], "REJECT");

    request(dir, &json!({"op":"select","name":"A","revision":41})).unwrap();
    let db = store::read(dir).unwrap();
    assert_eq!(db.revision, 42);
    assert_eq!(db.active().unwrap()["selectedNode"], "A");
    assert_eq!(db.settings["protocolRouting"], json!({"VLESS":false}));

    let other = tempfile::tempdir().unwrap();
    request(
        other.path(),
        &json!({"op":"backup_import","raw":old.to_string()}),
    )
    .unwrap();
    let restored = store::read(other.path()).unwrap();
    assert_eq!(restored.active().unwrap()["selectedNode"], "B");
}

#[test]
fn a_copied_plan_takes_effect_and_can_be_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let first = import(dir);
    let send = |mut v: Value| {
        v["revision"] = json!(store::read(dir).unwrap().revision);
        request(dir, &v)
    };
    let plan = || routing::snapshot(dir, &store::read(dir).unwrap())["activeRuleProfileId"].clone();
    send(json!({"op":"planBind","profile":first,"id":"builtin-cn-direct"})).unwrap();
    let rule = json!([{"type":"DOMAIN","payload":"a.example","target":"REJECT"}]);
    assert!(send(json!({"op":"rules","rules":rule})).is_err());
    send(json!({"op":"planCreate","id":"mine","name":"我的规则","use":true})).unwrap();
    assert_eq!(plan(), "mine");
    send(json!({"op":"rules","rules":rule})).unwrap();
    assert!(send(json!({"op":"planDelete","id":"mine"})).is_err());
    send(json!({"op":"planDelete","id":"mine","release":true})).unwrap();
    assert_ne!(plan(), "mine");
}
