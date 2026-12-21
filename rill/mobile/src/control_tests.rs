use super::*;

const RAW: &str = "proxies:
  - {name: A, type: hy2, server: hidden.invalid, port: 443, password: test-marker}
  - {name: B, type: hy2, server: hidden.invalid, port: 443, password: test-marker}";

fn import(dir: &Path) {
    let mut report: Value = serde_json::from_str(&profile::preview(RAW).unwrap()).unwrap();
    report["sourceUrl"] = json!("https://example.invalid/sub?key=private-marker");
    report["used"] = json!(123);
    profile::import(dir, &report.to_string(), "A").unwrap();
}

#[test]
fn mobile_rrs_survives_rotation_and_restarts() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = &tmp.path().join("files");
    std::fs::create_dir(dir).unwrap();
    import(dir);
    let send = |mut v: Value| {
        v["revision"] = store::read(dir).unwrap()["revision"].clone();
        request(dir, &v)
    };
    send(json!({"op":"setImport","name":"work","source":"DOMAIN-SUFFIX,internal.example"}))
        .unwrap();
    let file = tmp.path().join("no_backup/rulesets/work.rrs");
    assert!(file.is_file());
    send(json!({"op":"planCreate","id":"office","name":"工作"})).unwrap();
    send(json!({"op":"planBind","profile":"m1","id":"office"})).unwrap();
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
            &json!({"op":"match","host":"a.internal.example","revision":restored_db["revision"]})
        )
        .unwrap()["action"],
        "REJECT"
    );
    let mut corrupt: Value = serde_json::from_str(backup["backup"].as_str().unwrap()).unwrap();
    corrupt["routing"]["defaultRuleProfile"] = json!("missing");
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
        &json!({"op":"update","id":"m1"}),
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
    send(json!({"op":"activate","id":"m1"})).unwrap();
    assert_eq!(check(), "REJECT");
    send(json!({"op":"planBind","profile":"m1","id":""})).unwrap();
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
        v["revision"] = store::read(dir).unwrap()["revision"].clone();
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
    import(dir);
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
            "payload",
            "sourceUrl",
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
    assert_eq!(store::active(&db).unwrap()["selected"], "B");
    request(dir, &json!({"op":"delete","id":"m1","revision":2})).unwrap();
    assert!(store::active(&store::read(dir).unwrap()).is_err());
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
    assert_eq!(store::active(&db).unwrap()["selected"], "A");
    assert!(!legacy.exists());
    let path = tmp.path().join("no_backup/rill-mobile-v2.json");
    let v2 = dir.join("rill-mobile-v2.json");
    fs::rename(&path, &v2).unwrap();
    assert_eq!(store::read(&dir).unwrap(), db);
    assert!(!v2.exists());
    request(
        &dir,
        &json!({"op":"delete","id":"m1","revision":db["revision"]}),
    )
    .unwrap();
    assert!(!fs::read_to_string(&path).unwrap().contains("test-marker"));
    assert_eq!(store::read(&dir).unwrap()["profiles"], json!([]));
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
    let session = Session { live, stop, task };
    let home = snapshot(tmp.path(), &db, Some(&session), 0);
    assert_eq!(home["status"]["coreState"], "running");
    assert_eq!(home["status"]["samples"].as_array().unwrap().len(), 24);
    assert_eq!(home["status"]["samples"][0][0], 3);
    assert_eq!(home["status"]["uploadSpeed"], 26);
    assert!(!home.to_string().contains("destination.invalid"));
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
    assert_eq!(db["dns"], dns);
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
async fn offline_refresh_preserves_selection_and_other_profiles() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    import(dir);
    import(dir);
    let q = json!({"op":"update","id":"m1"});
    let mut db = store::read(dir).unwrap();
    let report = profile::report(&RAW.replace("name: B", "name: X/Y")).unwrap();
    assert_eq!(report["names"], json!(["A"]));
    mutate(dir, &mut db, &q, None, Some(report)).unwrap();
    assert_eq!(db["active"], "m2");
    let before = db.clone();
    let missing = profile::report(&RAW.replace("name: A", "name: C")).unwrap();
    assert!(mutate(dir, &mut db, &q, None, Some(missing)).is_err());
    assert_eq!(store::read(dir).unwrap(), before);
    request(dir, &json!({"op":"activate","id":"m1","revision":3})).unwrap();
    let pool = store::pool(dir, &store::read(dir).unwrap(), None).unwrap();
    assert_eq!(pool.node_names(), vec!["A"]);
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
            STOP
        );
    }
    live.up.store(32, Relaxed);
    live.down.store(64, Relaxed);
    live.sample((0, 0), Duration::from_secs(2));
    assert_eq!(live.samples.lock().unwrap()[0], (16, 32));
}

#[test]
fn tailscale_profile_card_switches_and_disables_helper() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    import(dir);

    let db = store::read(dir).unwrap();
    assert!(!store::active_is_tailscale(&db));
    let rev = db["revision"].as_u64().unwrap();

    // Add Tailscale profile card and activate it.
    request(
        dir,
        &json!({"op": "add_tailscale_profile", "revision": rev}),
    )
    .unwrap();
    let db = store::read(dir).unwrap();
    assert!(store::active_is_tailscale(&db));
    assert_eq!(db["profiles"].as_array().unwrap().len(), 2);
    let ts_id = db["active"].as_str().unwrap().to_owned();
    assert_eq!(
        store::active(&db).unwrap()["format"],
        store::TAILSCALE_FORMAT
    );
    assert!(tailscale::load_config(dir).enabled);

    // Calling add_tailscale_profile again reuses the existing card.
    let rev = db["revision"].as_u64().unwrap();
    request(
        dir,
        &json!({"op": "add_tailscale_profile", "revision": rev}),
    )
    .unwrap();
    let db = store::read(dir).unwrap();
    assert_eq!(db["profiles"].as_array().unwrap().len(), 2);
    assert_eq!(db["active"], ts_id);

    // Snapshot reports tailscaleOnly = true.
    let snap = request(dir, &json!({"op": "snapshot", "tab": 0})).unwrap();
    assert_eq!(snap["status"]["tailscaleOnly"], true);
    assert_eq!(snap["status"]["activeProfileId"], ts_id);

    // Verify rule routing with/without Exit Node in Tailscale-only mode.
    let rev = db["revision"].as_u64().unwrap();
    request(dir, &json!({"op": "mode", "mode": "rule", "revision": rev})).unwrap();
    let rev = store::read(dir).unwrap()["revision"].as_u64().unwrap();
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
    let ts_no_exit = tailscale::TailscaleRoute {
        socks_addr: "127.0.0.1:1055".into(),
        accept_routes: true,
        exit_node: false,
        advertised_subnets: vec![],
    };
    // Global/direct must not bypass higher priority tailnet rules.
    for (mode, fallback) in [("global", "GLOBAL"), ("direct", "DIRECT")] {
        let settings = json!({"routing":{"mode":mode,"rules":[]}});
        let plan = store::plan_with_tailscale(dir, &settings, Some(&ts_no_exit), false).unwrap();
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
    let plan_no_exit = store::plan_with_tailscale(dir, &db, Some(&ts_no_exit), true).unwrap();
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

    let ts_with_exit = tailscale::TailscaleRoute {
        exit_node: true,
        ..ts_no_exit
    };
    let plan_with_exit = store::plan_with_tailscale(dir, &db, Some(&ts_with_exit), true).unwrap();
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
    let rev = db["revision"].as_u64().unwrap();
    request(dir, &json!({"op": "activate", "id": "m1", "revision": rev})).unwrap();
    let db = store::read(dir).unwrap();
    assert!(!store::active_is_tailscale(&db));
    assert!(!tailscale::load_config(dir).enabled);
    let snap = request(dir, &json!({"op": "snapshot", "tab": 0})).unwrap();
    assert_eq!(snap["status"]["tailscaleOnly"], false);

    // Re-activating then deleting the Tailscale card cleans up and disables helper.
    let rev = db["revision"].as_u64().unwrap();
    request(
        dir,
        &json!({"op": "activate", "id": ts_id, "revision": rev}),
    )
    .unwrap();
    assert!(tailscale::load_config(dir).enabled);
    let rev = store::read(dir).unwrap()["revision"].as_u64().unwrap();
    request(dir, &json!({"op": "delete", "id": ts_id, "revision": rev})).unwrap();
    let db = store::read(dir).unwrap();
    assert_eq!(db["profiles"].as_array().unwrap().len(), 1);
    assert_eq!(db["active"], "");
    assert!(!tailscale::load_config(dir).enabled);
}
