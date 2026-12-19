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
    let live = Live::new(store::pool(&db, None).unwrap());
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
    let pool = store::pool(&store::read(dir).unwrap(), None).unwrap();
    assert_eq!(pool.node_names(), vec!["A"]);
}

#[tokio::test]
async fn hot_changes_commit_before_switching() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    import(dir);
    let mut db = store::read(dir).unwrap();
    let live = Live::new(store::pool(&db, None).unwrap());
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
