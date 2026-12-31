use super::*;
use crate::{model::NodeConfig, tracker::ConnGuard};
use std::cell::Cell;
use tokio::time::timeout;

fn session() -> Arc<Tracker> {
    let tracker = Tracker::new(1);
    tracker.health.state().primary = Some("A".into());
    tracker
}

fn register(tracker: &Arc<Tracker>, path: &str) -> ConnGuard {
    tracker.register(
        0,
        "tcp",
        String::new(),
        "never-probe-me.invalid:443".into(),
        path.into(),
        String::new(),
    )
}

fn fail(tracker: &Arc<Tracker>) {
    for _ in 0..2 {
        register(tracker, "A").failed("拨号", &io::ErrorKind::TimedOut.into());
    }
}

#[tokio::test]
async fn samples_to_cached_warning_and_reset_without_external_traffic() {
    let tracker = session();
    let mut changed = tracker.subscribe_network_health();
    let calls = Cell::new(0);
    let worker = tracker.health.drive(|target| {
        let index = calls.get();
        assert_eq!(target, [Target::Primary, Target::Confirmation][index]);
        calls.set(index + 1);
        std::future::ready((Sample::Success(35), Sample::Timeout))
    });
    tokio::pin!(worker);
    assert!(futures_util::poll!(&mut worker).is_pending());
    assert_eq!(calls.get(), 0);
    fail(&tracker);
    assert!(futures_util::poll!(&mut worker).is_pending());
    assert_eq!(calls.get(), 1);
    assert!(tracker.network_health().is_null());
    tokio::select! {
        _ = &mut worker => panic!("monitor stopped"),
        result = timeout(Duration::from_secs(3), changed.changed()) => result.unwrap().unwrap(),
    }
    assert_eq!(calls.get(), 2);
    assert_eq!(
        tracker.network_health(),
        json!({"state":"vpn_down", "directMs":35, "vpnMs":null})
    );
    assert_eq!(tracker.active_count(), 0);
    tracker.reset_network_health();
    assert!(changed.has_changed().unwrap());
    assert!(tracker.network_health().is_null());
}

#[test]
fn ignore_other_nodes_rejected_cancelled_and_stale_connections() {
    let tracker = session();
    let stale = register(&tracker, "A");
    tracker.reset_network_health();
    stale.failed("拨号", &io::ErrorKind::TimedOut.into());
    for _ in 0..4 {
        register(&tracker, "TAILSCALE").failed("拨号", &io::ErrorKind::TimedOut.into());
        register(&tracker, "A").failed("拨号", &io::ErrorKind::PermissionDenied.into());
        let manual = register(&tracker, "A");
        manual.counters.add_upload(20);
        assert!(tracker.close(manual.id()));
    }
    let first = register(&tracker, "A");
    for _ in 0..4 {
        first.counters.add_download(5);
    }
    let s = tracker.health.state();
    assert_eq!(s.monitor.windows[Path::Vpn as usize].seen, 1);
    assert!(s.monitor.next_probe_at().is_none());
}

#[tokio::test]
async fn half_close_cleanup_is_not_a_timeout_and_dial_failures_count_once() {
    use crate::tracker::CountedStream;
    use tokio::io::AsyncWriteExt;

    let tracker = session();
    for _ in 0..2 {
        let guard = register(&tracker, "A");
        guard.counters.add_upload(10);
        let mut stream = CountedStream::new(tokio::io::sink(), guard.counters.clone());
        stream.shutdown().await.unwrap();
        guard.failed("转发", &io::ErrorKind::TimedOut.into());
    }
    {
        let guard = register(&tracker, "A");
        guard.counters.add_upload(10);
        guard.failed("拨号", &io::ErrorKind::TimedOut.into());
    }
    assert_eq!(tracker.active_count(), 0);
    let state = tracker.health.state();
    let window = &state.monitor.windows[Path::Vpn as usize];
    assert_eq!((window.seen, window.timed_out), (1, 1));
    assert!(state.monitor.next_probe_at().is_none());
}

#[tokio::test]
async fn route_loss_cancels_in_flight_measurements_and_stays_quiet() {
    let tracker = session();
    let held = Arc::new(());
    let worker = tracker.health.drive(|_| {
        let guard = held.clone();
        async move {
            let _guard = guard;
            std::future::pending().await
        }
    });
    tokio::pin!(worker);
    fail(&tracker);
    assert!(futures_util::poll!(&mut worker).is_pending());
    assert_eq!(Arc::strong_count(&held), 2);
    tracker.network_offline();
    assert!(futures_util::poll!(&mut worker).is_pending());
    assert_eq!(Arc::strong_count(&held), 1);
    let mut changes = tracker.subscribe_network_health();
    tracker.network_offline();
    assert!(!changes.has_changed().unwrap());
    assert_eq!(tracker.network_health()["state"], "local_offline");
    tracker.reset_network_health();
    changes.changed().await.unwrap();
    assert!(tracker.network_health().is_null());
}

#[tokio::test]
async fn exit_is_opt_in_and_independent_from_proxy_and_private_subnets() {
    use crate::{flow::FlowManager, router::compile_routing_value, socks::Target as Address};
    for mixed in [false, true] {
        let driver = Arc::new(
            NodeConfig::Direct { module_dir: None }
                .build_in_process()
                .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let via = Arc::new(
            NodeConfig::Socks5 {
                server: listener.local_addr().unwrap().to_string().parse().unwrap(),
            }
            .build()
            .unwrap(),
        );
        let pool = if mixed {
            let pool = OutboundPool::new("A".into(), "VLESS", false, driver.clone());
            pool.add_node("TAILSCALE".into(), via.clone(), "Tailscale", true)
                .unwrap();
            pool
        } else {
            OutboundPool::new("TAILSCALE".into(), "Tailscale", true, via.clone())
        };
        let tracker = Tracker::new(1);
        let router = pool.router();
        let worker = tracker.monitor_network(&pool, Some(driver.clone()));
        tokio::pin!(worker);
        assert!(futures_util::poll!(&mut worker).is_pending());
        assert!(tracker.observe_outbound("TAILSCALE").is_none());
        let route = json!({"mode":"rule", "exitRuleStart":1, "rules":[
            {"type":"IP-CIDR", "payload":"100.64.0.0/10", "target":"TAILSCALE"},
            {"type":"MATCH", "target":if mixed {"TAILSCALE"} else {"GLOBAL"}}
        ]});
        let plan = compile_routing_value(&route, RoutingMode::Rule, true).unwrap();
        router.replace_plan(plan.clone());
        assert!(futures_util::poll!(&mut worker).is_pending());
        assert_eq!(tracker.observe_outbound("A").is_some(), mixed);
        let flows = FlowManager::new(router.clone(), pool.clone(), Some(driver), tracker.clone());
        // Close only the local SOCKS greeting. No target address leaves this process.
        for (target, seen) in [("100.64.0.1:443", 0), ("public.invalid:443", 1)] {
            let addr = Address::from_address(target).unwrap();
            let (result, ()) = tokio::join!(flows.open_tcp(0, String::new(), &addr), async {
                drop(listener.accept().await.unwrap());
            });
            assert!(result.is_err());
            assert_eq!(tracker.exit_health.state().monitor.windows[1].seen, seen);
        }
        let (sample, ()) = tokio::join!(health_probe(via, Target::Primary), async {
            drop(listener.accept().await.unwrap());
        });
        assert_eq!(sample, Sample::HelperFailed);
        let stale = register(&tracker, "TAILSCALE");
        for _ in 0..2 {
            register(&tracker, "TAILSCALE").failed("拨号", &io::ErrorKind::TimedOut.into());
        }
        assert!(tracker.health.state().monitor.next_probe_at().is_none());
        assert!(
            tracker
                .exit_health
                .state()
                .monitor
                .next_probe_at()
                .is_some()
        );
        let check = tracker
            .exit_health
            .drive(|_| std::future::ready((Sample::Success(35), Sample::Timeout)));
        tokio::pin!(check);
        let mut changes = tracker.subscribe_network_health();
        tokio::select! {
            _ = &mut check => panic!("monitor stopped"),
            res = timeout(Duration::from_secs(3), changes.changed()) => res.unwrap().unwrap(),
        }
        assert_eq!(tracker.network_health()["state"], "exit_down");
        router.replace_plan(plan);
        assert!(futures_util::poll!(&mut worker).is_pending());
        stale.failed("拨号", &io::ErrorKind::TimedOut.into());
        assert_eq!(tracker.exit_health.state().monitor.windows[1].seen, 0);
        assert!(tracker.network_health().is_null());
    }
}

#[tokio::test]
async fn node_switch_invalidates_old_connections_and_direct_mode_disables_probes() {
    let driver = Arc::new(
        NodeConfig::Direct { module_dir: None }
            .build_in_process()
            .unwrap(),
    );
    let pool = OutboundPool::new("A".into(), "VLESS", false, driver.clone());
    pool.add_node("B".into(), driver.clone(), "VLESS", false)
        .unwrap();
    let tracker = Tracker::new(1);
    let worker = tracker.monitor_network(&pool, Some(driver));
    tokio::pin!(worker);
    assert!(futures_util::poll!(&mut worker).is_pending());
    let a = register(&tracker, "A");
    let b = register(&tracker, "A");
    pool.select("GLOBAL", "B").unwrap();
    assert!(futures_util::poll!(&mut worker).is_pending());
    for conn in [a, b] {
        conn.failed("拨号", &io::ErrorKind::TimedOut.into());
    }
    assert!(tracker.health.state().monitor.next_probe_at().is_none());
    assert!(tracker.health.begin("B").is_some());
    pool.router().set_mode(RoutingMode::Direct);
    assert!(futures_util::poll!(&mut worker).is_pending());
    assert!(tracker.health.begin("B").is_none());
    assert!(tracker.network_health().is_null());
}
