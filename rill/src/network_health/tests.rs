use super::{Diagnosis::*, Path::*, Sample::*, *};

fn suspect(m: &mut Monitor, now: u64) -> Probe {
    m.observe(now, Vpn, Timeout);
    m.observe(now, Vpn, Timeout);
    let p = m.take_probe(now).unwrap();
    assert_eq!(p.target(), Target::Primary);
    p
}

fn pair(m: &mut Monitor, start: u64, p: Probe, a: (Sample, Sample), b: (Sample, Sample)) -> u64 {
    assert!(m.complete(start, p, a.0, a.1));
    let due = start + CONFIRM_MS;
    assert_eq!(m.next_probe_at(), Some(due));
    assert!(m.take_probe(due - 1).is_none());
    let second = m.take_probe(due).unwrap();
    assert_eq!(second.target(), Target::Confirmation);
    assert!(!m.complete(due, p, a.0, a.1));
    assert!(m.complete(due, second, b.0, b.1));
    assert!(!m.complete(due, second, b.0, b.1));
    due
}

#[test]
fn passive_samples_are_bounded_separate_and_not_a_diagnosis() {
    let mut m = Monitor::default();
    assert!(size_of::<Monitor>() <= 96);
    assert!(!std::mem::needs_drop::<Monitor>());
    for i in 0..100_000 {
        m.observe(i, Direct, Success(30));
        m.observe(i, Vpn, Success(220));
    }
    m.observe(100_000, Direct, Timeout);
    m.observe(100_001, Vpn, Timeout);
    m.observe(100_002, Vpn, Unavailable);
    assert_eq!(m.next_probe_at(), None);
    m.observe(100_003, Vpn, Timeout);
    assert_eq!(m.next_probe_at(), Some(100_003));
    assert_eq!(m.diagnosis(100_003), Unmeasured);
    let p = m.take_probe(100_003).unwrap();
    assert_eq!(m.take_probe(100_003), None);
    assert!(m.complete(100_004, p, Success(30), Timeout));
    assert_eq!(m.diagnosis(100_004), Unmeasured);
}

#[test]
fn loss_slow_dials_and_repeated_jitter_trigger_comparison() {
    for samples in [
        [Failed, Success(40), Failed, Success(50), Failed],
        [
            Success(1_200),
            Success(1_400),
            Success(1_500),
            Success(200),
            Success(190),
        ],
        [
            Success(100),
            Success(590),
            Success(140),
            Success(660),
            Success(200),
        ],
    ] {
        let mut m = Monitor::default();
        for s in samples {
            m.observe(0, Direct, s);
        }
        assert_eq!(m.next_probe_at(), Some(0));
    }
}

#[test]
fn outliers_cannot_accumulate_over_time_or_across_gaps() {
    let mut m = Monitor::default();
    m.observe(0, Vpn, Timeout);
    m.observe(WINDOW_MS, Vpn, Timeout);
    for i in 1..100 {
        m.observe(
            WINDOW_MS + i,
            Vpn,
            if i % 12 == 0 {
                Success(u32::MAX)
            } else {
                Success(50)
            },
        );
    }
    assert_eq!(m.next_probe_at(), None);
}

#[test]
fn corroborated_verdicts_use_both_paths() {
    for (direct, vpn, expected) in [
        (Success(25), Success(150), Healthy),
        (Success(35), HelperFailed, ForwardingError),
        (Success(35), Timeout, VpnDown),
        (Success(300), Failed, VpnDown),
        (Success(90), Success(950), VpnSlow),
        (Success(270), Success(620), Uncertain),
        (Success(1_100), Success(1_350), LocalSlow),
        (Success(1_300), Timeout, LocalSlow),
        (Timeout, Timeout, Uncertain),
        (Failed, Success(80), Uncertain),
        (Success(800), Success(90), Uncertain),
        (Success(u32::MAX), Success(u32::MAX), LocalSlow),
    ] {
        let mut m = Monitor::default();
        let p = suspect(&mut m, 0);
        let now = pair(&mut m, 0, p, (direct, vpn), (direct, vpn));
        assert_eq!(m.diagnosis(now), expected, "{direct:?} {vpn:?}");
        assert_eq!(m.diagnosis(now + RESULT_TTL_MS), Unmeasured);
    }
}

#[test]
fn a_single_bad_endpoint_or_missing_control_is_not_a_line_fault() {
    for (second, expected) in [
        ((Success(25), Success(80)), Unmeasured),
        ((Success(35), Unavailable), Unmeasured),
        ((Success(900), Success(960)), Uncertain),
        ((Success(40), Success(970)), VpnSlow),
    ] {
        let mut m = Monitor::default();
        let p = suspect(&mut m, 0);
        let end = pair(&mut m, 0, p, (Success(20), Timeout), second);
        assert_eq!(m.diagnosis(end), expected);
    }
    let mut m = Monitor::default();
    let p = suspect(&mut m, 0);
    assert!(m.complete(10, p, Unavailable, Failed));
    assert_eq!(m.next_probe_at(), None);
    assert_eq!(m.diagnosis(10), Unmeasured);
}

#[test]
fn change_of_network_or_node_rejects_in_flight_results() {
    let mut m = Monitor::default();
    let old = suspect(&mut m, 0);
    m.reset();
    let new = suspect(&mut m, 1);
    assert!(!m.complete(2, old, Success(20), Timeout));
    assert!(m.complete(2, new, Success(20), Timeout));
    m.offline();
    m.observe(50_000, Vpn, Failed);
    assert_eq!(m.diagnosis(100_000), LocalOffline);
    assert_eq!(m.next_probe_at(), None);
    m.reset();
    assert_eq!(m.diagnosis(100_001), Unmeasured);
}

#[test]
fn expired_or_abandoned_requests_cannot_leave_a_busy_monitor() {
    for abandoned in [true, false] {
        let mut m = Monitor::default();
        let old = suspect(&mut m, 0);
        if abandoned {
            m.observe(PROBE_LIMIT_MS, Vpn, Success(100));
        }
        assert!(!m.complete(PROBE_LIMIT_MS, old, Success(30), Timeout));
        assert_eq!(m.next_probe_at(), None);
        let later = PROBE_LIMIT_MS + QUIET_MS;
        let new = suspect(&mut m, later);
        assert_ne!(old, new);
    }
}

#[test]
fn idle_stops_rechecks_and_stale_confirmations_are_discarded() {
    let mut m = Monitor::default();
    let p = suspect(&mut m, 0);
    assert!(m.complete(0, p, Success(25), Timeout));
    assert_eq!(m.take_probe(CONFIRM_MS + WINDOW_MS), None);
    assert_eq!(m.next_probe_at(), None);
    let p = suspect(&mut m, IDLE_MS);
    let fault = (Success(50), Timeout);
    pair(&mut m, IDLE_MS, p, fault, fault);
    assert_eq!(m.take_probe(2 * IDLE_MS), None);
    assert_eq!(m.next_probe_at(), None);
}

#[test]
fn persistent_failures_back_off_then_confirm_recovery() {
    let mut m = Monitor::default();
    let mut now = 0;
    let mut primary = suspect(&mut m, now);
    let fault = (Success(45), Timeout);
    for delay in [5_000, 10_000, 20_000, 20_000] {
        let end = pair(&mut m, now, primary, fault, fault);
        now = end + delay;
        assert_eq!(m.next_probe_at(), Some(now));
        m.observe(now - 1, Vpn, Timeout);
        assert!(m.take_probe(now - 1).is_none());
        assert_eq!(m.diagnosis(now), VpnDown);
        primary = m.take_probe(now).unwrap();
    }
    let ok = (Success(50), Success(140));
    let end = pair(&mut m, now, primary, ok, ok);
    assert_eq!(m.diagnosis(end), Healthy);
    for i in 1..QUIET_MS {
        m.observe(end + i, Vpn, Timeout);
    }
    assert_eq!(m.next_probe_at(), None);
    m.observe(end + QUIET_MS, Vpn, Timeout);
    assert_eq!(m.next_probe_at(), Some(end + QUIET_MS));
}

#[test]
#[ignore = "manual release microbenchmark; no timing threshold in CI"]
fn passive_cost() {
    use std::{hint::black_box, time::Instant};
    let mut m = Monitor::default();
    let start = Instant::now();
    const N: u64 = 10_000_000;
    for i in 0..N {
        let path = if i % 2 == 0 { Direct } else { Vpn };
        let sample = if i % 101 == 0 {
            Failed
        } else {
            Success(30 + (i % 100) as u32)
        };
        black_box(&mut m).observe(i, path, black_box(sample));
    }
    let ns = start.elapsed().as_nanos() as f64 / N as f64;
    assert!(m.next_probe_at().is_none());
    println!(
        "{} bytes/monitor, {N} observations, {ns:.2} ns/event",
        size_of::<Monitor>()
    );
}
