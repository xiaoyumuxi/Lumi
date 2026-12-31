//! Session-owned adapter for the pure monitor. No timer runs on a healthy idle
//! session; only passive evidence, a route change or a pending deadline wakes it.
use super::{Diagnosis, Monitor, Path, Sample, Target};

#[cfg(test)]
mod tests;
use crate::{
    outbound::Outbound,
    pool::{OutboundPool, health_probe},
    router::RoutingMode,
    tracker::Tracker,
};
use serde_json::{Value, json};
use std::{
    io,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Notify, watch},
    time::Instant,
};

#[derive(Default)]
struct State {
    monitor: Monitor,
    primary: Option<String>,
    generation: u64,
    latencies: (Option<u32>, Option<u32>),
    published: Diagnosis,
}

pub(crate) struct Health {
    origin: Instant,
    state: Mutex<State>,
    wake: Notify,
    changed: watch::Sender<()>,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            state: Mutex::default(),
            wake: Notify::new(),
            changed: watch::Sender::new(()),
        }
    }
}

impl Health {
    pub(crate) fn sibling(&self) -> Self {
        Self {
            changed: self.changed.clone(),
            ..Self::default()
        }
    }

    fn configure(&self, primary: Option<String>) {
        let mut s = self.state();
        s.primary = primary;
        s.generation = s.generation.wrapping_add(1);
        if s.published != Diagnosis::LocalOffline {
            s.monitor.reset();
        }
        s.latencies = (None, None);
        self.publish(&mut s);
    }

    fn snapshot(&self) -> (Diagnosis, (Option<u32>, Option<u32>)) {
        let s = self.state();
        (s.monitor.diagnosis(self.now()), s.latencies)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }

    fn publish(&self, state: &mut State) {
        let next = state.monitor.diagnosis(self.now());
        if state.published != next {
            state.published = next;
            self.changed.send_replace(());
        }
    }

    fn reset(&self, offline: bool) {
        let mut s = self.state();
        s.generation = s.generation.wrapping_add(1);
        s.latencies = (None, None);
        if offline {
            s.monitor.offline()
        } else {
            s.monitor.reset()
        }
        self.publish(&mut s);
        self.wake.notify_one();
    }

    pub(crate) fn begin(self: &Arc<Self>, outbound: &str) -> Option<Observation> {
        // Passive hints can be skipped on contention. Never queue a connection
        // behind a UI status read, nor mix subnet/backup traffic with GLOBAL.
        let state = self.state.try_lock().ok()?;
        let primary = state.primary.as_deref()?;
        let path = if outbound == "DIRECT" {
            Path::Direct
        } else if outbound == primary {
            Path::Vpn
        } else {
            return None;
        };
        Some(Observation {
            health: self.clone(),
            generation: state.generation,
            started: self.now(),
            path,
            done: AtomicBool::new(false),
        })
    }
}

/// One sample per TCP connection, even if a relay produces many frames.
pub(crate) struct Observation {
    health: Arc<Health>,
    generation: u64,
    started: u64,
    path: Path,
    done: AtomicBool,
}

impl Observation {
    fn record(&self, sample: Sample) {
        if self.done.swap(true, Ordering::Relaxed) {
            return;
        }
        let Ok(mut s) = self.health.state.try_lock() else {
            return;
        };
        if self.generation != s.generation {
            return;
        }
        let old = s.monitor.next_probe_at();
        let now = self.health.now();
        s.monitor.observe(now, self.path, sample);
        if s.monitor.next_probe_at() != old || s.monitor.diagnosis(now) != s.published {
            self.health.wake.notify_one();
        }
    }

    pub(crate) fn response(&self) {
        let ms = self.health.now().saturating_sub(self.started);
        self.record(Sample::Success(ms.min(u32::MAX as u64) as u32));
    }

    pub(crate) fn cancel(&self) {
        self.done.store(true, Ordering::Relaxed);
    }

    pub(crate) fn failed(&self, error: &io::Error) {
        match error.kind() {
            io::ErrorKind::PermissionDenied
            | io::ErrorKind::Unsupported
            | io::ErrorKind::Interrupted
            | io::ErrorKind::InvalidInput => self.cancel(),
            io::ErrorKind::TimedOut => self.record(Sample::Timeout),
            _ => self.record(Sample::Failed),
        }
    }

    pub(crate) fn unanswered(&self, sent: bool) {
        // Outer timeouts can drop the dial future without yielding an error.
        if self.health.now().saturating_sub(self.started) >= 3_000 {
            self.record(Sample::Timeout);
        } else if sent {
            self.record(Sample::Failed);
        }
    }
}

impl Tracker {
    pub fn subscribe_network_health(&self) -> watch::Receiver<()> {
        self.health.changed.subscribe()
    }

    pub fn reset_network_health(&self) {
        self.health.reset(false);
        self.exit_health.reset(false);
    }

    pub fn network_offline(&self) {
        self.health.reset(true);
        self.exit_health.reset(true);
    }

    pub(crate) fn observe_outbound(&self, name: &str) -> Option<Observation> {
        // DIRECT hints go to one monitor only, never double-probe a mixed session.
        if name == "TAILSCALE" {
            self.exit_health
                .begin(name)
                .or_else(|| self.health.begin(name))
        } else if name == "DIRECT" {
            self.health
                .begin(name)
                .or_else(|| self.exit_health.begin(name))
        } else {
            self.health.begin(name)
        }
    }

    /// Only an allow-listed snapshot crosses the API boundary.
    pub fn network_health(&self) -> Value {
        let main = self.health.snapshot();
        let exit = self.exit_health.snapshot();
        let severity = |d| match d {
            Diagnosis::LocalOffline => 6,
            Diagnosis::ForwardingError => 5,
            Diagnosis::VpnDown | Diagnosis::LocalSlow => 4,
            Diagnosis::VpnSlow => 3,
            Diagnosis::Uncertain => 2,
            Diagnosis::Healthy => 1,
            Diagnosis::Unmeasured => 0,
        };
        let via_exit = severity(exit.0) > severity(main.0);
        let (diagnosis, (direct, vpn)) = if via_exit { exit } else { main };
        let state = match diagnosis {
            Diagnosis::ForwardingError => "forwarding_error",
            Diagnosis::VpnDown if via_exit => "exit_down",
            Diagnosis::VpnSlow if via_exit => "exit_slow",
            Diagnosis::Healthy if via_exit => "exit_healthy",
            Diagnosis::Uncertain if via_exit => "exit_unknown",
            Diagnosis::Unmeasured => return Value::Null,
            Diagnosis::Healthy => "healthy",
            Diagnosis::VpnDown => "vpn_down",
            Diagnosis::VpnSlow => "vpn_slow",
            Diagnosis::LocalSlow => "local_slow",
            Diagnosis::LocalOffline => "local_offline",
            Diagnosis::Uncertain => "unknown",
        };
        json!({"state":state, "directMs":direct, "vpnMs":vpn})
    }

    /// Failover attempts precede registration with the tracker. Only the
    /// primary failure is relevant; successful connections report a first byte.
    pub fn primary_dial_failed(&self, primary: &str, error: &io::Error) {
        if let Some(observation) = self.observe_outbound(primary) {
            observation.failed(error);
        }
    }

    /// Polled by the session itself, not a detached task. Dropping this future
    /// also cancels both probes, including their framing relays.
    pub async fn monitor_network(&self, pool: &OutboundPool, direct: Option<Arc<Outbound>>) {
        let Some(direct) = direct else {
            return std::future::pending().await;
        };
        let router = pool.router();
        let mut plans = router.subscribe();
        let mut selections = pool.subscribe_selection();
        loop {
            let plan = plans.borrow_and_update().clone();
            selections.borrow_and_update();
            let (name, vpn) = pool.active();
            let enabled = plan.mode != RoutingMode::Direct
                && !matches!(pool.primary_protocol(), "Direct" | "Other" | "Tailscale");
            let exit = (plan.mode != RoutingMode::Direct && plan.exit_rule_start.is_some())
                .then(|| pool.tailscale_driver())
                .flatten();
            self.health.configure(enabled.then_some(name));
            self.exit_health
                .configure(exit.as_ref().map(|_| "TAILSCALE".into()));
            tokio::select! {
                biased;
                _ = selections.changed() => (),
                // Changing exits can keep both mode and loopback socket identical.
                _ = plans.changed() => (),
                _ = self.health.compare_paths(&direct, &vpn), if enabled => (),
                _ = async {
                    if let Some(driver) = exit {
                        self.exit_health.compare_paths(&direct, &driver).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => (),
            }
        }
    }
}

impl Health {
    async fn compare_paths(&self, direct: &Arc<Outbound>, via: &Arc<Outbound>) {
        self.drive(|target| async move {
            tokio::join!(
                health_probe(direct.clone(), target),
                health_probe(via.clone(), target)
            )
        })
        .await
    }

    async fn drive<F: Future<Output = (Sample, Sample)>>(&self, measure: impl Fn(Target) -> F) {
        loop {
            let (probe, generation, due) = {
                let mut s = self.state();
                self.publish(&mut s);
                let now = self.now();
                let probe = s.monitor.take_probe(now);
                let expires =
                    (!matches!(s.published, Diagnosis::LocalOffline | Diagnosis::Unmeasured))
                        .then_some(s.monitor.expires);
                let next = s.monitor.next_probe_at().or(expires);
                (
                    probe,
                    s.generation,
                    next.map(|at| Duration::from_millis(at.saturating_sub(now))),
                )
            };
            if let Some(ticket) = probe {
                let pair = measure(ticket.target());
                tokio::pin!(pair);
                let reset = async {
                    while self.state().generation == generation {
                        self.wake.notified().await;
                    }
                };
                let (direct, vpn) = tokio::select! {
                    biased;
                    _ = reset => continue,
                    result = &mut pair => result,
                };
                let mut s = self.state();
                if s.monitor.complete(self.now(), ticket, direct, vpn)
                    && ticket.target() == Target::Confirmation
                {
                    let latency = |sample| match sample {
                        Sample::Success(ms) => Some(ms),
                        _ => None,
                    };
                    s.latencies = (latency(direct), latency(vpn));
                }
                self.publish(&mut s);
            } else if let Some(delay) = due {
                tokio::select! {
                    _ = self.wake.notified() => (),
                    _ = tokio::time::sleep(delay) => (),
                }
            } else {
                self.wake.notified().await;
            }
        }
    }
}
