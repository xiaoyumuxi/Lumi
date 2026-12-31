//! Event-driven network diagnosis. One owner per (underlying network, selected
//! outbound). Times are monotonic milliseconds from the same clock.
//!
//! Feed completed connections to [`Monitor::observe`]. Only when a probe is
//! due, measure the **same dedicated endpoint** over direct and selected VPN
//! paths concurrently and return both outcomes to [`Monitor::complete`]. Never
//! replay a user's destination. A second endpoint must corroborate a fault.
//! This module owns no sockets, timers, tasks, locks or dynamically sized state.

pub(crate) mod runtime;
#[cfg(test)]
mod tests;

const WINDOW_MS: u64 = 15_000;
const CONFIRM_MS: u64 = 1_000;
/// Complete a pair before this deadline, including any DNS and dial time.
pub const PROBE_LIMIT_MS: u64 = 8_000;
const QUIET_MS: u64 = 20_000;
const IDLE_MS: u64 = 30_000;
const RESULT_TTL_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    Direct,
    Vpn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sample {
    /// Milliseconds to a valid response, measured the same way on both paths.
    Success(u32),
    Timeout,
    /// Transport failure, not an HTTP status, rule rejection or cancellation.
    Failed,
    /// The local loopback helper failed before any remote CONNECT request.
    HelperFailed,
    /// Missing measurement, blocked by policy, cancelled or invalid target.
    Unavailable,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Diagnosis {
    /// No fresh consensus. Do not display an alert.
    #[default]
    Unmeasured,
    Healthy,
    LocalSlow,
    /// Reserved for a confirmed loss of the underlying network route.
    LocalOffline,
    VpnSlow,
    VpnDown,
    ForwardingError,
    /// Repeated connectivity problems, but not enough evidence to assign blame.
    Uncertain,
}

/// Use independent, pre-approved endpoints accessible on both paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Primary,
    Confirmation,
}

/// Single-use ticket scoped to the issuing monitor. Return results only to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    sequence: u64,
    target: Target,
}

impl Probe {
    pub fn target(self) -> Target {
        self.target
    }
}

/// One bit per connection, newest in the low bit. Dropping the oldest sample
/// is implicit in the shifts. Never retain addresses or per-flow objects.
#[derive(Default)]
struct Window {
    expires: u64,
    previous_ms: u16,
    seen: u8,
    failed: u8,
    timed_out: u8,
    slow: u8,
    jitter: u8,
}

impl Window {
    fn push(&mut self, now: u64, sample: Sample) -> bool {
        if now >= self.expires {
            *self = Self {
                expires: now.saturating_add(WINDOW_MS),
                ..Self::default()
            };
        }
        let latency = match sample {
            Sample::Success(ms) => Some(ms.min(u16::MAX as u32) as u16),
            Sample::Failed | Sample::HelperFailed | Sample::Timeout => None,
            Sample::Unavailable => return false,
        };
        let jump = self.seen != 0
            && self.failed & 1 == 0
            && latency.is_some_and(|ms| self.previous_ms.abs_diff(ms) >= 400);
        self.previous_ms = latency.unwrap_or_default();
        self.seen = (self.seen << 1) | 1;
        self.failed = (self.failed << 1) | u8::from(latency.is_none());
        self.timed_out = (self.timed_out << 1) | u8::from(sample == Sample::Timeout);
        self.slow = (self.slow << 1) | u8::from(latency.is_some_and(|ms| ms >= 1_000));
        self.jitter = (self.jitter << 1) | u8::from(jump);

        // Trigger a comparison, never a user-visible diagnosis, on these hints.
        let bad = self.failed | self.slow;
        self.timed_out & 3 == 3
            || bad & 7 == 7
            || (bad.count_ones() >= 3 && bad.count_ones() * 2 >= self.seen.count_ones())
            || self.jitter.count_ones() >= 3
    }
}

fn compare(direct: Sample, vpn: Sample) -> Diagnosis {
    use Diagnosis::*;
    use Sample::*;
    match (direct, vpn) {
        (_, HelperFailed) => ForwardingError,
        (Unavailable, _) | (_, Unavailable) => Unmeasured,
        (Success(d), Timeout | Failed) if d <= 300 => VpnDown,
        (Success(d), Success(v)) if d <= 300 && v >= 600 && v >= d * 3 => VpnSlow,
        (Success(d), Success(600..) | Timeout | Failed) if d >= 600 => LocalSlow,
        (Success(d), Success(v)) if d <= 300 && v < 600 => Healthy,
        // Both failing can also mean a captive portal, DNS trouble, or a
        // blocked probe. A slow direct probe with a fast VPN is not proof either.
        _ => Uncertain,
    }
}

fn consensus(a: Diagnosis, b: Diagnosis) -> Diagnosis {
    use Diagnosis::*;
    match (a, b) {
        (a, b) if a == b => a,
        (VpnSlow, VpnDown) | (VpnDown, VpnSlow) => VpnSlow,
        (Unmeasured | Healthy, _) | (_, Unmeasured | Healthy) => Unmeasured,
        _ => Uncertain,
    }
}

#[derive(Default)]
enum Schedule {
    #[default]
    Idle,
    Cooldown(u64),
    Due(u64),
    Running {
        started: u64,
    },
}

/// Constant space and constant work per event. No periodic polling is needed:
/// arm at most one wakeup from `next_probe_at` after each state change.
#[derive(Default)]
pub struct Monitor {
    windows: [Window; 2],
    schedule: Schedule,
    first: Option<Diagnosis>,
    sequence: u64,
    last_activity: u64,
    expires: u64,
    result: Diagnosis,
    retries: u8,
}

impl Monitor {
    /// Changing network, routing policy or selected node invalidates all evidence
    /// and any outstanding ticket. Do not reset the ticket counter.
    pub fn reset(&mut self) {
        *self = Self {
            sequence: self.sequence,
            ..Self::default()
        };
    }

    /// Only for a definite OS route loss. Call `reset` when connectivity returns.
    pub fn offline(&mut self) {
        self.reset();
        self.result = Diagnosis::LocalOffline;
    }

    pub fn diagnosis(&self, now: u64) -> Diagnosis {
        if self.result == Diagnosis::LocalOffline || now < self.expires {
            self.result
        } else {
            Diagnosis::Unmeasured
        }
    }

    /// Only feed actual traffic on the relevant path, never diagnostic probes.
    pub fn observe(&mut self, now: u64, path: Path, sample: Sample) {
        if self.result == Diagnosis::LocalOffline || sample == Sample::Unavailable {
            return;
        }
        if now.saturating_sub(self.last_activity) >= IDLE_MS {
            self.reset();
        }
        self.last_activity = now;
        match self.schedule {
            Schedule::Cooldown(until) if now >= until => self.schedule = Schedule::Idle,
            Schedule::Running { started } if now.saturating_sub(started) >= PROBE_LIMIT_MS => {
                self.finish(now, Diagnosis::Unmeasured);
            }
            _ => (),
        }
        if self.windows[path as usize].push(now, sample) && matches!(self.schedule, Schedule::Idle)
        {
            self.schedule = Schedule::Due(now);
        }
    }

    /// Absolute monotonic deadline, or `None` when idle or awaiting a result.
    pub fn next_probe_at(&self) -> Option<u64> {
        match self.schedule {
            Schedule::Due(at) => Some(at),
            _ => None,
        }
    }

    /// Reserve one pair of measurements. A caller must bound its I/O time and
    /// complete cancellations with `Unavailable`, not synthetic timeouts.
    pub fn take_probe(&mut self, now: u64) -> Option<Probe> {
        let at = self.next_probe_at()?;
        if now < at {
            return None;
        }
        if now.saturating_sub(self.last_activity) >= IDLE_MS || now.saturating_sub(at) >= WINDOW_MS
        {
            self.first = None;
            self.schedule = Schedule::Idle;
            return None;
        }
        self.sequence = self.sequence.wrapping_add(1);
        self.schedule = Schedule::Running { started: now };
        Some(Probe {
            sequence: self.sequence,
            target: if self.first.is_none() {
                Target::Primary
            } else {
                Target::Confirmation
            },
        })
    }

    /// Returns false for expired, repeated or pre-reset results.
    pub fn complete(&mut self, now: u64, probe: Probe, direct: Sample, vpn: Sample) -> bool {
        let Schedule::Running { started } = self.schedule else {
            return false;
        };
        if probe.sequence != self.sequence || now < started {
            return false;
        }
        if now - started >= PROBE_LIMIT_MS {
            self.finish(now, Diagnosis::Unmeasured);
            return false;
        }
        let verdict = compare(direct, vpn);
        if let Some(first) = self.first {
            self.finish(now, consensus(first, verdict));
        } else if verdict == Diagnosis::Unmeasured {
            self.finish(now, verdict);
        } else {
            self.first = Some(verdict);
            self.schedule = Schedule::Due(now.saturating_add(CONFIRM_MS));
        }
        true
    }

    fn finish(&mut self, now: u64, verdict: Diagnosis) {
        self.first = None;
        self.windows = Default::default();
        self.result = verdict;
        self.expires = now.saturating_add(RESULT_TTL_MS);
        if matches!(verdict, Diagnosis::Healthy | Diagnosis::Unmeasured) {
            self.retries = 0;
            self.schedule = Schedule::Cooldown(now.saturating_add(QUIET_MS));
        } else {
            // Recheck for recovery, backing off on persistent faults. The idle
            // guard also stops retries when there is no more user traffic.
            let delay = 5_000 << self.retries;
            self.retries = (self.retries + 1).min(2);
            self.schedule = Schedule::Due(now.saturating_add(delay));
        }
    }
}
