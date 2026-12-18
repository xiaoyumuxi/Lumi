use std::{
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

/// Resident set size of one live process in bytes. Returns 0 when the process
/// does not exist or the platform is unsupported.
pub fn process_rss_bytes(pid: u32) -> u64 {
    if pid == 0 {
        return 0;
    }
    #[cfg(target_os = "linux")]
    {
        let path = format!("/proc/{pid}/statm");
        match std::fs::read_to_string(path) {
            Ok(text) => text
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
                .map_or(0, |pages| pages.saturating_mul(4096)),
            Err(_) => 0,
        }
    }
    #[cfg(target_os = "macos")]
    {
        macos_rss_bytes(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

#[cfg(target_os = "macos")]
fn macos_rss_bytes(pid: u32) -> u64 {
    use std::{
        io::Read,
        process::{Command, Stdio},
    };
    let mut child = match Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return 0,
    };
    let stdout = child.stdout.take();
    let deadline = Instant::now() + Duration::from_millis(1000);
    let exited = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                break None;
            }
        }
    };
    if !exited.is_some_and(|status| status.success()) {
        let _ = child.kill();
        let _ = child.wait();
        return 0;
    }
    let mut text = String::new();
    if let Some(mut out) = stdout {
        let _ = out.by_ref().take(64).read_to_string(&mut text);
    }
    let _ = child.wait();
    text.trim()
        .parse::<u64>()
        .map_or(0, |kib| kib.saturating_mul(1024))
}

/// Sum of the daemon's own RSS and the worker's RSS (when a worker is running).
pub fn total_memory_bytes(worker_pid: u32) -> u64 {
    let own_pid = std::process::id();
    let own = process_rss_bytes(own_pid);
    if worker_pid == 0 || worker_pid == own_pid {
        own
    } else {
        own.saturating_add(process_rss_bytes(worker_pid))
    }
}

static CACHE: OnceLock<Mutex<Option<(Instant, u32, u64)>>> = OnceLock::new();

/// Short two-second cache so frequent status polls do not repeatedly fork ps.
pub fn cached_total_memory_bytes(worker_pid: u32) -> u64 {
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, pid, bytes)) = *guard
        && pid == worker_pid
        && at.elapsed() < Duration::from_secs(2)
    {
        return bytes;
    }
    let bytes = total_memory_bytes(worker_pid);
    *guard = Some((Instant::now(), worker_pid, bytes));
    bytes
}

/// Computes real-time byte rates from monotonically increasing worker
/// counters. A stopped/restarted worker resets the sample so the first reading
/// is zero.
#[derive(Default)]
pub struct SpeedMeter {
    last: Option<(Instant, u64, u64)>,
}

impl SpeedMeter {
    pub fn reset(&mut self) {
        self.last = None;
    }

    pub fn update(&mut self, upload: u64, download: u64) -> (u64, u64) {
        self.update_at(Instant::now(), upload, download)
    }

    /// Sample new counters at an explicit instant. Regressing counters (worker
    /// restart) or a zero interval yield 0 instead of a negative rate.
    pub fn update_at(&mut self, now: Instant, upload: u64, download: u64) -> (u64, u64) {
        let rates = match self.last {
            Some((at, up, down)) if upload >= up && download >= down => {
                let elapsed = now.saturating_duration_since(at).as_secs_f64();
                if elapsed > 0.0 {
                    (
                        ((upload - up) as f64 / elapsed) as u64,
                        ((download - down) as f64 / elapsed) as u64,
                    )
                } else {
                    (0, 0)
                }
            }
            _ => (0, 0),
        };
        self.last = Some((now, upload, download));
        rates
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_live_process_memory() {
        let own = process_rss_bytes(std::process::id());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert!(own > 0, "expected positive RSS, got {own}");
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        assert_eq!(own, 0);
        assert_eq!(process_rss_bytes(0), 0);
        assert_eq!(process_rss_bytes(u32::MAX), 0);
    }

    #[test]
    fn speed_meter_rates_resets_and_never_divides_by_zero() {
        let base = Instant::now();
        let mut meter = SpeedMeter::default();
        // First sample only establishes the baseline.
        assert_eq!(meter.update_at(base, 1024, 2048), (0, 0));
        // Same instant: zero interval reports 0, never NaN/inf.
        assert_eq!(meter.update_at(base, 2048, 4096), (0, 0));
        // Normal growth over one second.
        assert_eq!(
            meter.update_at(base + Duration::from_secs(1), 2048 + 1000, 4096 + 5000),
            (1000, 5000)
        );
        // Half a second later.
        assert_eq!(
            meter.update_at(
                base + Duration::from_millis(1500),
                2048 + 1000 + 500,
                4096 + 5000 + 250
            ),
            (1000, 500)
        );
        // Worker restart: counters regress to zero and rates drop to zero.
        assert_eq!(
            meter.update_at(base + Duration::from_secs(2), 10, 20),
            (0, 0)
        );
        // Growth resumes from the new baseline.
        assert_eq!(
            meter.update_at(base + Duration::from_secs(3), 1010, 2020),
            (1000, 2000)
        );
        // Explicit reset (worker stopped) clears the baseline.
        meter.reset();
        assert_eq!(
            meter.update_at(base + Duration::from_secs(4), 9999, 9999),
            (0, 0)
        );
    }

    #[test]
    fn speed_meter_saturates_large_deltas() {
        let base = Instant::now();
        let mut meter = SpeedMeter::default();
        meter.update_at(base, 0, 0);
        let (up, down) = meter.update_at(base + Duration::from_nanos(1), u64::MAX, u64::MAX);
        assert!(up > 0 && down > 0);
    }

    #[test]
    fn totals_and_caches_without_underflow() {
        let supported = cfg!(any(target_os = "linux", target_os = "macos"));
        let total_zero = total_memory_bytes(0);
        let total_self = total_memory_bytes(std::process::id());
        let total_bad = total_memory_bytes(u32::MAX);
        if supported {
            assert!(total_zero > 0);
            assert!(total_self > 0);
            assert!(total_bad > 0);
        }
        let a = cached_total_memory_bytes(u32::MAX);
        let b = cached_total_memory_bytes(u32::MAX);
        assert_eq!(a, b);
        if supported {
            assert!(a > 0);
        }
    }
}
