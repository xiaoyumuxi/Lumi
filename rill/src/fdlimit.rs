//! Process file-descriptor limit and accept-error classification.
//!
//! macOS hands GUI-launched processes a soft `RLIMIT_NOFILE` of 256. A proxy
//! holds two descriptors per relayed connection, so a modest burst exhausts
//! that and `accept` starts failing with `EMFILE`. Raise the soft limit at
//! startup (children inherit it) and treat descriptor exhaustion as transient.

use std::io;
use std::time::Duration;

/// Soft limit we aim for; enough for `--max-connections 4096` relays plus
/// DNS, pools and control sockets.
#[cfg(unix)]
const TARGET: u64 = 65_536;

/// Raise the soft `RLIMIT_NOFILE` towards [`TARGET`], bounded by the hard
/// limit. Returns the resulting soft limit. Never lowers an existing limit.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // rlim_t is not u64 on every unix target
pub fn raise_fd_limit() -> io::Result<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid, writable rlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let current = lim.rlim_cur as u64;
    let hard = lim.rlim_max as u64;
    let mut want = TARGET.min(hard);
    // macOS additionally caps by kern.maxfilesperproc / OPEN_MAX and reports
    // EINVAL above it, so step down until the kernel accepts a value.
    while want > current {
        let next = libc::rlimit {
            rlim_cur: want as libc::rlim_t,
            rlim_max: lim.rlim_max,
        };
        // SAFETY: `next` is a valid rlimit; only the soft limit changes.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } == 0 {
            return Ok(want);
        }
        want /= 2;
    }
    Ok(current)
}

#[cfg(not(unix))]
pub fn raise_fd_limit() -> io::Result<u64> {
    Ok(0)
}

/// Accept errors that describe a single failed handshake or momentary
/// resource pressure rather than a broken listener. The accept loop should
/// back off for [`ACCEPT_BACKOFF`] and keep serving instead of exiting.
pub fn transient_accept_error(e: &io::Error) -> bool {
    use io::ErrorKind::*;
    if matches!(
        e.kind(),
        ConnectionAborted | ConnectionReset | Interrupted | WouldBlock | TimedOut | OutOfMemory
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = e.raw_os_error() {
        return matches!(
            code,
            libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM | libc::EPROTO | libc::EPERM
        );
    }
    #[cfg(windows)]
    if let Some(code) = e.raw_os_error() {
        // WSAEMFILE, WSAENOBUFS
        return matches!(code, 10024 | 10055);
    }
    false
}

/// Pause after a transient accept error so a descriptor-starved process does
/// not spin; in-flight connections closing will free descriptors meanwhile.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emfile_is_transient() {
        #[cfg(unix)]
        assert!(transient_accept_error(&io::Error::from_raw_os_error(
            libc::EMFILE
        )));
        assert!(transient_accept_error(&io::Error::from(
            io::ErrorKind::ConnectionAborted
        )));
        assert!(!transient_accept_error(&io::Error::from(
            io::ErrorKind::InvalidInput
        )));
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::unnecessary_cast)]
    fn raise_never_lowers() {
        let mut before = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) };
        let after = raise_fd_limit().unwrap();
        assert!(after >= before.rlim_cur as u64);
    }
}
