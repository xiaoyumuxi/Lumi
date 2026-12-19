use std::{
    env,
    fs::{File, Metadata},
    io,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::Ordering,
};

pub const UI: &str = "Lumi-ui";

pub fn base() -> io::Result<PathBuf> {
    Ok(
        PathBuf::from(env::var_os("HOME").ok_or_else(|| io::Error::other("Missing HOME"))?)
            .join("Library/Application Support"),
    )
}

pub fn check_dir(meta: &Metadata) -> io::Result<()> {
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "Lumi-Rill must be a private directory (0700)",
        ));
    }
    Ok(())
}

extern "C" fn stop(_: libc::c_int) {
    super::STOP.store(true, Ordering::Relaxed);
}

pub fn acquire(data: &Path) -> io::Result<Option<File>> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(data.join("launcher.lock"))?;
    // NSH opens a new .app after the UI exits, not after its launcher
    // finishes the daemon's 15 s graceful shutdown. Never bypass the lock.
    wait_for_lock(&file, std::time::Duration::from_secs(20))?;
    for sig in [libc::SIGINT, libc::SIGTERM] {
        if unsafe { libc::signal(sig, stop as *const () as libc::sighandler_t) } == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(Some(file))
}

fn wait_for_lock(file: &File, timeout: std::time::Duration) -> io::Result<()> {
    use std::{fs::TryLockError, time::Instant};
    let deadline = Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::Error(err)) => return Err(err),
            Err(TryLockError::WouldBlock) => {}
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Lumi is already running",
            ));
        }
        std::thread::sleep(super::POLL.min(remaining));
    }
}

pub fn configure(cmd: &mut Command) {
    cmd.process_group(0);
}
pub fn terminate(pid: u32) {
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
}
pub fn cleanup(pid: u32) {
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
}
pub fn report(message: &str) {
    eprintln!("{message}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn handoff_waits_for_release_and_stays_exclusive() {
        let path = env::temp_dir().join(format!("lumi-lock-{}", std::process::id()));
        let owner = File::create_new(&path).unwrap();
        let successor = File::open(&path).unwrap();
        let other = File::open(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        owner.try_lock().unwrap();
        let start = Instant::now();
        let timeout = Duration::from_millis(40);
        assert_eq!(
            wait_for_lock(&successor, timeout).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(start.elapsed() >= timeout && start.elapsed() < Duration::from_secs(2));
        let shutdown = std::thread::spawn(move || {
            std::thread::sleep(timeout);
            drop(owner);
        });
        wait_for_lock(&successor, Duration::from_secs(2)).unwrap();
        shutdown.join().unwrap();
        assert!(matches!(
            other.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(successor);
        other.try_lock().unwrap();
    }
}
