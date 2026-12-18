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
    file.try_lock()
        .map_err(|e| io::Error::other(format!("Cannot lock Lumi instance: {e}")))?;
    for sig in [libc::SIGINT, libc::SIGTERM] {
        if unsafe { libc::signal(sig, stop as *const () as libc::sighandler_t) } == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(Some(file))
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
