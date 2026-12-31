#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
#[path = "../../../ui/src/updates/windows_package.rs"]
mod package;
#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(unix, path = "unix.rs")]
mod platform;
#[cfg(windows)]
mod update;
#[cfg(any(windows, test))]
mod windows_package;

use std::{
    env, fs, io,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode},
    sync::atomic::{AtomicBool, Ordering},
    thread::sleep,
    time::{Duration, Instant},
};

const API: &str = "127.0.0.1:9091";
const IPC: &str = "127.0.0.1:9092";
const POLL: Duration = Duration::from_millis(200);
static STOP: AtomicBool = AtomicBool::new(false);

fn data_dir(base: &Path) -> io::Result<PathBuf> {
    if !base.is_absolute() {
        return Err(io::Error::other(
            "Missing absolute user configuration directory",
        ));
    }
    let data = base.join("Lumi-Rill");
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(&data)?;
    platform::check_dir(&fs::symlink_metadata(&data)?)?;
    Ok(data)
}

fn valid_status(bytes: &[u8]) -> bool {
    let Ok(status) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    // A broken worker must not prevent the user opening settings.
    status["supervisor"] == "lumi-rust"
        && status["engine"] == "rill"
        && matches!(
            status["coreState"].as_str(),
            Some("running" | "restarting" | "stopped" | "error")
        )
}

fn ready(agent: &ureq::Agent) -> bool {
    let Ok(mut response) = agent.get(format!("http://{API}/api/v1/status")).call() else {
        return false;
    };
    response.status() == 200
        && response
            .body_mut()
            .with_config()
            .limit(1 << 20)
            .read_to_vec()
            .is_ok_and(|bytes| valid_status(&bytes))
}

struct Daemon(Child);

fn stop(child: &mut Child, graceful: bool) -> io::Result<std::process::ExitStatus> {
    if let Ok(Some(status)) = child.try_wait() {
        return Ok(status);
    }
    if graceful {
        #[cfg(unix)]
        platform::terminate(child.id());
        #[cfg(windows)]
        drop(child.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => sleep(POLL),
                Err(_) => break,
            }
        }
    }
    child.kill()?;
    child.wait()
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = stop(&mut self.0, true);
        platform::cleanup(self.0.id());
    }
}

fn supervise(bin: &Path, data: &Path) -> io::Result<bool> {
    #[cfg(windows)]
    platform::check_package(bin)?;
    // Never adopt or shut down an existing listener.
    for addr in [API, IPC] {
        TcpListener::bind(addr)?;
    }
    let worker = bin.join(format!("rill{}", env::consts::EXE_SUFFIX));
    if !worker.is_file() {
        return Err(io::Error::other("Missing bundled rill worker"));
    }
    let mut cmd = Command::new(bin.join(format!("lumi-core{}", env::consts::EXE_SUFFIX)));
    cmd.args(["daemon", "--listen", API, "--ipc", IPC, "--data-dir"])
        .arg(data)
        .current_dir(data)
        .env_remove("LUMI_RILL_MODULE_DIR")
        .env_remove("LUMI_RILL_NODE")
        .env("LUMI_RILL_BIN", worker);
    platform::configure(&mut cmd);
    let mut daemon = Daemon(cmd.spawn()?);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(1)))
        .build()
        .into();
    let deadline = Instant::now() + Duration::from_secs(25);
    while !STOP.load(Ordering::Relaxed) {
        if let Some(status) = daemon.0.try_wait()? {
            return Err(io::Error::other(format!(
                "lumi-core exited during startup: {status}"
            )));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("lumi-core startup timed out"));
        }
        if ready(&agent) {
            break;
        }
        sleep(POLL);
    }
    if STOP.load(Ordering::Relaxed) {
        return Ok(false);
    }
    if daemon.0.try_wait()?.is_some() {
        return Err(io::Error::other("lumi-core exited before UI launch"));
    }
    let mut runner = Command::new(bin.join(platform::UI));
    #[cfg(windows)]
    let session = tempfile::Builder::new()
        .prefix("lumi-update-")
        .tempdir_in(data)
        .ok();
    #[cfg(windows)]
    {
        runner
            .env_remove("NSH_APP_DIR")
            .env_remove(package::SESSION)
            .env("LUMI_SUPERVISED_UI", "1");
        if let Some(dir) = &session {
            runner.env(package::SESSION, dir.path());
        }
    }
    let mut ui = runner.current_dir(bin).spawn()?;
    let result = monitor(&mut daemon.0, &mut ui);
    let ui_status = stop(&mut ui, cfg!(unix));
    #[cfg(unix)]
    let _ = ui_status;
    #[cfg(windows)]
    {
        let status = stop(&mut daemon.0, true)?;
        if result.is_ok() && !status.success() && status.code() != Some(42) {
            return Err(io::Error::other(format!(
                "lumi-core shutdown failed ({status}); check system proxy settings"
            )));
        }
        if result.is_ok()
            && status.success()
            && ui_status?.success()
            && let Some(dir) = &session
        {
            return update::install(bin, dir.path()).map_err(|err| {
                io::Error::other(format!("Lumi 更新失败，请重新打开应用并重试：{err}"))
            });
        }
    }
    result.map(|_| false)
}

fn monitor(daemon: &mut Child, ui: &mut Child) -> io::Result<()> {
    while !STOP.load(Ordering::Relaxed) {
        if let Some(status) = daemon.try_wait()? {
            if status.code() == Some(42) {
                return Ok(());
            }
            return Err(io::Error::other(format!(
                "lumi-core exited unexpectedly: {status}"
            )));
        }
        if let Some(status) = ui.try_wait()? {
            if status.success() {
                return Ok(());
            }
            return Err(io::Error::other(format!("Lumi UI exited: {status}")));
        }
        sleep(POLL);
    }
    Ok(())
}

fn run() -> io::Result<()> {
    let data = data_dir(&platform::base()?)?;
    let Some(_guard) = platform::acquire(&data)? else {
        return Ok(());
    };
    let exe = env::current_exe()?;
    let bin = exe.parent().unwrap();
    #[cfg(windows)]
    update::cleanup(bin);
    let _restart = supervise(bin, &data)?;
    #[cfg(windows)]
    if _restart {
        // Only the new supervisor may outlive our kill-on-close Job.
        drop(_guard);
        update::relaunch(bin)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        platform::report(&err.to_string());
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn private_directory_never_follows_a_link_to_legacy_data() {
        let base = env::temp_dir().join(format!("lumi-launcher-test-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let legacy = base.join("Lumi");
        fs::create_dir(&legacy).unwrap();
        let path = data_dir(&base).unwrap();
        assert_eq!(path, base.join("Lumi-Rill"));
        fs::remove_dir(&path).unwrap();
        std::os::unix::fs::symlink(&legacy, &path).unwrap();
        assert!(data_dir(&base).is_err());
        assert!(legacy.read_dir().unwrap().next().is_none());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn readiness_requires_rust_supervisor_and_worker_identity() {
        for state in ["running", "restarting", "stopped", "error", "unknown"] {
            let mut status =
                serde_json::json!({"coreState":state,"supervisor":"lumi-rust","engine":"rill"});
            assert_eq!(
                valid_status(status.to_string().as_bytes()),
                state != "unknown"
            );
            status["engine"] = "other".into();
            assert!(!valid_status(status.to_string().as_bytes()));
        }
        assert!(!valid_status(br#"{"coreState":"running"}"#));
        assert!(!valid_status(b"invalid"));
    }
}
