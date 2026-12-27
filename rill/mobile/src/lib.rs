//! Android owns the VPN grant; this library owns the packet path and node selection.
mod profile;
mod tun;
#[cfg(test)]
mod udp_e2e;

mod control;
mod health;
mod routing;
mod store;
mod tailscale;
mod updater;
use jni::{
    JNIEnv,
    objects::{JClass, JString},
    sys::{jint, jstring},
};
use serde_json::json;
use std::{
    os::fd::{BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};
use tokio::sync::oneshot;

struct Session {
    live: Arc<control::Live>,
    stop: oneshot::Sender<()>,
    task: thread::JoinHandle<()>,
    /// Kept so a new configuration can take over without closing the tunnel.
    fd: OwnedFd,
}
static SESSION: Mutex<Option<Session>> = Mutex::new(None);

/// Run the packet path for the stored configuration on a copy of `fd`.
/// The descriptor is handed back when that fails.
fn launch(dir: &Path, fd: OwnedFd) -> Result<Session, OwnedFd> {
    let Ok(copy) = fd.try_clone() else {
        return Err(fd);
    };
    let dir = dir.to_owned();
    let (tx, rx) = mpsc::sync_channel(1);
    let (stop, mut stopped) = oneshot::channel();
    let spawned = thread::Builder::new()
        .name("lumi-rill".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let Ok(db)=store::read(&dir) else{return};
                let Ok(helper) = tailscale::manager(&dir) else { return };
                if db.active_is_tailscale() {
                    if let Err(e) = helper.ensure_enabled_and_running() {
                        control::log("error", &e);
                        return;
                    }
                } else {
                    helper.resume_if_enabled();
                }
                let Ok(pool)=store::pool(&dir,&db,None) else{return};
                let Ok(config)=rill::dns::DnsConfig::from_value(&db.dns()) else{return};
                let live=control::Live::new(pool);
                tokio::select! {
                    _=health::observe(&live.tracker)=>(),
                    _=&mut stopped=>(),
                    _=live.monitor()=>(),
                    _=async {
                        loop {
                            tokio::time::sleep(Duration::from_secs(60)).await;
                            control::tick_subscriptions(&dir);
                        }
                    }=>(),
                    _=tun::run(copy, live.clone(), config, tx)=>control::log("error","TUN 转发已停止"),
                }
            });
            health::notify("");
            rt.shutdown_timeout(Duration::from_secs(1));
        });
    let Ok(task) = spawned else {
        return Err(fd);
    };
    match rx.recv_timeout(Duration::from_secs(12)) {
        Ok(live) => Ok(Session {
            live,
            stop,
            task,
            fd,
        }),
        Err(_) => {
            let _ = stop.send(());
            let _ = task.join();
            Err(fd)
        }
    }
}

fn start(dir: PathBuf, fd: OwnedFd) -> Result<(), String> {
    let mut session = SESSION.lock().map_err(|_| "lock")?;
    if session.is_some() {
        return Err("already running".into());
    }
    *session = Some(launch(&dir, fd).map_err(|_| "startup failed")?);
    control::log("info", "VPN 隧道已就绪");
    Ok(())
}
fn stop() -> Result<(), String> {
    let mut guard = SESSION.lock().map_err(|_| "lock")?;
    if let Some(s) = guard.take() {
        let _ = s.stop.send(());
        s.task.join().map_err(|_| "join")?;
        control::log("info", "VPN 隧道已停止");
    }
    Ok(())
}

/// Restart the packet path on the open tunnel. Traffic waits in the tunnel
/// meanwhile, so nothing leaves the device unprotected.
fn relaunch(dir: &Path, session: &mut Option<Session>) -> bool {
    let Some(old) = session.take() else {
        return true;
    };
    let _ = old.stop.send(());
    let _ = old.task.join();
    match launch(dir, old.fd) {
        Ok(new) => {
            *session = Some(new);
            true
        }
        Err(fd) => {
            // A finished task is reported as an error until the user disconnects.
            let (stop, _) = oneshot::channel();
            *session = Some(Session {
                live: old.live,
                stop,
                task: thread::spawn(|| ()),
                fd,
            });
            false
        }
    }
}

/// Move a running tunnel to the configuration just saved, or go back to `before`.
fn reload(dir: &Path, session: &mut Option<Session>, before: &store::Store) -> Result<(), String> {
    if session.is_none() {
        return Ok(());
    }
    if relaunch(dir, session) {
        control::log("info", "VPN 已应用新配置");
        return Ok(());
    }
    let now = store::read(dir)?;
    let mut old = before.clone();
    old.revision = now.revision;
    store::save(dir, &mut old)?;
    if !old.active_is_tailscale() && now.active_is_tailscale() {
        tailscale::manager(dir)?.disable_and_stop();
    }
    control::log("error", "新配置无法启动");
    if relaunch(dir, session) {
        Err("新配置无法启动，已恢复原来的配置".into())
    } else {
        Err("配置无法启动，请断开 VPN 后重新连接".into())
    }
}
fn input(env: &mut JNIEnv<'_>, v: JString<'_>) -> Result<String, String> {
    env.get_string(&v)
        .map(Into::into)
        .map_err(|_| "invalid input".into())
}
fn bridge<T: Default>(
    mut env: JNIEnv<'_>,
    f: impl FnOnce(&mut JNIEnv<'_>) -> Result<T, String>,
) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut env))) {
        Ok(Ok(v)) => v,
        _ => {
            let _ = env.throw_new(
                "java/lang/IllegalStateException",
                "Lumi Rust operation failed",
            );
            T::default()
        }
    }
}
#[unsafe(no_mangle)]
extern "system" fn Java_io_github_xiaoyumuxi_lumi_Rill_previewSubscription(
    env: JNIEnv,
    _: JClass,
    text: JString,
    seconds: i32,
) -> jstring {
    bridge(env, |e| {
        let out = profile::subscription::preview_for_pool_with_timeout(&input(e, text)?, seconds as u64)?.to_string();
        Ok(e.new_string(out).map_err(|_| "string")?.into_raw())
    })
}
#[unsafe(no_mangle)]
extern "system" fn Java_io_github_xiaoyumuxi_lumi_Rill_selectSubscription(
    env: JNIEnv,
    _: JClass,
    path: JString,
    report: JString,
    name: JString,
) {
    bridge(env, |e| {
        let dir = PathBuf::from(input(e, path)?);
        let mut session = SESSION.lock().map_err(|_| "lock")?;
        let before = store::read(&dir)?;
        profile::import(&dir, &input(e, report)?, &input(e, name)?)?;
        control::log("info", "已导入配置");
        reload(&dir, &mut session, &before)
    })
}
#[unsafe(no_mangle)]
extern "system" fn Java_io_github_xiaoyumuxi_lumi_Rill_start(
    env: JNIEnv,
    class: JClass,
    path: JString,
    fd: jint,
) {
    bridge(env, |e| {
        if fd < 3 {
            return Err("invalid fd".into());
        }
        // SAFETY: Kotlin retains the ParcelFileDescriptor throughout the synchronous call.
        let owned = unsafe { BorrowedFd::borrow_raw(fd) }
            .try_clone_to_owned()
            .map_err(|_| "dup")?;
        health::initialize(e, class);
        start(PathBuf::from(input(e, path)?), owned)
    })
}
#[unsafe(no_mangle)]
extern "system" fn Java_io_github_xiaoyumuxi_lumi_Rill_stop(env: JNIEnv, _: JClass) {
    bridge(env, |_| stop())
}
#[unsafe(no_mangle)]
extern "system" fn Java_io_github_xiaoyumuxi_lumi_Rill_setNativeLibDir(
    env: JNIEnv,
    _: JClass,
    dir: JString,
) {
    bridge(env, |e| {
        let p = input(e, dir)?;
        if !p.is_empty() {
            tailscale::set_native_lib_dir(PathBuf::from(p));
        }
        Ok(())
    })
}
#[unsafe(no_mangle)]
extern "system" fn Java_io_github_xiaoyumuxi_lumi_Rill_setAppInfo(
    env: JNIEnv,
    _: JClass,
    version: JString,
    apk_path: JString,
) {
    bridge(env, |e| {
        let ver = input(e, version)?;
        let apk = input(e, apk_path)?;
        updater::set_app_info(ver, PathBuf::from(apk));
        Ok(())
    })
}
#[unsafe(no_mangle)]
extern "system" fn Java_io_github_xiaoyumuxi_lumi_Rill_updateNetworks(
    env: JNIEnv,
    _: JClass,
    snapshot: JString,
) {
    bridge(env, |e| {
        let s = input(e, snapshot)?;
        tailscale::update_networks(s);
        Ok(())
    })
}
