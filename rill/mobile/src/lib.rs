//! Android owns the VPN grant; this library owns the packet path and node selection.
mod profile;
mod tun;
#[cfg(test)]
mod udp_e2e;

mod control;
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
}
static SESSION: Mutex<Option<Session>> = Mutex::new(None);

fn start(dir: PathBuf, fd: OwnedFd) -> Result<(), String> {
    let mut session = SESSION.lock().map_err(|_| "lock")?;
    if session.is_some() {
        return Err("already running".into());
    }
    let (tx, rx) = mpsc::sync_channel(1);
    let (stop, mut stopped) = oneshot::channel();
    let task = thread::Builder::new()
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
                    _=&mut stopped=>(),
                    _=live.monitor()=>(),
                    _=tun::run(fd, live.clone(), config, tx)=>control::log("error","TUN 转发已停止"),
                }
            });
            rt.shutdown_timeout(Duration::from_secs(1));
        })
        .map_err(|_| "thread")?;
    let Ok(live) = rx.recv_timeout(Duration::from_secs(12)) else {
        let _ = stop.send(());
        let _ = task.join();
        return Err("startup failed".into());
    };
    control::log("info", "VPN 隧道已就绪");
    *session = Some(Session { live, stop, task });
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
) -> jstring {
    bridge(env, |e| {
        let out = profile::preview(&input(e, text)?)?;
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
        let guard = SESSION.lock().map_err(|_| "lock")?;
        if guard.is_some() {
            return Err("active".into());
        }
        profile::import(
            Path::new(&input(e, path)?),
            &input(e, report)?,
            &input(e, name)?,
        )?;
        control::log("info", "已导入配置");
        Ok(())
    })
}
#[unsafe(no_mangle)]
extern "system" fn Java_io_github_xiaoyumuxi_lumi_Rill_start(
    env: JNIEnv,
    _: JClass,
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
