//! Android owns the VPN grant; this library owns the packet path and node selection.
#[path = "../../lumi/src/config.rs"]
#[allow(dead_code)]
mod config;
mod profile;
mod rulesets;
mod tun;

use axum::{Json, Router, routing::get};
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
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::oneshot;

struct Session {
    stop: oneshot::Sender<()>,
    task: thread::JoinHandle<()>,
}
static SESSION: Mutex<Option<Session>> = Mutex::new(None);

fn api(name: String, healthy: Arc<std::sync::atomic::AtomicBool>) -> Router {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let state = json!({"coreState":"running","selectedNode":name,"supervisor":"lumi-android-rust","engine":"rill","version":env!("CARGO_PKG_VERSION"),"workerPid":std::process::id(),"startedAt":since,"restartCount":0,"activeProfileId":"mobile","settings":{"engine":"rill","mode":"global","activeProfileId":"mobile","tunMode":true,"systemProxy":false,"allowLan":false},"tailscaleState":"Stopped"});
    let profiles = json!({"activeProfileId":"mobile","profiles":[{"id":"mobile","name":name,"kind":"local","nodes":1,"format":"Clash","rawConfig":"","injectTailscale":false}]});
    let proxies = json!({"proxies":{"GLOBAL":{"name":"GLOBAL","type":"Selector","now":name,"all":[name]},(name.clone()):{"name":name,"type":"Proxy","history":[]}}});
    Router::new()
        .route(
            "/api/v1/status",
            get(move || {
                let mut s = state.clone();
                if !healthy.load(std::sync::atomic::Ordering::Acquire) {
                    s["coreState"] = json!("error");
                    s["lastError"] = json!("TUN stopped. Disconnect and reconnect.");
                }
                async move { Json(s) }
            }),
        )
        .route(
            "/api/v1/profiles",
            get(move || async move { Json(profiles) }),
        )
        .route(
            "/api/v1/clash/proxies",
            get(move || async move { Json(proxies) }),
        )
        .route("/api/v1/rules", get(|| async { Json(json!({"rules":[]})) }))
        .route(
            "/api/v1/tailscale/status",
            get(|| async { Json(json!({"enabled":false,"backendState":"Stopped","peers":[]})) }),
        )
}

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
                let Ok((name, driver)) = profile::load(&dir) else {
                    return;
                };
                let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:9091").await else {
                    return;
                };
                let health = Arc::new(std::sync::atomic::AtomicBool::new(true));
                let server = axum::serve(listener, api(name, health.clone())).into_future();
                let forwarding = tun::run(fd, Arc::new(driver), tx);
                tokio::pin!(server);
                tokio::select! {
                    _=&mut stopped=>(),
                    _=&mut server=>(),
                    _=forwarding=>{
                        health.store(false,std::sync::atomic::Ordering::Release);
                        tokio::select!{_=&mut stopped=>(),_=&mut server=>()}
                    }
                }
            });
            rt.shutdown_timeout(Duration::from_secs(1));
        })
        .map_err(|_| "thread")?;
    if !matches!(rx.recv_timeout(Duration::from_secs(12)), Ok(Ok(()))) {
        let _ = stop.send(());
        let _ = task.join();
        return Err("startup failed".into());
    }
    *session = Some(Session { stop, task });
    Ok(())
}
fn stop() -> Result<(), String> {
    let mut guard = SESSION.lock().map_err(|_| "lock")?;
    if let Some(s) = guard.take() {
        let _ = s.stop.send(());
        s.task.join().map_err(|_| "join")?;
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
    payload: JString,
    name: JString,
) {
    bridge(env, |e| {
        let guard = SESSION.lock().map_err(|_| "lock")?;
        if guard.is_some() {
            return Err("active".into());
        }
        profile::select(
            Path::new(&input(e, path)?),
            &input(e, payload)?,
            &input(e, name)?,
        )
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
