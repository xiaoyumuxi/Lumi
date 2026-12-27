//! The app class (not the service) is process-scoped. Only state transitions
//! cross JNI; Kotlin queues notification work off the single TUN thread.
use super::{SESSION, bridge};
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JClass, JValue},
    sys::jboolean,
};
use rill::tracker::Tracker;
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};

static CALLBACK: OnceLock<(JavaVM, GlobalRef)> = OnceLock::new();
static OFFLINE: AtomicBool = AtomicBool::new(false);

pub(super) fn initialize(env: &JNIEnv, class: JClass) {
    OFFLINE.store(false, Ordering::Relaxed);
    if CALLBACK.get().is_none()
        && let (Ok(vm), Ok(class)) = (env.get_java_vm(), env.new_global_ref(class))
    {
        let _ = CALLBACK.set((vm, class));
    }
}

pub(super) fn notify(message: &str) {
    let Some((vm, class)) = CALLBACK.get() else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let result = env.with_local_frame(2, |env| -> jni::errors::Result<()> {
        let text = env.new_string(message)?;
        env.call_static_method(
            class,
            "healthChanged",
            "(Ljava/lang/String;)V",
            &[JValue::Object(&text)],
        )?;
        Ok(())
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
}

pub(super) async fn observe(tracker: &Tracker) {
    let mut changes = tracker.subscribe_network_health();
    // The packet loop can be reloaded while the OS is still offline.
    if OFFLINE.load(Ordering::Relaxed) {
        tracker.network_offline();
    }
    while changes.changed().await.is_ok() {
        let health: Option<lumi_types::NetworkHealth> = lumi_types::pick(&tracker.network_health());
        notify(health.and_then(|h| h.warning()).unwrap_or_default());
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_xiaoyumuxi_lumi_Rill_networkChanged(
    env: JNIEnv,
    _: JClass,
    offline: jboolean,
) {
    bridge(env, |_| {
        let offline = offline != 0;
        OFFLINE.store(offline, Ordering::Relaxed);
        if let Some(session) = SESSION.lock().map_err(|_| "lock")?.as_ref() {
            if offline {
                session.live.tracker.network_offline();
            } else {
                session.live.tracker.reset_network_health();
            }
        }
        Ok(())
    })
}
