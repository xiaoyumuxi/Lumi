//! Android adapter for the shared embedded Tailscale manager: the helper ships
//! as a native library and its preferences live in `no_backup`.
use crate::store;
use lumi_shared::{
    config::TailscaleRouteConfig,
    tailscale::{Host, TailscaleManager, manager_for, parse_config_body},
};
use serde_json::{Map, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

pub use lumi_shared::tailscale::update_networks;

const BIN_NAME: &str = "liblumi_tailscale.so";
static NATIVE_LIB_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
static HOST: Host = Host {
    state_dir: "tailscale-state",
    hostname: "lumi-android",
    binary_name: BIN_NAME,
    find_binary,
    keep_enabled: true,
};

pub fn set_native_lib_dir(dir: PathBuf) {
    if let Ok(mut slot) = NATIVE_LIB_DIR.lock() {
        *slot = Some(dir);
    }
}

fn find_binary() -> Option<PathBuf> {
    let known = NATIVE_LIB_DIR.lock().ok().and_then(|dir| dir.clone());
    known
        .map(|dir| dir.join(BIN_NAME))
        .filter(|p| p.is_file())
        .or_else(find_binary_in_maps)
}

fn find_binary_in_maps() -> Option<PathBuf> {
    let maps = fs::read_to_string("/proc/self/maps").ok()?;
    for line in maps.lines() {
        let Some(pos) = line.find('/') else {
            continue;
        };
        let path_str = line[pos..].trim();
        if path_str.ends_with("/liblumi_mobile.so") {
            let candidate = Path::new(path_str).parent()?.join(BIN_NAME);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn manager(dir: &Path) -> Result<Arc<TailscaleManager>, String> {
    Ok(manager_for(&store::private_dir(dir)?, &HOST))
}

pub fn active_route(dir: &Path) -> Option<TailscaleRouteConfig> {
    manager(dir).ok()?.route_config()
}

/// Apply the preferences in a JNI request, ignoring its envelope fields.
pub fn apply_config(dir: &Path, q: &Value) -> Result<Value, String> {
    let fields: Map<String, Value> = [
        "enabled",
        "hostname",
        "controlUrl",
        "acceptRoutes",
        "exitNode",
    ]
    .into_iter()
    .filter_map(|key| Some((key.to_owned(), q.get(key)?.clone())))
    .collect();
    let update = parse_config_body(&Value::Object(fields))?;
    Ok(manager(dir)?.apply_config(update)?.0)
}
