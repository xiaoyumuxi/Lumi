//! Desktop adapter for the shared embedded Tailscale manager: where the helper
//! binary lives, async wrappers for the daemon and the local HTTP routes.
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State as ApiState},
    http::StatusCode,
    routing::{get, patch, post},
};
use lumi_shared::tailscale::{
    self as shared, ConfigUpdate, Host, TailscaleManager, parse_config_body, parse_ping_body,
};
use serde_json::{Value as V, json};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

type Error = (StatusCode, Json<V>);
type Reply = Result<Json<V>, Error>;

#[cfg(windows)]
const BIN_NAME: &str = "lumi-tailscale.exe";
#[cfg(not(windows))]
const BIN_NAME: &str = "lumi-tailscale";

static HOST: Host = Host {
    state_dir: "tailscale",
    hostname: "lumi",
    binary_name: BIN_NAME,
    find_binary,
    keep_enabled: false,
};

fn failure(code: StatusCode, msg: impl Into<String>) -> Error {
    (code, Json(json!({"error": msg.into()})))
}

fn find_binary() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(BIN_NAME);
        if sibling.is_file() {
            return Some(sibling);
        }
        if let Some(parent) = dir.parent() {
            let parent_bin = parent.join(BIN_NAME);
            if parent_bin.is_file() {
                return Some(parent_bin);
            }
            if let Some(repo) = parent.parent() {
                // In a Cargo checkout the core is under rill/target/{debug,release},
                // but the Go module is a sibling of rill, not inside it.
                if cfg!(windows)
                    && parent.ends_with("target")
                    && repo.ends_with("rill")
                    && let Some(root) = repo.parent()
                {
                    let helper = root.join("tailscale-helper");
                    for candidate in [helper.join(BIN_NAME), helper.join("bin").join(BIN_NAME)] {
                        if candidate.is_file() {
                            return Some(candidate);
                        }
                    }
                }
                for candidate in [
                    repo.join("target").join(BIN_NAME),
                    repo.join("target").join("debug").join(BIN_NAME),
                    repo.join("target").join("release").join(BIN_NAME),
                    repo.join("tailscale-helper").join(BIN_NAME),
                    repo.join("tailscale-helper").join("bin").join(BIN_NAME),
                ] {
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for candidate in [
            cwd.join("target").join(BIN_NAME),
            cwd.join("target").join("debug").join(BIN_NAME),
            cwd.join("target").join("release").join(BIN_NAME),
        ] {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// The shared manager blocks on the helper process and its loopback API, so
/// every operation runs off the daemon's single-threaded runtime.
#[derive(Clone)]
pub(crate) struct Manager(Arc<TailscaleManager>);

pub(crate) fn manager_for(dir: &Path) -> Manager {
    Manager(shared::manager_for(dir, &HOST))
}

impl std::ops::Deref for Manager {
    type Target = TailscaleManager;
    fn deref(&self) -> &TailscaleManager {
        &self.0
    }
}

impl Manager {
    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&TailscaleManager) -> T + Send + 'static,
    ) -> Result<T, String> {
        let manager = self.0.clone();
        tokio::task::spawn_blocking(move || f(&manager))
            .await
            .map_err(|e| format!("内置 Tailscale 任务失败: {e}"))
    }
    pub(crate) async fn ensure_enabled_and_running(&self) -> Result<(), String> {
        self.run(TailscaleManager::ensure_enabled_and_running)
            .await?
    }
    pub(crate) async fn disable_and_stop(&self) {
        let _ = self.run(TailscaleManager::disable_and_stop).await;
    }
    pub(crate) async fn resume_if_enabled(&self) -> bool {
        self.run(TailscaleManager::resume_if_enabled)
            .await
            .unwrap_or(false)
    }
    async fn status_snapshot(&self) -> (V, bool) {
        self.run(TailscaleManager::status_snapshot)
            .await
            .unwrap_or_else(|e| (json!({"error": e}), false))
    }
    async fn apply_config(&self, update: ConfigUpdate) -> Result<(V, bool), String> {
        self.run(move |m| m.apply_config(update)).await?
    }
    async fn login(&self) -> Result<(V, bool), String> {
        self.run(TailscaleManager::login).await?
    }
    async fn logout(&self) -> Result<(V, bool), String> {
        self.run(TailscaleManager::logout).await?
    }
    async fn ping(&self, target: String) -> Result<V, String> {
        self.run(move |m| m.ping(&target)).await?
    }
}

async fn manager_for_shared(shared: &crate::Shared) -> Manager {
    let dir = { shared.lock().await.dir.clone() };
    manager_for(&dir)
}

async fn refresh_worker(shared: &crate::Shared) {
    let mut daemon = shared.lock().await;
    daemon.refresh_after_tailscale_change().await;
}

fn runtime_code(error: &str) -> StatusCode {
    if error.contains("未找到") {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::BAD_GATEWAY
    }
}

// Device routes must not depend on the UI polling the dashboard. Only install
// them if the actual worker has the embedded outbound and the first rule owns
// the entire tailnet range. Exclude self, non-CGNAT and service addresses.
#[cfg(windows)]
fn device_ips(status: &V) -> Vec<std::net::Ipv4Addr> {
    if status["backendState"] != "Running" || status["running"] != true {
        return vec![];
    }
    let mut ips: Vec<_> = status["peers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["self"] != true)
        .filter_map(|p| p["ip"].as_str()?.parse::<std::net::Ipv4Addr>().ok())
        .filter(|ip| lumi_tun_helper::windows_routes::device(*ip))
        .filter(|ip| {
            status["tailscaleIPs"]
                .as_array()
                .is_none_or(|own| !own.contains(&json!(ip)))
        })
        .collect();
    ips.sort_unstable();
    ips.dedup();
    ips.truncate(256);
    ips
}

#[cfg(windows)]
async fn sync_devices(d: &crate::Daemon, status: &V) {
    let Some(worker) = &d.worker else { return };
    if d.settings["tunMode"] != true
        || d.tun_service.is_dry_run()
        || worker.tailnet_socket.is_none()
    {
        return;
    }
    let mut ips = device_ips(status);
    let route = d.tailscale().route_config();
    if !ips.is_empty() {
        let target = format!("{}:443", ips[0]);
        let uses_tailnet = |m: V| {
            m["ruleIndex"] == 0
                && m["action"] == "TAILSCALE"
                && m["resolvedOutbound"] == "TAILSCALE"
        };
        // A host route captures both protocols, even if a protocol-specific
        // bypass would send just one of them outside the embedded network.
        let valid = route
            .as_ref()
            .is_some_and(|r| Some(&r.socks_addr) == worker.tailnet_socket.as_ref())
            && crate::config::injects_tailnet(&d.settings, &d.profiles, route.as_ref())
            && rill::exit_route::parse_routes(&d.settings["exitRoute"]).is_ok_and(|r| r.is_empty())
            && status["socksAddr"].as_str() == worker.tailnet_socket.as_deref()
            && worker
                .match_rule(&target, "tcp")
                .await
                .is_ok_and(uses_tailnet)
            && worker
                .match_rule(&target, "udp")
                .await
                .is_ok_and(uses_tailnet);
        if !valid {
            ips.clear();
        }
    }
    // Keep the daemon lock until the bounded exchange completes: a late
    // response must not apply an old peer list to a replacement session.
    if !matches!(
        tokio::task::spawn_blocking(move || crate::tun_service::TunServiceClient::set_peers(&ips))
            .await,
        Ok(Ok(()))
    ) {
        d.logs.push(
            "debug",
            "tailscale",
            "设备路由未同步，请检查 Windows TUN 服务是否运行并已更新",
        );
    }
}

pub(crate) async fn maintain_routes(shared: crate::Shared) {
    loop {
        let manager = manager_for_shared(&shared).await;
        let enabled = {
            let d = shared.lock().await;
            d.worker.is_some()
                && (manager.route_config().is_some()
                    || d.worker
                        .as_ref()
                        .is_some_and(|w| w.tailnet_socket.is_some()))
        };
        if enabled {
            let (status, changed) = manager.status_snapshot().await;
            let mut d = shared.lock().await;
            // Do not apply a stale response from a helper replaced during the poll.
            if status["socksAddr"].as_str().filter(|s| !s.is_empty())
                != manager
                    .route_config()
                    .as_ref()
                    .map(|r| r.socks_addr.as_str())
            {
                drop(d);
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
            if changed {
                d.refresh_after_tailscale_change().await;
            }
            #[cfg(windows)]
            sync_devices(&d, &status).await;
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

#[cfg(windows)]
#[test]
fn hosts_are_scoped_to_live_remote_devices() {
    let mut status = json!({"running":true,"backendState":"Running","tailscaleIPs":["100.64.0.1"],
        "peers":[{"ip":"100.64.0.1"},{"ip":"100.64.0.2"},{"ip":"100.64.0.2"},
            {"ip":"100.100.100.100"},{"ip":"192.168.1.2"},{"ip":"::1"}]});
    assert_eq!(
        device_ips(&status),
        vec![std::net::Ipv4Addr::new(100, 64, 0, 2)]
    );
    status["backendState"] = json!("NeedsLogin");
    assert!(device_ips(&status).is_empty());
}

async fn status_route(ApiState(shared): ApiState<crate::Shared>) -> Json<V> {
    let manager = manager_for_shared(&shared).await;
    let (status, changed) = manager.status_snapshot().await;
    shared.lock().await.logs.tailnet_status(&status);
    if changed {
        refresh_worker(&shared).await;
    }
    Json(status)
}

async fn config_route(ApiState(shared): ApiState<crate::Shared>, Json(body): Json<V>) -> Reply {
    let update = parse_config_body(&body).map_err(|e| failure(StatusCode::BAD_REQUEST, e))?;
    let manager = manager_for_shared(&shared).await;
    let result = manager.apply_config(update).await;
    shared.lock().await.logs.push(
        if result.is_ok() { "info" } else { "warn" },
        "tailscale",
        if result.is_ok() {
            "更新配置请求已处理"
        } else {
            "更新配置失败"
        },
    );
    match result {
        Ok((status, changed)) => {
            if changed {
                refresh_worker(&shared).await;
            }
            Ok(Json(status))
        }
        Err(e) => Err(failure(runtime_code(&e), e)),
    }
}

async fn login_route(ApiState(shared): ApiState<crate::Shared>) -> Reply {
    let manager = manager_for_shared(&shared).await;
    let result = manager.login().await;
    shared.lock().await.logs.push(
        if result.is_ok() { "info" } else { "warn" },
        "tailscale",
        if result.is_ok() {
            "登录请求已处理"
        } else {
            "请求登录失败"
        },
    );
    match result {
        Ok((status, changed)) => {
            if changed {
                refresh_worker(&shared).await;
            }
            Ok(Json(status))
        }
        Err(e) => Err(failure(runtime_code(&e), e)),
    }
}

async fn logout_route(ApiState(shared): ApiState<crate::Shared>) -> Reply {
    let manager = manager_for_shared(&shared).await;
    let result = manager.logout().await;
    shared.lock().await.logs.push(
        if result.is_ok() { "info" } else { "warn" },
        "tailscale",
        if result.is_ok() {
            "退出登录请求已处理"
        } else {
            "退出登录失败"
        },
    );
    match result {
        Ok((status, changed)) => {
            if changed {
                refresh_worker(&shared).await;
            }
            Ok(Json(json!({"ok": true, "status": status})))
        }
        Err(e) => {
            let code = if e.contains("未启用") || e.contains("未运行") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_GATEWAY
            };
            Err(failure(code, e))
        }
    }
}

async fn ping_route(ApiState(shared): ApiState<crate::Shared>, Json(body): Json<V>) -> Reply {
    let target = parse_ping_body(&body).map_err(|e| failure(StatusCode::BAD_REQUEST, e))?;
    let manager = manager_for_shared(&shared).await;
    let result = manager.ping(target).await;
    shared.lock().await.logs.push(
        if result.is_ok() { "info" } else { "warn" },
        "tailscale",
        if result.is_ok() {
            "连通性测试请求已处理"
        } else {
            "连通性测试失败"
        },
    );
    match result {
        Ok(result) => Ok(Json(result)),
        Err(e) => {
            let code = if e.contains("invalid") {
                StatusCode::BAD_REQUEST
            } else if e.contains("未启用") || e.contains("未运行") {
                StatusCode::CONFLICT
            } else if e.starts_with("未找到匹配") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_GATEWAY
            };
            Err(failure(code, e))
        }
    }
}

pub(crate) fn routes(shared: crate::Shared) -> Router {
    Router::new()
        .route("/status", get(status_route))
        .route("/config", patch(config_route))
        .route("/login", post(login_route))
        .route("/logout", post(logout_route))
        .route("/ping", post(ping_route))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(shared)
}
