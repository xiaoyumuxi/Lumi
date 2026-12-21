//! Embedded `lumi-tailscale` (userspace tsnet) manager and control proxy.
//!
//! The helper runs as a child process with a loopback control API (bearer
//! token passed only via `LUMI_TSNET_TOKEN`) and a loopback SOCKS5 proxy. Rill
//! routes `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net` and accepted
//! subnet routes to that SOCKS5 outbound so tailnet traffic coexists with any
//! VPN rule set without touching host routes or `utun`.
use crate::config::TailscaleRouteConfig;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State as ApiState},
    http::StatusCode,
    routing::{get, patch, post},
};
use serde_json::{Map, Value as V, json};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex as AsyncMutex;

type Error = (StatusCode, Json<V>);
type Reply = Result<Json<V>, Error>;

const DISABLED_MESSAGE: &str =
    "内置 Tailscale 小核就绪，开启后可直接与 VPN 规则分流共存（无需官方客户端）";
const READY_TIMEOUT: Duration = Duration::from_secs(10);
const DIAGNOSTIC_LIMIT: usize = 4096;
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
const STATUS_TIMEOUT: Duration = Duration::from_secs(5);
const PREFS_TIMEOUT: Duration = Duration::from_secs(10);
const LOGIN_TIMEOUT: Duration = Duration::from_secs(12);
const PING_TIMEOUT: Duration = Duration::from_secs(7);
const DEFAULT_HOSTNAME: &str = "lumi";

#[cfg(windows)]
const BIN_NAME: &str = "lumi-tailscale.exe";
#[cfg(not(windows))]
const BIN_NAME: &str = "lumi-tailscale";

fn failure(code: StatusCode, msg: impl Into<String>) -> Error {
    (code, Json(json!({"error": msg.into()})))
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

#[derive(Clone, Debug)]
struct Config {
    enabled: bool,
    hostname: String,
    control_url: String,
    accept_routes: bool,
    exit_node: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            hostname: DEFAULT_HOSTNAME.to_owned(),
            control_url: String::new(),
            accept_routes: true,
            exit_node: String::new(),
        }
    }
}

#[derive(Default)]
struct State {
    config: Config,
    token: String,
    child: Option<Child>,
    control: Option<SocketAddr>,
    socks: Option<SocketAddr>,
    running: bool,
    dry_logged_in: bool,
    dry_listener: Option<TcpListener>,
    advertised_subnets: Vec<String>,
    last_error: String,
}

type Registry = Mutex<HashMap<PathBuf, Arc<TailscaleManager>>>;
static REGISTRY: OnceLock<Registry> = OnceLock::new();

pub(crate) fn manager_for(dir: &Path) -> Arc<TailscaleManager> {
    let key = dir.to_path_buf();
    let registry = REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = registry.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(key.clone())
        .or_insert_with(|| Arc::new(TailscaleManager::new(key)))
        .clone()
}

pub(crate) struct TailscaleManager {
    data_dir: PathBuf,
    state: Mutex<State>,
    op: AsyncMutex<()>,
    dry_run_override: Option<bool>,
    bin_override: Option<PathBuf>,
}

/// Persisted embedded Tailscale preferences (`tailscale.json` in the data
/// directory). Authentication itself stays inside the helper state directory.
fn load_config(data_dir: &Path) -> Config {
    let mut cfg = Config::default();
    let path = data_dir.join("tailscale.json");
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return cfg;
    };
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return cfg;
    }
    let Ok(bytes) = std::fs::read(&path) else {
        return cfg;
    };
    let Ok(value) = serde_json::from_slice::<V>(&bytes) else {
        return cfg;
    };
    let Ok(update) = parse_config_body(&value) else {
        return cfg;
    };
    if let Some(v) = update.enabled {
        cfg.enabled = v;
    }
    if let Some(v) = update.hostname {
        cfg.hostname = v;
    }
    if let Some(v) = update.control_url {
        cfg.control_url = v;
    }
    if let Some(v) = update.accept_routes {
        cfg.accept_routes = v;
    }
    if let Some(v) = update.exit_node {
        cfg.exit_node = v;
    }
    cfg
}

fn save_config(data_dir: &Path, cfg: &Config) {
    let value = json!({
        "enabled": cfg.enabled,
        "hostname": cfg.hostname,
        "controlUrl": cfg.control_url,
        "acceptRoutes": cfg.accept_routes,
        "exitNode": cfg.exit_node,
    });
    let _ = crate::engine::save(&data_dir.join("tailscale.json"), &value);
}

impl TailscaleManager {
    fn new(data_dir: PathBuf) -> Self {
        let st = State {
            config: load_config(&data_dir),
            ..Default::default()
        };
        Self {
            data_dir,
            state: Mutex::new(st),
            op: AsyncMutex::new(()),
            dry_run_override: None,
            bin_override: None,
        }
    }

    #[cfg(test)]
    fn with_options(data_dir: PathBuf, dry_run: bool, bin: Option<PathBuf>) -> Self {
        Self {
            data_dir,
            state: Mutex::new(State::default()),
            op: AsyncMutex::new(()),
            dry_run_override: Some(dry_run),
            bin_override: bin,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn dry_run(&self) -> bool {
        match self.dry_run_override {
            Some(value) => value,
            None => env_flag("LUMI_TAILSCALE_DRY_RUN"),
        }
    }

    fn find_binary(&self) -> Option<PathBuf> {
        if let Some(path) = &self.bin_override {
            return path.is_file().then(|| path.clone());
        }
        if let Some(raw) = std::env::var_os("LUMI_TAILSCALE_BIN") {
            let path = PathBuf::from(raw);
            if path.is_file() {
                return Some(path);
            }
        }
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
                        for candidate in [helper.join(BIN_NAME), helper.join("bin").join(BIN_NAME)]
                        {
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

    fn binary_available(&self) -> bool {
        self.dry_run() || self.find_binary().is_some()
    }

    fn prune_locked(st: &mut State) {
        if let Some(child) = st.child.as_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            st.child = None;
            st.control = None;
            st.socks = None;
            st.running = false;
            st.advertised_subnets.clear();
            st.token.clear();
            st.last_error = format!("内置 Tailscale 小核已退出（{status}）");
        }
    }

    /// Current routing injection config, or `None` when disabled/stopped.
    pub(crate) fn route_config(&self) -> Option<TailscaleRouteConfig> {
        let mut st = self.lock();
        Self::prune_locked(&mut st);
        if !st.config.enabled || !st.running {
            return None;
        }
        let socks = st.socks?;
        Some(TailscaleRouteConfig {
            socks_addr: socks.to_string(),
            // Peers advertise subnets even when the user declined to accept them.
            subnets: if st.config.accept_routes {
                st.advertised_subnets.clone()
            } else {
                Vec::new()
            },
            exit_node: !st.config.exit_node.is_empty(),
        })
    }

    pub(crate) async fn ensure_enabled_and_running(&self) -> Result<(), String> {
        if self.route_config().is_some() {
            return Ok(());
        }
        self.apply_config(ConfigUpdate {
            enabled: Some(true),
            ..Default::default()
        })
        .await
        .map(|_| ())
    }

    pub(crate) async fn disable_and_stop(&self) {
        let should_stop = {
            let mut st = self.lock();
            Self::prune_locked(&mut st);
            st.config.enabled || st.running
        };
        if !should_stop {
            return;
        }
        let _ = self
            .apply_config(ConfigUpdate {
                enabled: Some(false),
                ..Default::default()
            })
            .await;
    }

    /// Best-effort synchronous shutdown used from `Daemon::Drop`.
    pub(crate) fn shutdown_blocking(&self) {
        let (child, control, token) = {
            let mut st = self.lock();
            st.running = false;
            st.dry_logged_in = false;
            st.dry_listener = None;
            st.advertised_subnets.clear();
            let child = st.child.take();
            let control = st.control.take();
            st.socks = None;
            let token = std::mem::take(&mut st.token);
            (child, control, token)
        };
        if let Some(control) = control {
            let _ = http_request(control, "POST", "/stop", &token, Some("{}"), STOP_TIMEOUT);
        }
        if let Some(mut child) = child {
            reap_child(&mut child, Duration::from_millis(1500));
        }
    }

    fn dry_start_locked(st: &mut State) -> Result<(), String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| format!("无法分配本地演练端口: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("无法读取本地演练端口: {e}"))?;
        st.dry_listener = Some(listener);
        st.child = None;
        st.control = None;
        st.socks = Some(addr);
        st.token.clear();
        st.running = true;
        st.dry_logged_in = true;
        st.advertised_subnets.clear();
        st.last_error.clear();
        Ok(())
    }

    async fn start_process(&self) -> Result<(), String> {
        {
            let mut st = self.lock();
            Self::prune_locked(&mut st);
            if st.running {
                return Ok(());
            }
        }
        if self.dry_run() {
            let mut st = self.lock();
            return Self::dry_start_locked(&mut st);
        }
        let cfg = self.lock().config.clone();
        let bin = self
            .find_binary()
            .ok_or_else(|| format!("未找到内置 {BIN_NAME}，请检查安装或设置 LUMI_TAILSCALE_BIN"))?;
        let state_dir = self.data_dir.join("tailscale");
        let token = random_token();
        let spawned = tokio::task::spawn_blocking(move || spawn_helper(bin, state_dir, cfg, token))
            .await
            .map_err(|e| format!("启动内置 Tailscale 小核任务失败: {e}"))??;
        let mut st = self.lock();
        st.child = Some(spawned.child);
        st.control = Some(spawned.control);
        st.socks = Some(spawned.socks);
        st.token = spawned.token;
        st.running = true;
        st.dry_logged_in = false;
        st.dry_listener = None;
        st.advertised_subnets.clear();
        st.last_error.clear();
        Ok(())
    }

    /// Re-apply a persisted `enabled` preference when the daemon boots.
    pub(crate) async fn resume_if_enabled(&self) -> bool {
        if !self.lock().config.enabled {
            return false;
        }
        let _guard = self.op.lock().await;
        if let Err(e) = self.start_process().await {
            let cfg = {
                let mut st = self.lock();
                st.last_error = e;
                st.config.enabled = false;
                st.config.clone()
            };
            save_config(&self.data_dir, &cfg);
            return false;
        }
        true
    }
    /// exit, then force `kill` + `wait` so no zombie is ever left behind.
    async fn stop_process(&self) {
        let (child, control, token) = {
            let mut st = self.lock();
            st.running = false;
            st.dry_logged_in = false;
            st.dry_listener = None;
            st.advertised_subnets.clear();
            let child = st.child.take();
            let control = st.control.take();
            st.socks = None;
            let token = std::mem::take(&mut st.token);
            (child, control, token)
        };
        if let Some(control) = control {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = http_request(control, "POST", "/stop", &token, Some("{}"), STOP_TIMEOUT);
            })
            .await;
        }
        if let Some(mut child) = child {
            let _ = tokio::task::spawn_blocking(move || {
                reap_child(&mut child, Duration::from_millis(1500));
            })
            .await;
        }
    }

    fn snapshot_base(cfg: &Config, available: bool, running: bool, socks: &str) -> Map<String, V> {
        let mut m = Map::new();
        m.insert("provider".into(), json!("embedded"));
        m.insert("embedded".into(), json!(true));
        m.insert("enabled".into(), json!(cfg.enabled));
        m.insert("available".into(), json!(available));
        m.insert("installed".into(), json!(available));
        m.insert("running".into(), json!(running));
        m.insert("transportSupported".into(), json!(false));
        m.insert("exitRelaySupported".into(), json!(false));
        m.insert("customDerpSupported".into(), json!(false));
        m.insert(
            "backendState".into(),
            json!(if running { "Running" } else { "Stopped" }),
        );
        m.insert("loggedIn".into(), json!(false));
        m.insert("authUrl".into(), json!(""));
        m.insert("hostname".into(), json!(cfg.hostname));
        m.insert("dnsName".into(), json!(""));
        m.insert("tailnet".into(), json!(""));
        m.insert("magicDnsSuffix".into(), json!(""));
        m.insert("tailscaleIPs".into(), json!([]));
        m.insert("socksAddr".into(), json!(socks));
        m.insert("exitNode".into(), json!(cfg.exit_node));
        m.insert("acceptRoutes".into(), json!(cfg.accept_routes));
        m.insert("controlUrl".into(), json!(cfg.control_url));
        m.insert("advertisedSubnets".into(), json!([]));
        m.insert("peers".into(), json!([]));
        m.insert("devices".into(), json!([]));
        m.insert("self".into(), V::Null);
        m.insert("config".into(), config_json(cfg));
        m
    }

    async fn status_with(&self, prefer: Option<V>) -> (V, bool) {
        let (cfg, running, control, token, socks, dry, dry_logged_in, last_error) = {
            let mut st = self.lock();
            Self::prune_locked(&mut st);
            (
                st.config.clone(),
                st.running,
                st.control,
                st.token.clone(),
                st.socks,
                self.dry_run(),
                st.dry_logged_in,
                st.last_error.clone(),
            )
        };
        let available = self.binary_available();
        let socks_string = socks.map(|a| a.to_string()).unwrap_or_default();
        let mut base = Self::snapshot_base(&cfg, available, false, &socks_string);
        if !cfg.enabled {
            if last_error.is_empty() {
                base.insert("message".into(), json!(DISABLED_MESSAGE));
            } else {
                base.insert("error".into(), json!(last_error));
                base.insert("message".into(), json!(last_error));
            }
            return (V::Object(base), false);
        }
        if !available {
            let msg = "未找到内置 lumi-tailscale 可执行文件";
            base.insert("error".into(), json!(msg));
            base.insert("available".into(), json!(false));
            base.insert("installed".into(), json!(false));
            base.insert(
                "message".into(),
                json!("未找到内置 Tailscale 小核，无法启动"),
            );
            return (V::Object(base), false);
        }
        if !running {
            let msg = if last_error.is_empty() {
                "内置 Tailscale 小核未运行".to_owned()
            } else {
                last_error
            };
            base.insert("error".into(), json!(msg.clone()));
            base.insert("message".into(), json!(msg));
            return (V::Object(base), false);
        }
        if dry {
            let logged_in = dry_logged_in;
            let dns = format!("{}.dry-run.ts.net", cfg.hostname);
            let ip = if logged_in { "100.64.0.1" } else { "" };
            let self_obj = json!({
                "stableId": "self", "id": "self", "self": true, "name": cfg.hostname,
                "fqdn": dns, "os": "dry-run", "online": logged_in, "active": logged_in,
                "ip": ip, "ipv6": "", "ips": if logged_in { json!([ip]) } else { json!([]) },
                "exitNode": false, "exitNodeOption": false,
            });
            base.insert("running".into(), json!(true));
            base.insert("available".into(), json!(true));
            base.insert("installed".into(), json!(true));
            base.insert("loggedIn".into(), json!(logged_in));
            base.insert(
                "backendState".into(),
                json!(if logged_in { "Running" } else { "NeedsLogin" }),
            );
            base.insert("hostname".into(), json!(cfg.hostname));
            base.insert("dnsName".into(), json!(dns));
            base.insert("tailnet".into(), json!("lumi-dry-run"));
            base.insert("magicDnsSuffix".into(), json!("dry-run.ts.net"));
            base.insert(
                "tailscaleIPs".into(),
                json!(if logged_in { vec![ip] } else { vec![] }),
            );
            base.insert("self".into(), self_obj.clone());
            base.insert("devices".into(), json!([self_obj]));
            base.insert(
                "message".into(),
                json!("内置 Tailscale 小核运行中（演练模式）"),
            );
            base.insert("config".into(), config_json(&cfg));
            return (V::Object(base), false);
        }
        let Some(control) = control else {
            base.insert("message".into(), json!("内置 Tailscale 小核控制通道不可用"));
            return (V::Object(base), false);
        };
        let body = match prefer {
            Some(body) => Ok(body),
            None => control_json(control, token, "GET", "/status", None, STATUS_TIMEOUT).await,
        };
        match body {
            Ok(body) => {
                let changed = self.merge_helper_status(&mut base, body);
                (V::Object(base), changed)
            }
            Err(e) => {
                base.insert("error".into(), json!(e.clone()));
                base.insert("message".into(), json!(e));
                (V::Object(base), false)
            }
        }
    }

    async fn status_snapshot(&self) -> (V, bool) {
        self.status_with(None).await
    }

    fn merge_helper_status(&self, base: &mut Map<String, V>, body: V) -> bool {
        let Some(obj) = body.as_object() else {
            base.insert("error".into(), json!("内置 Tailscale 小核返回了无效状态"));
            return false;
        };
        let fallback_socks = base.get("socksAddr").cloned().unwrap_or(json!(""));
        for key in [
            "running",
            "backendState",
            "loggedIn",
            "authUrl",
            "hostname",
            "dnsName",
            "tailnet",
            "magicDnsSuffix",
            "tailscaleIPs",
            "socksAddr",
            "exitNode",
            "acceptRoutes",
            "controlUrl",
            "advertisedSubnets",
        ] {
            if let Some(value) = obj.get(key) {
                base.insert(key.into(), value.clone());
            }
        }
        if base
            .get("socksAddr")
            .and_then(V::as_str)
            .is_none_or(str::is_empty)
        {
            base.insert("socksAddr".into(), fallback_socks);
        }
        let running = obj
            .get("running")
            .and_then(V::as_bool)
            .unwrap_or(obj.get("backendState").and_then(V::as_str) == Some("Running"));
        base.insert("provider".into(), json!("embedded"));
        base.insert("embedded".into(), json!(true));
        base.insert("enabled".into(), json!(true));
        base.insert("available".into(), json!(true));
        base.insert("installed".into(), json!(true));
        base.insert("running".into(), json!(running));

        let peers: Vec<V> = obj
            .get("peers")
            .and_then(V::as_array)
            .map(|list| list.iter().map(compat_peer).collect())
            .unwrap_or_default();
        let hostname = base
            .get("hostname")
            .and_then(V::as_str)
            .unwrap_or("")
            .to_owned();
        let dns_name = base
            .get("dnsName")
            .and_then(V::as_str)
            .unwrap_or("")
            .to_owned();
        let ips = base
            .get("tailscaleIPs")
            .and_then(V::as_array)
            .cloned()
            .unwrap_or_default();
        let logged_in = base.get("loggedIn").and_then(V::as_bool).unwrap_or(false) || running;
        let v4 = ips
            .iter()
            .filter_map(V::as_str)
            .find(|s| s.parse::<Ipv4Addr>().is_ok())
            .unwrap_or("")
            .to_owned();
        let v6 = ips
            .iter()
            .filter_map(V::as_str)
            .find(|s| s.parse::<Ipv6Addr>().is_ok())
            .unwrap_or("")
            .to_owned();
        let self_obj = json!({
            "stableId": "self", "id": "self", "self": true,
            "name": if hostname.is_empty() { "本机".to_owned() } else { hostname.clone() },
            "fqdn": dns_name,
            "os": std::env::consts::OS,
            "online": running && logged_in,
            "active": running && logged_in,
            "ip": v4, "ipv6": v6, "ips": ips,
            "exitNode": false, "exitNodeOption": false,
        });
        base.insert("self".into(), self_obj.clone());
        base.insert("peers".into(), V::Array(peers.clone()));
        let mut devices = Vec::with_capacity(peers.len() + 1);
        devices.push(self_obj);
        devices.extend(peers);
        base.insert("devices".into(), V::Array(devices));

        let backend = base
            .get("backendState")
            .and_then(V::as_str)
            .unwrap_or("")
            .to_owned();
        let auth_url = base
            .get("authUrl")
            .and_then(V::as_str)
            .unwrap_or("")
            .to_owned();
        let socks = base
            .get("socksAddr")
            .and_then(V::as_str)
            .unwrap_or("")
            .to_owned();
        let message = match backend.as_str() {
            "Running" => format!("内置 Tailscale 小核运行中 · 出口 {socks}"),
            "NeedsLogin" if !auth_url.is_empty() => {
                "需要完成 Tailscale 登录授权，请打开登录链接".to_owned()
            }
            "NeedsLogin" => "需要完成 Tailscale 登录授权".to_owned(),
            "Starting" => "内置 Tailscale 小核正在连接控制面…".to_owned(),
            "" => "内置 Tailscale 小核状态未知".to_owned(),
            other => format!("内置 Tailscale 小核状态：{other}"),
        };
        base.insert("message".into(), json!(message));
        base.insert("config".into(), config_from_base(base));

        let subnets: Vec<String> = base
            .get("advertisedSubnets")
            .and_then(V::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(V::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let mut st = self.lock();
        let changed = st.config.enabled && st.running && st.advertised_subnets != subnets;
        st.advertised_subnets = subnets;
        changed
    }

    async fn apply_config(&self, update: ConfigUpdate) -> Result<(V, bool), String> {
        let _guard = self.op.lock().await;
        let prev_cfg = self.lock().config.clone();
        let was_running = {
            let mut st = self.lock();
            Self::prune_locked(&mut st);
            st.running
        };
        let mut next = prev_cfg.clone();
        if let Some(value) = update.enabled {
            next.enabled = value;
        }
        if let Some(value) = update.hostname {
            next.hostname = value;
        }
        if let Some(value) = update.control_url {
            next.control_url = value;
        }
        if let Some(value) = update.accept_routes {
            next.accept_routes = value;
        }
        if let Some(value) = update.exit_node {
            next.exit_node = value;
        }
        let control_changed = next.control_url != prev_cfg.control_url;
        let hostname_changed = next.hostname != prev_cfg.hostname;
        let accept_changed = next.accept_routes != prev_cfg.accept_routes;
        let exit_changed = next.exit_node != prev_cfg.exit_node;
        let prefs_changed = hostname_changed || accept_changed || exit_changed;
        {
            let mut st = self.lock();
            st.config = next.clone();
            st.last_error.clear();
        }
        save_config(&self.data_dir, &next);
        let mut route_changed = false;
        if !next.enabled {
            if was_running {
                self.stop_process().await;
                route_changed = true;
            }
        } else if !was_running || control_changed {
            if was_running {
                self.stop_process().await;
            }
            if let Err(e) = self.start_process().await {
                let cfg = {
                    let mut st = self.lock();
                    st.config.enabled = false;
                    st.last_error = e.clone();
                    st.config.clone()
                };
                save_config(&self.data_dir, &cfg);
                return Err(e);
            }
            route_changed = true;
        } else if prefs_changed {
            let mut prefs = Map::new();
            if hostname_changed {
                prefs.insert("hostname".into(), json!(next.hostname));
            }
            if accept_changed {
                prefs.insert("acceptRoutes".into(), json!(next.accept_routes));
            }
            if exit_changed {
                prefs.insert("exitNode".into(), json!(next.exit_node));
            }
            if !prefs.is_empty() && !self.dry_run() {
                let (control, token) = {
                    let st = self.lock();
                    (st.control, st.token.clone())
                };
                if let Some(control) = control {
                    control_json(
                        control,
                        token,
                        "POST",
                        "/prefs",
                        Some(V::Object(prefs)),
                        PREFS_TIMEOUT,
                    )
                    .await
                    .inspect_err(|e| {
                        self.lock().last_error = e.clone();
                    })?;
                    route_changed = true;
                }
            }
        }
        let (status, subnets_changed) = self.status_snapshot().await;
        Ok((status, route_changed || subnets_changed))
    }

    async fn login(&self) -> Result<(V, bool), String> {
        let _guard = self.op.lock().await;
        let (enabled, running) = {
            let mut st = self.lock();
            Self::prune_locked(&mut st);
            (st.config.enabled, st.running)
        };
        let mut route_changed = false;
        if !enabled || !running {
            {
                let mut st = self.lock();
                st.config.enabled = true;
                st.last_error.clear();
            }
            if let Err(e) = self.start_process().await {
                let mut st = self.lock();
                st.config.enabled = false;
                st.last_error = e.clone();
                return Err(e);
            }
            route_changed = true;
        }
        if self.dry_run() {
            self.lock().dry_logged_in = true;
            let (status, _) = self.status_snapshot().await;
            return Ok((status, route_changed));
        }
        let (control, token) = {
            let st = self.lock();
            (st.control, st.token.clone())
        };
        let Some(control) = control else {
            return Err("内置 Tailscale 小核未运行".into());
        };
        let body = control_json(
            control,
            token,
            "POST",
            "/login",
            Some(json!({})),
            LOGIN_TIMEOUT,
        )
        .await
        .inspect_err(|e| {
            self.lock().last_error = e.clone();
        })?;
        let (status, subnets_changed) = self.status_with(Some(body)).await;
        Ok((status, route_changed || subnets_changed))
    }

    async fn logout(&self) -> Result<(V, bool), String> {
        let _guard = self.op.lock().await;
        let (enabled, running) = {
            let mut st = self.lock();
            Self::prune_locked(&mut st);
            (st.config.enabled, st.running)
        };
        if !enabled || !running {
            return Err("内置 Tailscale 小核未启用".into());
        }
        if self.dry_run() {
            self.lock().dry_logged_in = false;
            let (status, _) = self.status_snapshot().await;
            return Ok((status, false));
        }
        let (control, token) = {
            let st = self.lock();
            (st.control, st.token.clone())
        };
        let Some(control) = control else {
            return Err("内置 Tailscale 小核未运行".into());
        };
        control_json(
            control,
            token,
            "POST",
            "/logout",
            Some(json!({})),
            STATUS_TIMEOUT,
        )
        .await?;
        let (status, changed) = self.status_snapshot().await;
        Ok((status, changed))
    }

    async fn ping(&self, target: &str) -> Result<V, String> {
        let target = target.trim();
        if target.is_empty()
            || target.len() > 256
            || target.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err("invalid ping target".into());
        }
        let (enabled, running, dry) = {
            let mut st = self.lock();
            Self::prune_locked(&mut st);
            (st.config.enabled, st.running, self.dry_run())
        };
        if !enabled {
            return Err("内置 Tailscale 小核未启用".into());
        }
        if !running {
            return Err("内置 Tailscale 小核未运行".into());
        }
        let (status, _) = self.status_snapshot().await;
        let ip = resolve_peer_ip(&status, target)
            .ok_or_else(|| format!("未找到匹配的 Tailnet 设备：{target}"))?;
        if dry {
            return Ok(json!({
                "ok": true,
                "ip": ip,
                "latencyMs": 1.25,
                "direct": true,
                "path": "直连 · dry-run",
                "isDirect": true,
                "endpoint": "dry-run",
                "derpRegion": "",
            }));
        }
        let (control, token) = {
            let st = self.lock();
            (st.control, st.token.clone())
        };
        let Some(control) = control else {
            return Err("内置 Tailscale 小核未运行".into());
        };
        let body = control_json(
            control,
            token,
            "POST",
            "/ping",
            Some(json!({"ip": ip})),
            PING_TIMEOUT,
        )
        .await?;
        let direct = body["direct"] == true;
        let latency = body["latencyMs"].as_f64().unwrap_or(0.0);
        let endpoint = body["endpoint"].as_str().unwrap_or("").to_owned();
        let derp = body["derpRegion"].as_str().unwrap_or("").to_owned();
        let path = if direct {
            if endpoint.is_empty() {
                "直连".to_owned()
            } else {
                format!("直连 · {endpoint}")
            }
        } else if derp.is_empty() {
            "DERP 中继".to_owned()
        } else {
            format!("DERP · {derp}")
        };
        Ok(json!({
            "ok": body["ok"].as_bool().unwrap_or(true),
            "ip": body["ip"].as_str().unwrap_or(&ip),
            "latencyMs": latency,
            "direct": direct,
            "path": path,
            "isDirect": direct,
            "endpoint": endpoint,
            "derpRegion": derp,
        }))
    }
}

#[derive(Default)]
struct ConfigUpdate {
    enabled: Option<bool>,
    hostname: Option<String>,
    control_url: Option<String>,
    accept_routes: Option<bool>,
    exit_node: Option<String>,
}

fn config_json(cfg: &Config) -> V {
    json!({
        "enabled": cfg.enabled,
        "hostname": cfg.hostname,
        "controlUrl": cfg.control_url,
        "acceptRoutes": cfg.accept_routes,
        "exitNode": cfg.exit_node,
        "exitNodeAllowLan": false,
        "magicDns": true,
        "advertiseExitNode": false,
        "splitMode": "hybrid",
    })
}

fn config_from_base(base: &Map<String, V>) -> V {
    let text = |key: &str| base.get(key).and_then(V::as_str).unwrap_or("").to_owned();
    json!({
        "enabled": true,
        "hostname": text("hostname"),
        "controlUrl": text("controlUrl"),
        "acceptRoutes": base.get("acceptRoutes").and_then(V::as_bool).unwrap_or(true),
        "exitNode": text("exitNode"),
        "exitNodeAllowLan": false,
        "magicDns": true,
        "advertiseExitNode": false,
        "splitMode": "hybrid",
    })
}

fn compat_peer(p: &V) -> V {
    let ips = p["ips"].as_array().cloned().unwrap_or_default();
    let ipv4 = ips
        .iter()
        .filter_map(V::as_str)
        .find(|s| s.parse::<Ipv4Addr>().is_ok())
        .unwrap_or("")
        .to_owned();
    let ipv6 = ips
        .iter()
        .filter_map(V::as_str)
        .find(|s| s.parse::<Ipv6Addr>().is_ok())
        .unwrap_or("")
        .to_owned();
    let name = p["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| p["dnsName"].as_str())
        .unwrap_or("")
        .to_owned();
    json!({
        "stableId": p["id"],
        "id": p["id"],
        "name": name,
        "fqdn": p["dnsName"],
        "os": p["os"],
        "online": p["online"] == true,
        "active": p["active"] == true,
        "exitNode": p["exitNode"] == true,
        "exitNodeOption": p["exitNodeOption"] == true,
        "relay": p["relay"],
        "curAddr": p["curAddr"],
        "rxBytes": p["rxBytes"],
        "txBytes": p["txBytes"],
        "self": false,
        "ip": ipv4,
        "ipv6": ipv6,
        "ips": p["ips"],
        "subnets": p["subnets"],
    })
}

fn peer_ips(peer: &V) -> Vec<String> {
    let mut ips = Vec::new();
    for key in ["ip", "ipv6"] {
        if let Some(ip) = peer[key].as_str().filter(|s| !s.is_empty()) {
            ips.push(ip.to_owned());
        }
    }
    if let Some(list) = peer["ips"].as_array() {
        for ip in list.iter().filter_map(V::as_str) {
            if !ips.iter().any(|known| known == ip) {
                ips.push(ip.to_owned());
            }
        }
    }
    ips
}

fn resolve_peer_ip(status: &V, target: &str) -> Option<String> {
    let target_ip = target.parse::<IpAddr>().ok();
    let lowered = target.to_ascii_lowercase();
    let mut candidates: Vec<&V> = Vec::new();
    if status["self"].is_object() {
        candidates.push(&status["self"]);
    }
    if let Some(peers) = status["peers"].as_array() {
        candidates.extend(peers.iter());
    }
    if let Some(peers) = status["devices"].as_array() {
        candidates.extend(peers.iter());
    }
    for peer in candidates {
        if !peer.is_object() {
            continue;
        }
        let ips = peer_ips(peer);
        if let Some(ip) = target_ip {
            if ips
                .iter()
                .any(|known| known.parse::<IpAddr>().ok() == Some(ip))
            {
                return Some(ip.to_string());
            }
            continue;
        }
        let matched = ["name", "fqdn", "stableId", "id"].iter().any(|key| {
            peer[key]
                .as_str()
                .is_some_and(|value| !value.is_empty() && value.to_ascii_lowercase() == lowered)
        });
        if matched && let Some(ip) = ips.iter().find(|ip| ip.parse::<IpAddr>().is_ok()) {
            return Some(ip.clone());
        }
    }
    None
}

fn valid_hostname(value: &str) -> bool {
    if value.is_empty() || value.len() > 63 {
        return false;
    }
    let bytes = value.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn valid_control_url(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    if value.len() > 256 || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(value) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() || url.host_str().is_none() {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" => matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "::1")),
        _ => false,
    }
}

fn valid_exit_node(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    if value.len() > 256 || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_' | '%' | '+'))
}

fn parse_config_body(body: &V) -> Result<ConfigUpdate, String> {
    let obj = body
        .as_object()
        .ok_or_else(|| "object required".to_string())?;
    if obj.is_empty() {
        return Err("no Tailscale config fields provided".into());
    }
    let mut update = ConfigUpdate::default();
    for (key, value) in obj {
        match key.as_str() {
            "enabled" => {
                update.enabled = Some(
                    value
                        .as_bool()
                        .ok_or_else(|| "enabled must be a boolean".to_string())?,
                );
            }
            "hostname" => {
                let text = value
                    .as_str()
                    .ok_or_else(|| "hostname must be a string".to_string())?;
                if !valid_hostname(text) {
                    return Err("invalid hostname".into());
                }
                update.hostname = Some(text.to_owned());
            }
            "controlUrl" => {
                let text = value
                    .as_str()
                    .ok_or_else(|| "controlUrl must be a string".to_string())?;
                if !valid_control_url(text) {
                    return Err("invalid controlUrl".into());
                }
                update.control_url = Some(text.to_owned());
            }
            "acceptRoutes" => {
                update.accept_routes = Some(
                    value
                        .as_bool()
                        .ok_or_else(|| "acceptRoutes must be a boolean".to_string())?,
                );
            }
            "exitNode" => {
                let text = value
                    .as_str()
                    .ok_or_else(|| "exitNode must be a string".to_string())?;
                if !valid_exit_node(text) {
                    return Err("invalid exitNode".into());
                }
                update.exit_node = Some(text.to_owned());
            }
            other => return Err(format!("unsupported Tailscale config field: {other}")),
        }
    }
    Ok(update)
}

fn parse_ping_body(body: &V) -> Result<String, String> {
    let obj = body
        .as_object()
        .ok_or_else(|| "object required".to_string())?;
    if obj.is_empty() {
        return Err("target required".into());
    }
    let mut target: Option<&str> = None;
    for (key, value) in obj {
        match key.as_str() {
            "target" | "ip" => {
                let text = value
                    .as_str()
                    .ok_or_else(|| format!("{key} must be a string"))?;
                if target.is_none() || key == "target" {
                    target = Some(text);
                }
            }
            other => return Err(format!("unsupported ping field: {other}")),
        }
    }
    let target = target.map(str::trim).unwrap_or("");
    if target.is_empty() {
        return Err("target required".into());
    }
    Ok(target.to_owned())
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    let mut filled = false;
    if let Ok(mut file) = File::open("/dev/urandom")
        && file.read_exact(&mut bytes).is_ok()
    {
        filled = true;
    }
    if !filled {
        use std::hash::{Hash, Hasher};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let seed = format!(
            "{}:{}:{}",
            std::process::id(),
            now.as_nanos(),
            now.subsec_nanos()
        );
        for (index, chunk) in bytes.chunks_mut(8).enumerate() {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            (index, &seed).hash(&mut hasher);
            let value = hasher.finish().to_le_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
    }
    let mut out = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

struct Spawned {
    child: Child,
    control: SocketAddr,
    socks: SocketAddr,
    token: String,
}

fn spawn_helper(
    bin: PathBuf,
    state_dir: PathBuf,
    cfg: Config,
    token: String,
) -> Result<Spawned, String> {
    fs::create_dir_all(&state_dir).map_err(|e| format!("无法创建 Tailscale 状态目录: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700));
    }
    let mut command = Command::new(&bin);
    command
        .env("LUMI_TSNET_TOKEN", &token)
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--control")
        .arg("127.0.0.1:0")
        .arg("--socks")
        .arg("127.0.0.1:0")
        .arg("--hostname")
        .arg(&cfg.hostname)
        .arg(format!("--accept-routes={}", cfg.accept_routes));
    if !cfg.control_url.is_empty() {
        command.arg("--control-url").arg(&cfg.control_url);
    }
    if !cfg.exit_node.is_empty() {
        command.arg("--exit-node").arg(&cfg.exit_node);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if cfg!(windows) {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("无法启动内置 Tailscale 小核: {e}"))?;
    let diagnostics = child.stderr.take().map(|stderr| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(drain_diagnostics(stderr));
        });
        rx
    });
    let (control, socks) = match wait_ready(&mut child) {
        Ok(addresses) => addresses,
        Err(mut error) => {
            if let Ok(Some(status)) = child.try_wait() {
                error.push_str(&format!("（{status}）"));
            } else {
                kill_wait(&mut child);
            }
            if let Some(rx) = diagnostics
                && let Ok(Some(hint)) = rx.recv_timeout(Duration::from_millis(200))
            {
                error.push_str(" · ");
                error.push_str(hint);
            }
            return Err(error);
        }
    };
    Ok(Spawned {
        child,
        control,
        socks,
        token,
    })
}

// Never return raw tsnet logs: even ordinary startup messages can include
// authorization URLs, paths, hostnames or keys. Keep draining after readiness
// so a long-running helper cannot block on a full stderr pipe.
fn drain_diagnostics(mut stderr: impl Read) -> Option<&'static str> {
    let mut tail = [0u8; DIAGNOSTIC_LIMIT];
    let mut buf = [0u8; 1024];
    loop {
        match stderr.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                tail.copy_within(n.., 0);
                tail[DIAGNOSTIC_LIMIT - n..].copy_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    diagnostic_hint(&String::from_utf8_lossy(&tail))
}

fn diagnostic_hint(text: &str) -> Option<&'static str> {
    let text = text[..text.floor_char_boundary(DIAGNOSTIC_LIMIT)].to_ascii_lowercase();
    [
        (
            "access is denied",
            "访问被拒绝，请检查状态目录权限和安全软件",
        ),
        ("permission denied", "权限不足，请检查状态目录和安全软件"),
        (
            "being used by another process",
            "状态文件被占用，请关闭其他实例后重试",
        ),
        (
            "creating state directory",
            "无法设置状态目录权限，请检查文件系统和访问权限",
        ),
        ("state dir", "无法初始化状态目录，请检查写入权限"),
        ("logpolicy.", "无法读写 tsnet 日志配置"),
        ("creating filch", "无法打开 tsnet 日志文件"),
        ("listen control", "无法监听本地控制端口"),
        ("socks: listen", "无法监听本地 SOCKS5 端口"),
        ("deadline exceeded", "连接超时，请检查网络"),
        ("no such host", "域名解析失败，请检查 DNS"),
        ("x509:", "证书验证失败，请检查系统时间和网络"),
        ("tsnet local client", "tsnet 本地客户端初始化失败"),
        ("start tsnet", "tsnet 初始化失败，请检查状态目录和网络"),
        ("panic:", "小核运行时异常"),
    ]
    .into_iter()
    .find_map(|(pattern, hint)| text.contains(pattern).then_some(hint))
}

fn wait_ready(child: &mut Child) -> Result<(SocketAddr, SocketAddr), String> {
    const MAX_READY: u64 = 4096;
    let stdout = child
        .stdout
        .take()
        .ok_or("内置 Tailscale 小核缺少就绪输出")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let mut reader = BufReader::new(stdout.take(MAX_READY + 1));
        let _ = tx.send(reader.read_line(&mut line).map(|_| line));
    });
    let line = rx
        .recv_timeout(READY_TIMEOUT)
        .map_err(|_| "等待内置 Tailscale 小核就绪超时（10 秒）")?
        .map_err(|e| format!("读取内置 Tailscale 小核就绪输出失败: {e}"))?;
    if line.is_empty() {
        return Err("内置 Tailscale 小核在就绪前退出".into());
    }
    if line.len() > MAX_READY as usize {
        return Err("内置 Tailscale 小核就绪输出过大".into());
    }
    let ready: V =
        serde_json::from_str(line.trim()).map_err(|_| "内置 Tailscale 小核就绪输出无效")?;
    if ready["ready"] != true {
        return Err("内置 Tailscale 小核未就绪".into());
    }
    let parse_addr = |key: &str| -> Result<SocketAddr, String> {
        let raw = ready[key]
            .as_str()
            .ok_or_else(|| format!("内置 Tailscale 小核缺少 {key}"))?;
        let addr: SocketAddr = raw
            .parse()
            .map_err(|_| format!("内置 Tailscale 小核 {key} 无效"))?;
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err(format!("内置 Tailscale 小核 {key} 必须为本机非零端口"));
        }
        Ok(addr)
    };
    Ok((parse_addr("controlAddr")?, parse_addr("socksAddr")?))
}

fn kill_wait(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn reap_child(child: &mut Child, grace: Duration) {
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(40)),
            _ => break,
        }
    }
    kill_wait(child);
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<V, String> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("连接内置 Tailscale 小核失败: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let payload = body.unwrap_or("");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nContent-Type: application/json\r\nConnection: close\r\n"
    );
    if !token.is_empty() {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str(&format!(
        "Content-Length: {}\r\n\r\n{payload}",
        payload.len()
    ));
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("写入内置 Tailscale 小核请求失败: {e}"))?;
    let _ = stream.flush();
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
                if buffer.len() > 2 * 1024 * 1024 {
                    return Err("内置 Tailscale 小核响应过大".into());
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("读取内置 Tailscale 小核响应失败: {e}")),
        }
    }
    parse_http(&buffer).map_err(|error| {
        if cfg!(windows) && matches!(path, "/login" | "/status") {
            let action = if path == "/login" {
                "登录"
            } else {
                "读取状态"
            };
            let hint = diagnostic_hint(&error).unwrap_or("请检查小核状态和网络后重试");
            format!("Tailscale {action}失败 · {hint}")
        } else {
            error
        }
    })
}

fn parse_http(buffer: &[u8]) -> Result<V, String> {
    let split = buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "内置 Tailscale 小核响应不完整".to_string())?;
    let head = String::from_utf8_lossy(&buffer[..split]);
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "内置 Tailscale 小核状态行无效".to_string())?;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }
    let raw = &buffer[split + 4..];
    let body = if chunked {
        decode_chunked(raw)?
    } else {
        raw.to_vec()
    };
    let text =
        String::from_utf8(body).map_err(|_| "内置 Tailscale 小核响应不是 UTF-8".to_string())?;
    let value: V = if text.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&text).map_err(|e| format!("内置 Tailscale 小核 JSON 无效: {e}"))?
    };
    if (200..300).contains(&status) {
        Ok(value)
    } else {
        let message = value["error"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| format!("HTTP {status}"));
        Err(message)
    }
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| "chunked 响应不完整".to_string())?;
        let size_line = String::from_utf8_lossy(&data[..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(size_hex, 16).map_err(|_| "chunked 响应大小无效".to_string())?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 || &data[size..size + 2] != b"\r\n" {
            return Err("chunked 响应长度无效".into());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

async fn control_json(
    control: SocketAddr,
    token: String,
    method: &'static str,
    path: &'static str,
    body: Option<V>,
    timeout: Duration,
) -> Result<V, String> {
    tokio::task::spawn_blocking(move || {
        let payload = body.map(|value| value.to_string());
        http_request(control, method, path, &token, payload.as_deref(), timeout)
    })
    .await
    .map_err(|e| format!("内置 Tailscale 请求任务失败: {e}"))?
}

async fn manager_for_shared(shared: &crate::Shared) -> Arc<TailscaleManager> {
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

async fn status_route(ApiState(shared): ApiState<crate::Shared>) -> Json<V> {
    let manager = manager_for_shared(&shared).await;
    let (status, changed) = manager.status_snapshot().await;
    if changed {
        refresh_worker(&shared).await;
    }
    Json(status)
}

async fn config_route(ApiState(shared): ApiState<crate::Shared>, Json(body): Json<V>) -> Reply {
    let update = parse_config_body(&body).map_err(|e| failure(StatusCode::BAD_REQUEST, e))?;
    let manager = manager_for_shared(&shared).await;
    match manager.apply_config(update).await {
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
    match manager.login().await {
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
    match manager.logout().await {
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
    match manager.ping(&target).await {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn startup_diagnostics_are_bounded_and_never_echo_helper_output() {
        let sensitive = "LUMI_TSNET_TOKEN=private\nhttps://login.tailscale.com/a/private\n";
        assert_eq!(drain_diagnostics(sensitive.as_bytes()), None);
        let logs = format!(
            "permission denied{}{}server: start tsnet: Access is denied.",
            "x".repeat(65536),
            sensitive
        );
        let hint = drain_diagnostics(logs.as_bytes()).unwrap();
        assert_eq!(hint, "访问被拒绝，请检查状态目录权限和安全软件");
        assert_eq!(
            drain_diagnostics(format!("panic:{}", "x".repeat(4096)).as_bytes()),
            None
        );
    }

    #[tokio::test]
    async fn startup_failure_survives_rollback_until_explicit_disable() {
        let dir = tempfile::tempdir().unwrap();
        let manager = TailscaleManager::with_options(
            dir.path().to_owned(),
            false,
            Some(dir.path().join(BIN_NAME)),
        );
        let error = manager.ensure_enabled_and_running().await.unwrap_err();
        let (status, _) = manager.status_snapshot().await;
        assert_eq!(status["enabled"], false);
        assert_eq!(status["running"], false);
        assert_eq!(status["error"], error);
        assert_eq!(status["message"], error);
        assert!(error.contains(BIN_NAME));
        assert!(manager.route_config().is_none());
        let (status, _) = manager
            .apply_config(ConfigUpdate {
                enabled: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(status.get("error").is_none());
        assert_eq!(status["message"], DISABLED_MESSAGE);
    }

    #[test]
    fn config_persists_enabled_preference_and_ignores_corrupt_files() {
        let dir = std::env::temp_dir().join(format!("lumi-ts-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!load_config(&dir).enabled);
        let cfg = Config {
            enabled: true,
            hostname: "lumi-01".into(),
            control_url: "https://control.example".into(),
            accept_routes: false,
            exit_node: "100.64.0.9".into(),
        };
        save_config(&dir, &cfg);
        let loaded = load_config(&dir);
        assert!(loaded.enabled);
        assert_eq!(loaded.hostname, "lumi-01");
        assert_eq!(loaded.control_url, "https://control.example");
        assert!(!loaded.accept_routes);
        assert_eq!(loaded.exit_node, "100.64.0.9");
        std::fs::write(dir.join("tailscale.json"), "not json").unwrap();
        assert!(!load_config(&dir).enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_validation_rejects_invalid_values() {
        assert!(parse_config_body(&json!({})).is_err());
        assert!(parse_config_body(&json!({"enabled": "yes"})).is_err());
        assert!(parse_config_body(&json!({"unknown": true})).is_err());
        let long = "a".repeat(64);
        for hostname in ["", "-lumi", "lumi-", "a b", "a_b", long.as_str()] {
            assert!(
                parse_config_body(&json!({"hostname": hostname})).is_err(),
                "hostname {hostname}"
            );
        }
        assert!(parse_config_body(&json!({"hostname": "lumi-01"})).is_ok());
        for url in [
            "ftp://example.com",
            "http://example.com",
            "https://user:pw@example.com",
            "https://",
            "not a url",
        ] {
            assert!(
                parse_config_body(&json!({"controlUrl": url})).is_err(),
                "controlUrl {url}"
            );
        }
        assert!(parse_config_body(&json!({"controlUrl": "https://control.example"})).is_ok());
        assert!(parse_config_body(&json!({"controlUrl": "http://127.0.0.1:8080"})).is_ok());
        assert!(
            parse_config_body(&json!({
                "enabled": true, "hostname": "lumi", "acceptRoutes": false, "exitNode": "100.64.0.9"
            }))
            .is_ok()
        );
        assert!(parse_config_body(&json!({"exitNode": "bad value"})).is_err());
        assert!(parse_config_body(&json!({"exitNode": 12})).is_err());
        assert!(parse_ping_body(&json!({})).is_err());
        assert!(parse_ping_body(&json!({"target": "  "})).is_err());
        assert!(parse_ping_body(&json!({"target": 1})).is_err());
        assert!(parse_ping_body(&json!({"target": "a", "extra": 1})).is_err());
        assert_eq!(
            parse_ping_body(&json!({"target": "node.ts.net"})).unwrap(),
            "node.ts.net"
        );
    }

    #[test]
    fn http_response_parsing_handles_content_length_and_chunked() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ready\":1}";
        assert_eq!(parse_http(plain).unwrap(), json!({"ready": 1}));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"ok\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(parse_http(chunked).unwrap(), json!({"ok": 1}));
        let error = b"HTTP/1.1 502 Bad Gateway\r\n\r\n{\"error\":\"boom\"}";
        assert_eq!(parse_http(error).unwrap_err(), "boom");
    }

    #[test]
    fn peer_resolution_matches_names_and_addresses() {
        let status = json!({
            "self": {
                "self": true, "name": "lumi", "fqdn": "lumi.tail.ts.net",
                "ip": "100.64.0.1", "ipv6": "", "ips": ["100.64.0.1"]
            },
            "peers": [
                {
                    "stableId": "n1", "name": "nas", "fqdn": "nas.tail.ts.net",
                    "ip": "100.64.0.2", "ipv6": "fd7a:115c:a1e0::2",
                    "ips": ["100.64.0.2", "fd7a:115c:a1e0::2"]
                }
            ]
        });
        assert_eq!(
            resolve_peer_ip(&status, "nas").as_deref(),
            Some("100.64.0.2")
        );
        assert_eq!(
            resolve_peer_ip(&status, "NAS.TAIL.TS.NET").as_deref(),
            Some("100.64.0.2")
        );
        assert_eq!(
            resolve_peer_ip(&status, "100.64.0.2").as_deref(),
            Some("100.64.0.2")
        );
        assert_eq!(
            resolve_peer_ip(&status, "fd7a:115c:a1e0::2").as_deref(),
            Some("fd7a:115c:a1e0::2")
        );
        assert_eq!(
            resolve_peer_ip(&status, "n1").as_deref(),
            Some("100.64.0.2")
        );
        assert!(resolve_peer_ip(&status, "missing").is_none());
        assert!(resolve_peer_ip(&status, "100.64.0.99").is_none());
    }

    #[test]
    fn routing_info_disabled_and_dry_run_lifecycle() {
        let dir = env::temp_dir().join(format!(
            "lumi-tailscale-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let manager = TailscaleManager::with_options(dir, true, None);
        // Disabled snapshot shape and exact message.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (status, changed) = manager.status_snapshot().await;
            assert!(!changed);
            assert_eq!(status["enabled"], false);
            assert_eq!(status["embedded"], true);
            assert_eq!(status["available"], true);
            assert_eq!(status["installed"], true);
            assert_eq!(status["running"], false);
            assert_eq!(status["backendState"], "Stopped");
            assert_eq!(status["message"], DISABLED_MESSAGE);
            assert!(manager.route_config().is_none());

            // Enable in dry-run: synthetic running status + routing config.
            let (status, changed) = manager
                .apply_config(ConfigUpdate {
                    enabled: Some(true),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(changed);
            assert_eq!(status["enabled"], true);
            assert_eq!(status["running"], true);
            assert_eq!(status["backendState"], "Running");
            assert_eq!(status["loggedIn"], true);
            assert_eq!(status["tailscaleIPs"], json!(["100.64.0.1"]));
            let socks = status["socksAddr"].as_str().unwrap().to_owned();
            assert!(socks.starts_with("127.0.0.1:"));
            let route = manager.route_config().expect("route config when running");
            assert_eq!(route.socks_addr, socks);
            assert!(route.subnets.is_empty());
            manager.lock().advertised_subnets = vec!["192.168.5.0/24".into()];
            assert_eq!(manager.route_config().unwrap().subnets.len(), 1);
            manager.lock().config.accept_routes = false;
            assert!(manager.route_config().unwrap().subnets.is_empty());

            // Ping resolves the synthetic self peer.
            let ping = manager.ping("100.64.0.1").await.unwrap();
            assert_eq!(ping["ok"], true);
            assert_eq!(ping["ip"], "100.64.0.1");
            assert_eq!(ping["direct"], true);
            assert!(ping["latencyMs"].as_f64().unwrap() > 0.0);

            // Disable stops and clears routing; logout while stopped conflicts.
            let (status, changed) = manager
                .apply_config(ConfigUpdate {
                    enabled: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(changed);
            assert_eq!(status["enabled"], false);
            assert_eq!(status["running"], false);
            assert!(manager.route_config().is_none());
            assert!(manager.logout().await.is_err());
        });
    }
}
