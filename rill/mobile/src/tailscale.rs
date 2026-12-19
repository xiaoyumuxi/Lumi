//! Embedded `lumi-tailscale` (userspace tsnet) lifecycle manager for Android.
//!
//! Spawns `liblumi_tailscale.so` from the app's `nativeLibraryDir` as a child
//! process with a loopback control API (authenticated via `LUMI_TSNET_TOKEN`)
//! and a loopback SOCKS5 proxy. Android `ConnectivityManager` snapshots are
//! pushed to `POST /networks` so Android 11+ SELinux netlink restrictions do
//! not block `tsnet`.
use crate::store;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Mutex, OnceLock, mpsc},
    thread,
    time::Duration,
};
use tempfile::NamedTempFile;

const CONFIG_FILE: &str = "tailscale.json";
const STATE_DIR_NAME: &str = "tailscale-state";
const BIN_NAME: &str = "liblumi_tailscale.so";
const DEFAULT_HOSTNAME: &str = "lumi-android";
const READY_TIMEOUT: Duration = Duration::from_secs(12);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const LOGIN_TIMEOUT: Duration = Duration::from_secs(14);
const NET_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Debug)]
pub struct TailscaleConfig {
    pub enabled: bool,
    pub hostname: String,
    pub control_url: String,
    pub accept_routes: bool,
    pub exit_node: String,
}

impl Default for TailscaleConfig {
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

#[derive(Clone, Debug)]
pub struct TailscaleRoute {
    pub socks_addr: String,
    pub accept_routes: bool,
    pub exit_node: bool,
    pub advertised_subnets: Vec<String>,
}

struct RunningHelper {
    child: Child,
    control_addr: String,
    socks_addr: String,
    token: String,
    advertised_subnets: Vec<String>,
    exit_node_active: bool,
    accept_routes: bool,
}

#[derive(Default)]
struct State {
    native_lib_dir: Option<PathBuf>,
    last_networks: Option<String>,
    helper: Option<RunningHelper>,
    last_error: String,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(State::default()))
}

fn http_client(timeout: Duration) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .build()
        .map_err(|_| "无法创建本地控制客户端".into())
}

fn random_token() -> String {
    use std::io::Read;
    let mut buf = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom")
        && f.read_exact(&mut buf).is_ok()
    {
        return buf.iter().map(|b| format!("{b:02x}")).collect();
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:032x}{:032x}", std::process::id())
}

pub fn set_native_lib_dir(dir: PathBuf) {
    if let Ok(mut st) = state().lock() {
        st.native_lib_dir = Some(dir);
    }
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

pub fn find_binary() -> Option<PathBuf> {
    if let Some(raw) = std::env::var_os("LUMI_TAILSCALE_BIN") {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(st) = state().lock()
        && let Some(dir) = &st.native_lib_dir
    {
        let p = dir.join(BIN_NAME);
        if p.is_file() {
            return Some(p);
        }
    }
    find_binary_in_maps()
}

pub fn load_config(dir: &Path) -> TailscaleConfig {
    let mut cfg = TailscaleConfig::default();
    let Ok(root) = store::private_dir(dir) else {
        return cfg;
    };
    let path = root.join(CONFIG_FILE);
    let Ok(bytes) = fs::read(&path) else {
        return cfg;
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return cfg;
    };
    if let Some(b) = v["enabled"].as_bool() {
        cfg.enabled = b;
    }
    if let Some(s) = v["hostname"].as_str()
        && !s.trim().is_empty()
    {
        cfg.hostname = s.trim().to_owned();
    }
    if let Some(s) = v["controlUrl"].as_str() {
        cfg.control_url = s.trim().to_owned();
    }
    if let Some(b) = v["acceptRoutes"].as_bool() {
        cfg.accept_routes = b;
    }
    if let Some(s) = v["exitNode"].as_str() {
        cfg.exit_node = s.trim().to_owned();
    }
    cfg
}

pub fn save_config(dir: &Path, cfg: &TailscaleConfig) -> Result<(), String> {
    let root = store::private_dir(dir)?;
    let data = serde_json::to_vec(&json!({
        "enabled": cfg.enabled,
        "hostname": cfg.hostname,
        "controlUrl": cfg.control_url,
        "acceptRoutes": cfg.accept_routes,
        "exitNode": cfg.exit_node,
    }))
    .map_err(|_| "无法序列化 Tailscale 配置")?;
    let mut tmp = NamedTempFile::new_in(&root).map_err(|_| "无法保存 Tailscale 配置")?;
    tmp.write_all(&data).map_err(|_| "无法写入 Tailscale 配置")?;
    tmp.as_file()
        .sync_all()
        .map_err(|_| "无法落盘 Tailscale 配置")?;
    tmp.persist(root.join(CONFIG_FILE))
        .map_err(|_| "无法更新 Tailscale 配置")?;
    Ok(())
}

fn prune_locked(st: &mut State) {
    if let Some(h) = st.helper.as_mut()
        && let Ok(Some(status)) = h.child.try_wait()
    {
        st.last_error = format!("内置 Tailscale 小核已退出（{status}）");
        st.helper = None;
    }
}

fn post_networks(control_addr: &str, token: &str, snapshot: &str) {
    let Ok(client) = http_client(NET_TIMEOUT) else {
        return;
    };
    let _ = client
        .post(format!("http://{control_addr}/networks"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(snapshot.to_owned())
        .send();
}

pub fn update_networks(snapshot: String) {
    let target = {
        let Ok(mut st) = state().lock() else {
            return;
        };
        st.last_networks = Some(snapshot.clone());
        prune_locked(&mut st);
        st.helper
            .as_ref()
            .map(|h| (h.control_addr.clone(), h.token.clone()))
    };
    if let Some((addr, token)) = target {
        thread::spawn(move || post_networks(&addr, &token, &snapshot));
    }
}

fn stop_helper_locked(st: &mut State) {
    let Some(mut h) = st.helper.take() else {
        return;
    };
    let addr = h.control_addr.clone();
    let token = h.token.clone();
    if let Ok(client) = http_client(Duration::from_secs(2)) {
        let _ = client
            .post(format!("http://{addr}/stop"))
            .header("Authorization", format!("Bearer {token}"))
            .send();
    }
    for _ in 0..20 {
        if let Ok(Some(_)) = h.child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = h.child.kill();
    let _ = h.child.wait();
}

fn start_helper(dir: &Path, cfg: &TailscaleConfig) -> Result<(), String> {
    let bin = find_binary().ok_or_else(|| {
        "未找到内置 Tailscale 小核（liblumi_tailscale.so），请重新安装完整 APK".to_owned()
    })?;
    let root = store::private_dir(dir)?;
    let state_dir = root.join(STATE_DIR_NAME);
    fs::create_dir_all(&state_dir).map_err(|_| "无法创建 Tailscale 状态目录")?;

    let token = random_token();
    // tsnet's netmon reads interfaces synchronously during startup; hand it the
    // latest ConnectivityManager snapshot before spawning so the first link
    // state already has a default route.
    let seeded = state()
        .lock()
        .ok()
        .and_then(|st| st.last_networks.clone());
    let mut cmd = Command::new(&bin);
    cmd.arg("--state-dir")
        .arg(&state_dir)
        .arg("--control")
        .arg("127.0.0.1:0")
        .arg("--socks")
        .arg("127.0.0.1:0")
        .arg("--hostname")
        .arg(if cfg.hostname.is_empty() {
            DEFAULT_HOSTNAME
        } else {
            &cfg.hostname
        })
        .arg(format!("--accept-routes={}", cfg.accept_routes));
    if !cfg.control_url.is_empty() {
        cmd.arg("--control-url").arg(&cfg.control_url);
    }
    if !cfg.exit_node.is_empty() {
        cmd.arg("--exit-node").arg(&cfg.exit_node);
    }
    if let Some(snap) = &seeded {
        cmd.env("LUMI_TSNET_NETWORKS", snap);
    }
    cmd.env("LUMI_TSNET_TOKEN", &token)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("无法启动内置 Tailscale 小核：{e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "无法读取 Tailscale 小核输出".to_owned())?;

    let (tx, rx) = mpsc::sync_channel::<Result<(String, String), String>>(1);
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let res = match reader.read_line(&mut line) {
            Ok(0) => Err("Tailscale 小核未就绪即退出".into()),
            Ok(_) => serde_json::from_str::<Value>(line.trim())
                .map_err(|_| "Tailscale 小核就绪输出无效".to_owned())
                .and_then(|v| {
                    let ctrl = v["controlAddr"]
                        .as_str()
                        .ok_or_else(|| "缺少 controlAddr".to_owned())?;
                    let socks = v["socksAddr"]
                        .as_str()
                        .ok_or_else(|| "缺少 socksAddr".to_owned())?;
                    Ok((ctrl.to_owned(), socks.to_owned()))
                }),
            Err(e) => Err(format!("读取 Tailscale 小核输出失败：{e}")),
        };
        let _ = tx.send(res);
        // Drain any remaining stdout so the child never blocks on a full pipe.
        let mut sink = String::new();
        while reader.read_line(&mut sink).is_ok_and(|n| n > 0) {
            sink.clear();
        }
    });

    let (control_addr, socks_addr) = match rx.recv_timeout(READY_TIMEOUT) {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            if let Ok(mut st) = state().lock() {
                st.last_error = e.clone();
            }
            return Err(e);
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let msg = "等待内置 Tailscale 小核启动超时".to_owned();
            if let Ok(mut st) = state().lock() {
                st.last_error = msg.clone();
            }
            return Err(msg);
        }
    };

    let snapshot = {
        let mut st = state().lock().map_err(|_| "内部锁异常")?;
        stop_helper_locked(&mut st);
        st.last_error.clear();
        st.helper = Some(RunningHelper {
            child,
            control_addr: control_addr.clone(),
            socks_addr,
            token: token.clone(),
            advertised_subnets: Vec::new(),
            exit_node_active: !cfg.exit_node.is_empty(),
            accept_routes: cfg.accept_routes,
        });
        st.last_networks.clone()
    };
    if let Some(snap) = snapshot
        && seeded.as_deref() != Some(snap.as_str())
    {
        post_networks(&control_addr, &token, &snap);
    }
    Ok(())
}

pub fn ensure_running_if_enabled(dir: &Path) -> Result<(), String> {
    let cfg = load_config(dir);
    if !cfg.enabled {
        return Ok(());
    }
    let already_running = {
        let mut st = state().lock().map_err(|_| "内部锁异常")?;
        prune_locked(&mut st);
        st.helper.is_some()
    };
    if !already_running {
        start_helper(dir, &cfg)?;
    }
    Ok(())
}

pub fn ensure_running(dir: &Path) -> Result<(), String> {
    let mut cfg = load_config(dir);
    if !cfg.enabled {
        cfg.enabled = true;
        save_config(dir, &cfg)?;
    }
    ensure_running_if_enabled(dir)
}

pub fn stop_and_disable(dir: &Path) {
    let mut cfg = load_config(dir);
    if cfg.enabled {
        cfg.enabled = false;
        let _ = save_config(dir, &cfg);
    }
    if let Ok(mut st) = state().lock() {
        stop_helper_locked(&mut st);
        st.last_error.clear();
    }
}

pub fn active_route() -> Option<TailscaleRoute> {
    let mut st = state().lock().ok()?;
    prune_locked(&mut st);
    let h = st.helper.as_ref()?;
    Some(TailscaleRoute {
        socks_addr: h.socks_addr.clone(),
        accept_routes: h.accept_routes,
        exit_node: h.exit_node_active,
        advertised_subnets: h.advertised_subnets.clone(),
    })
}

fn call_helper(
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
    timeout: Duration,
) -> Result<Value, String> {
    let (addr, token) = {
        let mut st = state().lock().map_err(|_| "内部锁异常")?;
        prune_locked(&mut st);
        let h = st
            .helper
            .as_ref()
            .ok_or_else(|| "内置 Tailscale 小核未运行".to_owned())?;
        (h.control_addr.clone(), h.token.clone())
    };
    let client = http_client(timeout)?;
    let mut req = client
        .request(method, format!("http://{addr}{path}"))
        .header("Authorization", format!("Bearer {token}"));
    if let Some(payload) = body {
        req = req
            .header("Content-Type", "application/json")
            .body(payload.to_string());
    }
    let resp = req
        .send()
        .map_err(|e| format!("与 Tailscale 小核通信失败：{e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .map_err(|_| "读取 Tailscale 小核响应失败".to_owned())?;
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"error": text}));
    if !status.is_success() {
        let msg = value["error"]
            .as_str()
            .unwrap_or("Tailscale 小核返回错误")
            .to_owned();
        return Err(msg);
    }
    if let Ok(mut st) = state().lock()
        && let Some(h) = st.helper.as_mut()
    {
        if let Some(subnets) = value["advertisedSubnets"].as_array() {
            h.advertised_subnets = subnets
                .iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect();
        }
        if let Some(en) = value["exitNode"].as_str() {
            h.exit_node_active = !en.is_empty();
        }
        if let Some(ar) = value["acceptRoutes"].as_bool() {
            h.accept_routes = ar;
        }
    }
    Ok(value)
}

pub fn status_json(dir: &Path) -> Value {
    let cfg = load_config(dir);
    let installed = find_binary().is_some();
    let (running, last_error) = {
        let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
        prune_locked(&mut st);
        (st.helper.is_some(), st.last_error.clone())
    };
    if running
        && let Ok(mut live) = call_helper(reqwest::Method::GET, "/status", None, HTTP_TIMEOUT)
    {
        live["enabled"] = json!(cfg.enabled);
        live["installed"] = json!(true);
        live["embedded"] = json!(true);
        return live;
    }
    json!({
        "installed": installed,
        "embedded": true,
        "enabled": cfg.enabled,
        "running": false,
        "backendState": if cfg.enabled { "Starting" } else { "Stopped" },
        "loggedIn": false,
        "authUrl": "",
        "hostname": cfg.hostname,
        "dnsName": "",
        "tailnet": "",
        "magicDnsSuffix": "",
        "tailscaleIPs": [],
        "socksAddr": "",
        "exitNode": cfg.exit_node,
        "acceptRoutes": cfg.accept_routes,
        "controlUrl": cfg.control_url,
        "advertisedSubnets": [],
        "peers": [],
        "error": last_error,
    })
}

pub fn apply_config(dir: &Path, q: &Value) -> Result<Value, String> {
    let mut cfg = load_config(dir);
    let prev_control = cfg.control_url.clone();
    let prev_hostname = cfg.hostname.clone();
    if let Some(v) = q["enabled"].as_bool() {
        cfg.enabled = v;
    }
    if let Some(v) = q["hostname"].as_str() {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            cfg.hostname = trimmed.to_owned();
        }
    }
    if let Some(v) = q["controlUrl"].as_str() {
        cfg.control_url = v.trim().to_owned();
    }
    if let Some(v) = q["acceptRoutes"].as_bool() {
        cfg.accept_routes = v;
    }
    if let Some(v) = q["exitNode"].as_str() {
        cfg.exit_node = v.trim().to_owned();
    }
    save_config(dir, &cfg)?;

    if !cfg.enabled {
        if let Ok(mut st) = state().lock() {
            stop_helper_locked(&mut st);
            st.last_error.clear();
        }
        return Ok(status_json(dir));
    }

    let need_restart = {
        let mut st = state().lock().map_err(|_| "内部锁异常")?;
        prune_locked(&mut st);
        st.helper.is_none() || prev_control != cfg.control_url
    };
    if need_restart {
        start_helper(dir, &cfg)?;
    } else {
        let mut body = json!({
            "acceptRoutes": cfg.accept_routes,
            "exitNode": cfg.exit_node,
        });
        if prev_hostname != cfg.hostname {
            body["hostname"] = json!(cfg.hostname);
        }
        let _ = call_helper(reqwest::Method::POST, "/prefs", Some(body), HTTP_TIMEOUT)?;
    }
    Ok(status_json(dir))
}

pub fn login(dir: &Path) -> Result<Value, String> {
    let mut cfg = load_config(dir);
    if !cfg.enabled {
        cfg.enabled = true;
        save_config(dir, &cfg)?;
    }
    ensure_running_if_enabled(dir)?;
    let mut res = call_helper(reqwest::Method::POST, "/login", None, LOGIN_TIMEOUT)?;
    res["enabled"] = json!(true);
    res["installed"] = json!(true);
    res["embedded"] = json!(true);
    Ok(res)
}

pub fn logout(dir: &Path) -> Result<Value, String> {
    let _ = call_helper(reqwest::Method::POST, "/logout", None, HTTP_TIMEOUT)?;
    Ok(status_json(dir))
}

pub fn ping(ip: &str) -> Result<Value, String> {
    call_helper(
        reqwest::Method::POST,
        "/ping",
        Some(json!({"ip": ip.trim()})),
        Duration::from_secs(7),
    )
}
