//! Optional bridge to the system client. No daemon management or persistent preferences.
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::{get, patch, post},
};
use serde_json::{Value as V, json};
use std::{
    net::IpAddr,
    path::Path,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncReadExt,
    process::Command,
    sync::{Mutex, watch},
    time::timeout,
};

type Error = (StatusCode, Json<V>);
type Reply = Result<Json<V>, Error>;
type Shared = Arc<Bridge>;
const DISABLED: &str = "Lumi integration is off. System Tailscale is unchanged.";
const UNSUPPORTED: &str =
    "Opening the official Tailscale app is unsupported here. Open it manually.";
const FAILED: &str = "Cannot read Tailscale status. Check the official client.";

fn error(code: StatusCode, message: &'static str) -> Error {
    (code, Json(json!({"error":message})))
}

#[derive(Default)]
struct Session {
    cache: Mutex<Option<(Instant, V)>>,
}

struct Bridge {
    session: watch::Sender<Option<Arc<Session>>>,
    // Shared across enable cycles, including cancelled requests.
    limits: Mutex<Limits>,
}

#[derive(Default)]
struct Limits {
    probe: Option<Instant>,
    ping: Option<Instant>,
    login: Option<Instant>,
    logout: Option<Instant>,
}

pub(crate) fn routes() -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/config", patch(config))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/ping", post(ping))
        .layer(DefaultBodyLimit::max(1024))
        .with_state(Arc::new(Bridge {
            session: watch::channel(None).0,
            limits: Mutex::default(),
        }))
}

fn reserve(last: &mut Option<Instant>, interval: Duration) -> Result<(), Error> {
    if last.is_some_and(|at| at.elapsed() < interval) {
        return Err(error(StatusCode::TOO_MANY_REQUESTS, "Please retry later."));
    }
    *last = Some(Instant::now());
    Ok(())
}

fn cli() -> Option<&'static str> {
    if cfg!(test) {
        return None;
    }
    let paths: &[&str] = if cfg!(target_os = "macos") {
        &[
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
            "/opt/homebrew/bin/tailscale",
            "/usr/local/bin/tailscale",
        ]
    } else if cfg!(target_os = "windows") {
        &[r"C:\Program Files\Tailscale\tailscale.exe"]
    } else if cfg!(target_os = "linux") {
        &["/usr/bin/tailscale", "/usr/local/bin/tailscale"]
    } else {
        &[]
    };
    paths.iter().copied().find(|p| Path::new(p).is_file())
}

async fn output(mut command: Command, limit: u64, seconds: u64) -> Option<Vec<u8>> {
    timeout(Duration::from_secs(seconds), async {
        let mut child = command
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .ok()?;
        let mut bytes = Vec::new();
        child
            .stdout
            .take()?
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .await
            .ok()?;
        if bytes.len() as u64 > limit || !child.wait().await.ok()?.success() {
            return None;
        }
        Some(bytes)
    })
    .await
    .ok()
    .flatten()
}

fn client(path: &str) -> Command {
    let mut cmd = Command::new(path);
    cmd.env("TAILSCALE_BE_CLI", "1");
    #[cfg(windows)]
    cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    cmd
}

async fn open_app() -> Reply {
    if cfg!(test) {
        return Err(error(StatusCode::NOT_IMPLEMENTED, UNSUPPORTED));
    }
    #[cfg(target_os = "macos")]
    {
        let app = "/Applications/Tailscale.app";
        if Path::new(app).is_dir() {
            let mut cmd = Command::new("/usr/bin/open");
            cmd.arg(app).env_remove("TAILSCALE_BE_CLI");
            return output(cmd, 1024, 3)
                .await
                .map(|_| Json(json!({"opened":true})))
                .ok_or_else(|| error(StatusCode::BAD_GATEWAY, "Could not open Tailscale."));
        }
    }
    #[cfg(windows)]
    {
        let app = r"C:\Program Files\Tailscale\tailscale-ipn.exe";
        if Path::new(app).is_file() {
            // The GUI belongs to the user and must outlive this request.
            std::process::Command::new(app)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| error(StatusCode::BAD_GATEWAY, "Could not open Tailscale."))?;
            return Ok(Json(json!({"opened":true})));
        }
    }
    Err(error(StatusCode::NOT_IMPLEMENTED, UNSUPPORTED))
}

fn snapshot(enabled: bool, available: bool, message: &str) -> V {
    let mut value = json!({
        "provider":"system", "enabled":enabled, "available":available, "message":message,
        "backendState":"Stopped", "peers":[], "transportSupported":false,
        "exitRelaySupported":false, "customDerpSupported":false,
        // Compatibility defaults, not preferences read from or applied to the daemon.
        "config":{"enabled":enabled,"hostname":"","controlUrl":"","exitNodeAllowLan":false,
            "magicDns":false,"acceptRoutes":false,"advertiseExitNode":false,"splitMode":"hybrid"}
    });
    if enabled && !available {
        value["error"] = json!(message);
    }
    value
}

fn text<'a>(v: &'a V, key: &str) -> &'a str {
    v[key]
        .as_str()
        .filter(|s| {
            s.len() <= 255 && !s.contains(['/', '\\', '?', '#']) && !s.contains(char::is_control)
        })
        .unwrap_or("")
}

fn peer(raw: &V, local: bool) -> V {
    let ips = raw["TailscaleIPs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|ip| ip.as_str()?.parse::<IpAddr>().ok());
    let mut p = json!({
        "stableId":text(raw,"ID"), "name":text(raw,"HostName"),
        "fqdn":text(raw,"DNSName").trim_end_matches('.'), "os":text(raw,"OS"),
        "self":local, "online":raw["Online"] == true, "active":raw["Active"] == true,
        "exitNode":raw["ExitNode"] == true, "exitNodeOption":raw["ExitNodeOption"] == true,
        "rxBytes":raw["RxBytes"].as_u64().unwrap_or(0), "txBytes":raw["TxBytes"].as_u64().unwrap_or(0),
        "ip":ips.clone().find(IpAddr::is_ipv4).map(|ip| ip.to_string()).unwrap_or_default()
    });
    if let Some(ip) = ips.into_iter().find(IpAddr::is_ipv6) {
        p["ipv6"] = json!(ip);
    }
    p
}

fn project(raw: &V) -> Option<V> {
    let state = text(raw, "BackendState");
    if state.is_empty() {
        return None;
    }
    let mut s = snapshot(
        true,
        true,
        "Managed by the official Tailscale client. Sign in there manually.",
    );
    s["backendState"] = json!(state);
    let net = &raw["CurrentTailnet"];
    s["networkName"] = json!(text(net, "Name"));
    s["magicDnsSuffix"] = json!(text(net, "MagicDNSSuffix"));
    s["config"]["magicDns"] = json!(net["MagicDNSEnabled"] == true);
    if raw["Self"].is_object() {
        let p = peer(&raw["Self"], true);
        s["config"]["hostname"] = p["name"].clone();
        s["self"] = p.clone();
        s["peers"].as_array_mut()?.push(p);
    }
    if let Some(peers) = raw["Peer"].as_object() {
        for item in peers.values().filter(|v| v.is_object()) {
            let p = peer(item, false);
            if p["exitNode"] == true {
                s["config"]["exitNode"] = p["ip"].clone();
                s["exitNode"] = p.clone();
            }
            s["peers"].as_array_mut()?.push(p);
        }
    }
    Some(s)
}

async fn probe() -> V {
    let Some(path) = cli() else {
        return snapshot(
            true,
            false,
            "Official Tailscale CLI not found or platform unsupported.",
        );
    };
    let mut cmd = client(path);
    cmd.args(["status", "--json"]);
    output(cmd, 2 * 1024 * 1024, 2)
        .await
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .as_ref()
        .and_then(project)
        .unwrap_or_else(|| snapshot(true, false, FAILED))
}

// Resolve names locally. Never pass user input, flags, or DNS names to the CLI.
fn resolve(status: &V, target: &str) -> Option<IpAddr> {
    let target = target.trim().trim_end_matches('.');
    if target.is_empty() {
        return None;
    }
    let mut found = None;
    for p in status["peers"].as_array()? {
        if p["self"] == true {
            continue;
        }
        let by_name = ["name", "fqdn"]
            .iter()
            .any(|key| text(p, key).eq_ignore_ascii_case(target));
        let ips = ["ip", "ipv6"]
            .into_iter()
            .filter_map(|key| text(p, key).parse::<IpAddr>().ok());
        if let Some(ip) = ips
            .into_iter()
            .find(|ip| by_name || Some(*ip) == target.parse().ok())
            && found.replace(ip).is_some()
        {
            return None;
        }
    }
    found
}

fn pong(bytes: &[u8]) -> Option<V> {
    let line = std::str::from_utf8(bytes)
        .ok()?
        .lines()
        .find(|l| l.starts_with("pong from "))?;
    let (route, duration) = line.rsplit_once(" in ")?;
    let via = route.rsplit_once(" via ")?.1;
    let duration = duration.trim();
    let ms = if let Some(value) = duration.strip_suffix("ms") {
        value.parse::<f64>().ok()?
    } else if let Some(value) = duration.strip_suffix("µs") {
        value.parse::<f64>().ok()? / 1000.0
    } else {
        duration.strip_suffix('s')?.parse::<f64>().ok()? * 1000.0
    };
    if !ms.is_finite() || ms < 0.0 {
        return None;
    }
    let path = if via.starts_with("DERP(") {
        "derp"
    } else if via.starts_with("peer-relay") {
        "peer-relay"
    } else if via.parse::<std::net::SocketAddr>().is_ok() {
        "direct"
    } else {
        "unknown"
    };
    Some(json!({"path":path,"isDirect":path=="direct","latencyMs":ms}))
}

enum Action {
    Status,
    Login,
    Logout,
    Ping(String),
}

async fn perform(bridge: &Bridge, action: Action) -> Reply {
    let mut rx = bridge.session.subscribe();
    let session = rx.borrow_and_update().clone();
    let Some(session) = session else {
        return match action {
            Action::Status => Ok(Json(snapshot(false, false, DISABLED))),
            _ => Err(error(StatusCode::CONFLICT, DISABLED)),
        };
    };
    tokio::select! {
        biased;
        _ = rx.changed() => Err(error(StatusCode::CONFLICT, DISABLED)),
        result = execute(bridge, &session, action) => result,
    }
}

async fn execute(bridge: &Bridge, session: &Session, action: Action) -> Reply {
    let mut limits = bridge
        .limits
        .try_lock()
        .map_err(|_| error(StatusCode::TOO_MANY_REQUESTS, "Tailscale is busy."))?;
    if matches!(action, Action::Login) {
        reserve(&mut limits.login, Duration::from_secs(5))?;
        return open_app().await;
    }
    if matches!(action, Action::Logout) {
        reserve(&mut limits.logout, Duration::from_secs(5))?;
        let path = cli().ok_or_else(|| error(StatusCode::SERVICE_UNAVAILABLE, FAILED))?;
        let mut cmd = client(path);
        cmd.arg("logout");
        output(cmd, 8192, 5)
            .await
            .ok_or_else(|| error(StatusCode::BAD_GATEWAY, "Tailscale logout failed."))?;
        // Drop the cached signed-in state and immediately probe the new state.
        let mut cache = session.cache.lock().await;
        *cache = None;
        let value = probe().await;
        *cache = Some((Instant::now(), value.clone()));
        return Ok(Json(json!({"ok": true, "status": value})));
    }
    let mut cache = session.cache.lock().await;
    if cache
        .as_ref()
        .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(3))
    {
        reserve(&mut limits.probe, Duration::from_secs(1))?;
        let value = probe().await;
        *cache = Some((Instant::now(), value));
    }
    let (_, status) = cache.as_ref().unwrap();
    let Action::Ping(target) = action else {
        return Ok(Json(status.clone()));
    };
    if status["available"] != true {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":status["message"]})),
        ));
    }
    if status["backendState"] != "Running" {
        return Err(error(StatusCode::CONFLICT, "Tailscale is not running."));
    }
    let ip = resolve(status, &target).ok_or_else(|| {
        error(
            StatusCode::BAD_REQUEST,
            "Expected one existing Tailscale peer.",
        )
    })?;
    reserve(&mut limits.ping, Duration::from_millis(500))?;
    let path = cli().ok_or_else(|| error(StatusCode::SERVICE_UNAVAILABLE, FAILED))?;
    let mut cmd = client(path);
    cmd.args(["ping", "--c=1", "--timeout=3s"])
        .arg(ip.to_string());
    output(cmd, 8192, 4)
        .await
        .as_deref()
        .and_then(pong)
        .map(Json)
        .ok_or_else(|| {
            error(
                StatusCode::BAD_GATEWAY,
                "Tailscale ping failed or timed out.",
            )
        })
}

async fn status(State(s): State<Shared>) -> Reply {
    perform(&s, Action::Status).await
}
async fn login(State(s): State<Shared>) -> Reply {
    perform(&s, Action::Login).await
}
async fn logout(State(s): State<Shared>) -> Reply {
    perform(&s, Action::Logout).await
}

async fn config(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let enabled = body["enabled"]
        .as_bool()
        .filter(|_| body.as_object().is_some_and(|m| m.len() == 1))
        .ok_or_else(|| {
            error(
                StatusCode::BAD_REQUEST,
                "Only enabled (boolean) is supported.",
            )
        })?;
    s.session.send_if_modified(|session| {
        if enabled == session.is_some() {
            return false;
        }
        *session = enabled.then(|| Arc::new(Session::default()));
        true
    });
    perform(&s, Action::Status).await
}

async fn ping(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let target = body
        .get("target")
        .or_else(|| body.get("ip"))
        .and_then(V::as_str)
        .filter(|v| !v.trim().is_empty() && v.len() <= 255)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "Peer target required."))?;
    perform(&s, Action::Ping(target.to_owned())).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> V {
        project(&json!({
            "BackendState":"Running", "AuthURL":"https://private.invalid/login",
            "User":{"1":{"LoginName":"private"}},
            "Self":{"HostName":"local","TailscaleIPs":["100.64.0.1"]},
            "Peer":{"private-key":{"ID":"node1","HostName":"box","DNSName":"box.example.",
                "TailscaleIPs":["100.64.0.2","fd7a:115c:a1e0::2"],"Online":true,
                "ExitNode":true,"CurAddr":"private"}}
        }))
        .unwrap()
    }

    #[test]
    fn projects_only_public_status_fields() {
        let s = fixture();
        assert_eq!(s["provider"], "system");
        assert_eq!(s["available"], true);
        assert_eq!(s["config"]["hostname"], "local");
        assert_eq!(s["exitNode"]["stableId"], "node1");
        assert!(!s.to_string().contains("private"));
        assert!(project(&json!({"AuthURL":"secret"})).is_none());
    }

    #[test]
    fn resolves_only_unique_remote_peers() {
        let mut s = fixture();
        for name in ["box", "BOX.example.", "100.64.0.2"] {
            assert_eq!(resolve(&s, name).unwrap().to_string(), "100.64.0.2");
        }
        assert!(resolve(&s, "fd7a:115c:a1e0::2").unwrap().is_ipv6());
        for name in ["local", "100.64.0.1", "--help", "unknown", "127.0.0.1", ""] {
            assert_eq!(resolve(&s, name), None);
        }
        s["peers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"box","ip":"100.64.0.3"}));
        assert_eq!(resolve(&s, "box"), None);
    }

    #[test]
    fn parses_pong_without_returning_endpoints_or_errors() {
        let direct = pong(b"pong from box (100.64.0.2) via 192.0.2.1:123 in 1.5ms\n").unwrap();
        assert_eq!(
            direct,
            json!({"path":"direct","latencyMs":1.5,"isDirect":true})
        );
        assert_eq!(
            pong(b"pong from box via DERP(sea) in 45ms").unwrap()["path"],
            "derp"
        );
        assert!(pong(b"error https://private.invalid").is_none());
    }

    #[tokio::test]
    async fn missing_client_reports_unavailable() {
        let s = Arc::new(Bridge {
            session: watch::channel(None).0,
            limits: Mutex::default(),
        });
        let on = config(State(s.clone()), Json(json!({"enabled":true})))
            .await
            .unwrap()
            .0;
        assert_eq!(on["enabled"], true);
        assert_eq!(on["available"], false);
        assert!(on["error"].is_string());
        assert_eq!(
            login(State(s)).await.unwrap_err().0,
            StatusCode::NOT_IMPLEMENTED
        );
    }

    #[tokio::test]
    async fn disabled_and_cached_requests_need_no_client() {
        let _router = routes();
        let s = Arc::new(Bridge {
            session: watch::channel(None).0,
            limits: Mutex::default(),
        });
        assert_eq!(status(State(s.clone())).await.unwrap().0["enabled"], false);
        assert_eq!(
            login(State(s.clone())).await.unwrap_err().0,
            StatusCode::CONFLICT
        );
        assert!(
            config(
                State(s.clone()),
                Json(json!({"enabled":false,"acceptRoutes":true}))
            )
            .await
            .is_err()
        );
        let session = Arc::new(Session {
            cache: Mutex::new(Some((Instant::now(), fixture()))),
        });
        s.session.send_replace(Some(session));
        assert_eq!(
            status(State(s.clone())).await.unwrap().0["backendState"],
            "Running"
        );
        assert_eq!(
            ping(
                State(s.clone()),
                Json(json!({"target":"--help","ip":"--help"}))
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::BAD_REQUEST
        );
        let mut guard = s.limits.lock().await;
        assert_eq!(
            status(State(s.clone())).await.unwrap_err().0,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert!(guard.probe.is_none());
        reserve(&mut guard.ping, Duration::from_secs(2)).unwrap();
        assert!(reserve(&mut guard.ping, Duration::from_secs(2)).is_err());
        let off = config(State(s.clone()), Json(json!({"enabled":false})))
            .await
            .unwrap()
            .0;
        assert_eq!(off["peers"], json!([]));
        assert!(s.session.borrow().is_none());
    }

    #[tokio::test]
    async fn logout_requires_enabled_session_and_limits_calls() {
        let disabled = Arc::new(Bridge {
            session: watch::channel(None).0,
            limits: Mutex::default(),
        });
        let (code, Json(body)) = logout(State(disabled.clone())).await.unwrap_err();
        assert_eq!(code, StatusCode::CONFLICT);
        assert_eq!(body["error"], DISABLED);
        assert!(disabled.limits.lock().await.logout.is_none());

        let s = Arc::new(Bridge {
            session: watch::channel(None).0,
            limits: Mutex::default(),
        });
        let session = Arc::new(Session {
            cache: Mutex::new(Some((Instant::now(), fixture()))),
        });
        s.session.send_replace(Some(session));
        // Test builds have no CLI: the first logout call reaches the missing
        // client and is rate-limited for the next five seconds.
        let (code, _) = logout(State(s.clone())).await.unwrap_err();
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
        let (code, _) = logout(State(s.clone())).await.unwrap_err();
        assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
    }
}
