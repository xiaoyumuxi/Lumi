mod config;
mod worker;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path as RoutePath, Request, State},
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use serde_json::{Value as V, json};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
use worker::Worker;

type Shared = Arc<Mutex<Daemon>>;
type Reply = Result<Json<V>, (StatusCode, Json<V>)>;
fn bad(msg: impl AsRef<str>) -> (StatusCode, Json<V>) {
    (StatusCode::BAD_REQUEST, Json(json!({"error":msg.as_ref()})))
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn save(path: &Path, data: &V) -> Result<(), String> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().ok_or("invalid directory")?)
        .map_err(|_| "cannot create temporary file")?;
    serde_json::to_writer(&mut tmp, data).map_err(|_| "write failed")?;
    tmp.as_file().sync_all().map_err(|_| "sync failed")?;
    tmp.persist(path).map_err(|_| "atomic replacement failed")?;
    Ok(())
}

struct Daemon {
    dir: PathBuf,
    ipc: SocketAddr,
    listen: SocketAddr,
    settings: V,
    profiles: Vec<V>,
    worker: Option<Worker>,
    started: u64,
    restarts: u32,
    error: String,
}
impl Daemon {
    fn public(&self) -> V {
        let mut st = self.settings.clone();
        st["engine"] = json!("rill");
        if let Some(m) = st.as_object_mut() {
            m.remove("webdav");
            m.remove("webDav");
        }
        st
    }
    fn check(&mut self) {
        if self.worker.as_mut().is_some_and(Worker::exited) {
            self.worker = None;
            self.started = 0;
            self.error = "Rill exited unexpectedly".into()
        }
    }
    fn status(&mut self) -> Json<V> {
        self.check();
        let state = if self.worker.is_some() {
            "running"
        } else if self.error.is_empty() {
            "stopped"
        } else {
            "error"
        };
        Json(
            json!({"coreState":state,"supervisor":"lumi-rust","engine":"rill","version":env!("CARGO_PKG_VERSION"),"workerPid":self.worker.as_ref().map_or(0,Worker::pid),"startedAt":self.started,"restartCount":self.restarts,"lastError":self.error,"settings":self.public(),"activeProfileId":self.settings["activeProfileId"],"tailscaleState":"Stopped","goroutines":0,"memoryBytes":0,"tunService":{"supported":false},"warnings":["Rust preview: global Mixed only"]}),
        )
    }
    async fn stop(&mut self) -> Result<(), String> {
        self.error.clear();
        self.started = 0;
        if let Some(mut w) = self.worker.take() {
            w.stop().await?
        }
        Ok(())
    }
    async fn launch(&mut self) -> Result<(), String> {
        config::validate(&self.settings)?;
        let node = config::selected(&self.settings, &self.profiles)?;
        let port = |key: &str| {
            self.settings[key]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .filter(|p| *p != 0 && *p != self.listen.port() && *p != self.ipc.port())
                .ok_or("invalid or occupied port")
        };
        let (mixed, api) = (port("mixedPort")?, port("apiPort")?);
        self.worker = Some(Worker::start(node, mixed, api, self.ipc).await?);
        self.started = now();
        self.error.clear();
        Ok(())
    }
    async fn start(&mut self) -> Result<(), String> {
        self.check();
        if self.worker.is_none()
            && let Err(e) = self.launch().await
        {
            self.error = e.clone();
            return Err(e);
        }
        Ok(())
    }
    async fn apply(&mut self, next: V, activate: bool) -> Result<(), String> {
        config::validate(&next)?;
        self.check();
        let running = self.worker.is_some();
        if running || activate {
            config::selected(&next, &self.profiles)?;
            self.stop().await?;
        }
        let prev = std::mem::replace(&mut self.settings, next);
        let result = async {
            if running || activate {
                self.start().await?;
            }
            save(&self.dir.join("settings.json"), &self.settings)
        }
        .await;
        if let Err(e) = result {
            self.settings = prev;
            self.stop().await?;
            if running {
                self.start().await?;
            }
            return Err(e);
        }
        Ok(())
    }
}
fn summary(p: &V) -> V {
    let mut v = json!({"rawConfig":""});
    for key in [
        "id",
        "kind",
        "name",
        "updated",
        "nodes",
        "format",
        "injectTailscale",
        "used",
        "total",
        "expire",
    ] {
        if !p[key].is_null() {
            v[key] = p[key].clone()
        }
    }
    v
}
async fn import(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let data = base64::engine::general_purpose::STANDARD
        .decode(
            body["dataBase64"]
                .as_str()
                .ok_or_else(|| bad("inline data required"))?,
        )
        .map_err(|_| bad("invalid encoding"))?;
    let raw = String::from_utf8(data).map_err(|_| bad("invalid UTF-8"))?;
    let format = if serde_json::from_str::<V>(&raw).is_ok_and(|v| v["outbounds"].is_array()) {
        "sing-box"
    } else {
        "Clash"
    };
    let mut d = s.lock().await;
    let id = format!("local-{}", now());
    if d.profiles.iter().any(|p| p["id"] == id) {
        return Err(bad("duplicate profile"));
    }
    let p = json!({"id":id,"kind":"local","name":body["name"].as_str().unwrap_or("Local"),"updated":now(),"format":format,"injectTailscale":false,"nodes":1,"rawConfig":raw});
    let mut next = d.settings.clone();
    next["activeProfileId"] = json!(id);
    config::selected(&next, std::slice::from_ref(&p)).map_err(bad)?;
    let path = d.dir.join("profiles.json");
    d.profiles.push(p.clone());
    if let Err(e) = save(&path, &V::Array(d.profiles.clone())) {
        d.profiles.pop();
        return Err(bad(e));
    }
    if body["activate"] == true
        && let Err(e) = d.apply(next, true).await
    {
        d.profiles.pop();
        save(&path, &V::Array(d.profiles.clone())).map_err(bad)?;
        return Err(bad(e));
    }
    Ok(Json(summary(&p)))
}
async fn patch(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let mut d = s.lock().await;
    let mut next = d.settings.clone();
    for (k, v) in body.as_object().ok_or_else(|| bad("object required"))? {
        if !matches!(
            k.as_str(),
            "mode"
                | "activeProfileId"
                | "mixedPort"
                | "apiPort"
                | "logLevel"
                | "delayTestTimeout"
                | "delayTestUrl"
                | "systemProxy"
                | "tunMode"
                | "allowLan"
                | "fakeIp"
        ) {
            return Err(bad("unsupported Rust setting"));
        }
        next[k] = v.clone()
    }
    d.apply(next, false).await.map_err(bad)?;
    Ok(Json(d.public()))
}
async fn manage(State(s): State<Shared>, RoutePath(action): RoutePath<String>) -> Reply {
    let mut d = s.lock().await;
    match action.as_str() {
        "start" => d.start().await,
        "stop" => d.stop().await,
        "restart" => {
            d.stop().await.map_err(bad)?;
            d.restarts += 1;
            d.start().await
        }
        _ => return Err(bad("unknown command")),
    }
    .map_err(bad)?;
    Ok(d.status())
}
async fn access(State(addr): State<SocketAddr>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    if !headers
        .get("host")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h == addr.to_string() || h == format!("localhost:{}", addr.port()))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let origin = headers.get("origin").cloned();
    if origin.as_ref().is_some_and(|h| {
        h != "http://127.0.0.1:8790"
            && h != "http://localhost:8790"
            && h != format!("http://{addr}").as_str()
    }) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut r = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    if let Some(o) = origin {
        let h = r.headers_mut();
        h.insert("access-control-allow-origin", o);
        h.insert(
            "access-control-allow-headers",
            "content-type".parse().unwrap(),
        );
        h.insert(
            "access-control-allow-methods",
            "GET, POST, PATCH, OPTIONS".parse().unwrap(),
        );
    }
    r
}
fn app(s: Shared, addr: SocketAddr) -> Router {
    let api=Router::new().route("/status",get(|State(s):State<Shared>|async move{s.lock().await.status()}))
 .route("/settings",get(|State(s):State<Shared>|async move{Json(s.lock().await.public())}).patch(patch))
 .route("/core/{action}",post(manage))
 .route("/profiles",get(|State(s):State<Shared>|async move{let d=s.lock().await;Json(json!({"profiles":d.profiles.iter().map(summary).collect::<Vec<_>>(),"activeProfileId":d.settings["activeProfileId"]}))}))
 .route("/profiles/import-file",post(import))
 .route("/profiles/{id}/activate",post(|State(s):State<Shared>,RoutePath(id):RoutePath<String>|async move{let mut d=s.lock().await;let mut next=d.settings.clone();next["activeProfileId"]=json!(id);d.apply(next,true).await.map_err(bad)?;Ok::<_,(StatusCode,Json<V>)>(d.status())}))
 .route("/clash/proxies",get(|State(s):State<Shared>|async move{let d=s.lock().await;d.worker.as_ref().ok_or_else(||bad("worker stopped"))?.proxies().await.map(Json).map_err(bad)}))
 .route("/rules",get(||async{Json(json!({"rules":[]}))}))
 .route("/tun/service",get(||async{Json(json!({"supported":false}))}))
 .route("/tailscale/status",get(||async{Json(json!({"enabled":false,"backendState":"Stopped","peers":[]}))}));
    Router::new()
        .nest("/api/v1", api)
        .fallback(|| async {
            (
                StatusCode::NOT_IMPLEMENTED,
                Json(json!({"error":"not supported by lumi-core"})),
            )
        })
        .layer(DefaultBodyLimit::max(8 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(addr, access))
        .with_state(s)
}
async fn quit() {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = pico_args::Arguments::from_env();
    if args.subcommand()?.as_deref() != Some("daemon") {
        return Err("expected daemon --data-dir DIR [--listen ADDR --ipc ADDR]".into());
    }
    let dir: PathBuf = args.value_from_str("--data-dir")?;
    let addr = |v: String| -> Result<SocketAddr, String> {
        v.replace("localhost:", "127.0.0.1:")
            .parse::<SocketAddr>()
            .ok()
            .filter(|a| a.ip() == std::net::Ipv4Addr::LOCALHOST && a.port() != 0)
            .ok_or("loopback required".into())
    };
    let listen = addr(
        args.opt_value_from_str("--listen")?
            .unwrap_or("127.0.0.1:9091".into()),
    )?;
    let ipc = addr(
        args.opt_value_from_str("--ipc")?
            .unwrap_or("127.0.0.1:9092".into()),
    )?;
    if !args.finish().is_empty() || listen == ipc {
        return Err("invalid daemon arguments".into());
    }
    let listener = tokio::net::TcpListener::bind(listen).await?;
    std::fs::create_dir_all(&dir)?;
    let (settings, profiles) = config::load(&dir)?;
    let mut d = Daemon {
        dir,
        listen,
        ipc,
        settings,
        profiles,
        worker: None,
        started: 0,
        restarts: 0,
        error: String::new(),
    };
    if !d.profiles.is_empty() {
        let _ = d.start().await;
    }
    let shared = Arc::new(Mutex::new(d));
    let server = axum::serve(listener, app(shared.clone(), listen)).into_future();
    let result = tokio::select! {res=server=>res,_=quit()=>Ok(())};
    shared.lock().await.stop().await?;
    result?;
    Ok(())
}
