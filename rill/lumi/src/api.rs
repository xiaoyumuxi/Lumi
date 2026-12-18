use crate::{
    Daemon, Shared, config,
    engine::{now, save},
    subscription,
};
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
use std::net::SocketAddr;
type Reply = Result<Json<V>, (StatusCode, Json<V>)>;
fn bad(msg: impl AsRef<str>) -> (StatusCode, Json<V>) {
    (StatusCode::BAD_REQUEST, Json(json!({"error":msg.as_ref()})))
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
    let p = json!({"id":id,"kind":"local","name":body["name"].as_str().unwrap_or("Local"),"updated":now(),"format":format,"injectTailscale":false,"nodes":1,"rawConfig":raw});
    let result = summary(&p);
    store(&mut d, p, body["activate"] == true).await?;
    Ok(Json(result))
}

async fn preview(Json(body): Json<V>) -> Reply {
    let input = body["input"]
        .as_str()
        .ok_or_else(|| bad("input required"))?
        .to_owned();
    tokio::task::spawn_blocking(move || subscription::preview(&input))
        .await
        .map_err(|_| bad(subscription::INVALID))?
        .map(Json)
        .map_err(bad)
}

async fn select(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let payload = body["payload"]
        .as_str()
        .ok_or_else(|| bad("payload required"))?;
    let name = body["name"].as_str().ok_or_else(|| bad("name required"))?;
    // Never fetch at selection time. Keep all validated nodes for explicit failover.
    let nodes = subscription::nodes(payload).map_err(bad)?;
    if !nodes.iter().any(|(node, _)| node.name == name) {
        return Err(bad(subscription::INVALID));
    }
    let format = if nodes[0].1.get("outbounds").is_some() {
        "sing-box"
    } else {
        "Clash"
    };
    let raw = payload.trim().trim_start_matches('\u{feff}');
    let mut d = s.lock().await;
    let timestamp = now();
    let p = json!({
        "id":format!("subscription-{timestamp}"), "kind":"local", "name":name,
        "selectedNode":name, "updated":timestamp, "format":format,
        "injectTailscale":false, "nodes":nodes.len(), "rawConfig":raw
    });
    store(&mut d, p, true).await?;
    Ok(Json(d.status()))
}

async fn store(d: &mut Daemon, p: V, activate: bool) -> Result<(), (StatusCode, Json<V>)> {
    if d.profiles.iter().any(|old| old["id"] == p["id"]) || d.settings["activeProfileId"] == p["id"]
    {
        return Err(bad("duplicate profile"));
    }
    let mut next = d.settings.clone();
    next["activeProfileId"] = p["id"].clone();
    // Validate the new primary independently of the old profile's permissions.
    config::selected(
        &json!({"activeProfileId":p["id"]}),
        std::slice::from_ref(&p),
    )
    .map_err(bad)?;
    let path = d.dir.join("profiles.json");
    d.profiles.push(p);
    if let Err(e) = save(&path, &V::Array(d.profiles.clone())) {
        d.profiles.pop();
        return Err(bad(e));
    }
    if activate && let Err(e) = d.apply(next, true).await {
        d.profiles.pop();
        save(&path, &V::Array(d.profiles.clone())).map_err(bad)?;
        return Err(bad(e));
    }
    Ok(())
}
async fn patch(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let mut d = s.lock().await;
    let mut next = d.settings.clone();
    for (k, v) in body.as_object().ok_or_else(|| bad("object required"))? {
        if !matches!(
            k.as_str(),
            "mode"
                | "activeProfileId"
                | "autoSwitch"
                | "directFallback"
                | "backupNode"
                | "exitRoute"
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
    Ok(Json(d.status()))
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
pub(crate) fn app(s: Shared, addr: SocketAddr) -> Router {
    let api=Router::new().route("/status",get(|State(s):State<Shared>|async move{Json(s.lock().await.status())}))
 .route("/settings",get(|State(s):State<Shared>|async move{Json(s.lock().await.public())}).patch(patch))
 .route("/core/{action}",post(manage))
 .route("/profiles",get(|State(s):State<Shared>|async move{let d=s.lock().await;Json(json!({"profiles":d.profiles.iter().map(summary).collect::<Vec<_>>(),"activeProfileId":d.settings["activeProfileId"]}))}))
 .route("/profiles/import-file",post(import))
 .route("/subscription/preview",post(preview))
 .route("/subscription/select",post(select))
 .route("/profiles/{id}/activate",post(|State(s):State<Shared>,RoutePath(id):RoutePath<String>|async move{let mut d=s.lock().await;let mut next=d.settings.clone();next["activeProfileId"]=json!(id);d.apply(next,true).await.map_err(bad)?;Ok::<_,(StatusCode,Json<V>)>(Json(d.status()))}))
 .route("/clash/proxies",get(|State(s):State<Shared>|async move{let d=s.lock().await;d.worker.as_ref().ok_or_else(||bad("worker stopped"))?.proxies().await.map(Json).map_err(bad)}))
 .route("/rules",get(||async{Json(json!({"rules":[]}))}))
 .route("/tun/service",get(||async{Json(json!({"supported":false}))}))
 .with_state(s)
 .nest("/tailscale", crate::tailscale::routes());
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
}

#[cfg(test)]
#[path = "subscription_tests.rs"]
mod subscription_tests;
