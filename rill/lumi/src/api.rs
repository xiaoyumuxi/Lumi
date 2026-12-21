use crate::{
    Daemon, Shared, backup, config, connectivity,
    engine::{now, save},
    metrics, rulesets, subscription,
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path as RoutePath, Request, State},
    http::{Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch as method_patch, post, put},
};
use base64::Engine;
use serde_json::{Value as V, json};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};
type Reply = Result<Json<V>, (StatusCode, Json<V>)>;
fn bad(msg: impl AsRef<str>) -> (StatusCode, Json<V>) {
    (StatusCode::BAD_REQUEST, Json(json!({"error":msg.as_ref()})))
}
fn missing(msg: impl AsRef<str>) -> (StatusCode, Json<V>) {
    (StatusCode::NOT_FOUND, Json(json!({"error":msg.as_ref()})))
}
// Only the management request may set this preference, never downloaded YAML/JSON.
fn set_injection(profile: &mut V, body: &V) -> Result<(), (StatusCode, Json<V>)> {
    match (
        body.get("injectTailscale"),
        body.get("injectTailscaleOverride"),
    ) {
        (None, None) => return Ok(()),
        (Some(V::Bool(value)), None | Some(V::Bool(true))) => {
            profile["injectTailscale"] = json!(value);
            profile["injectTailscaleOverride"] = json!(true);
        }
        (None | Some(V::Bool(false)), Some(V::Bool(false))) => {
            profile["injectTailscale"] = json!(false);
            profile
                .as_object_mut()
                .unwrap()
                .remove("injectTailscaleOverride");
        }
        _ => return Err(bad("invalid Tailscale injection preference")),
    }
    Ok(())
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
        "selectedNode",
        "ruleProfileId",
    ] {
        if !p[key].is_null() {
            v[key] = p[key].clone()
        }
    }
    v["injectTailscaleOverride"] = json!(config::injection_override(p).ok().flatten().is_some());
    v["hasUrl"] = json!(p["url"].as_str().is_some_and(|u| !u.is_empty()));
    if p["kind"] == "remote" && v["hasUrl"] == true {
        v["autoUpdate"] = json!(p["autoUpdate"] == true);
        v["intervalHours"] = json!(subscription_refresh::hours(p));
    }
    v["sourceStats"] = subscription_refresh::public_stats(&p["sourceStats"]);
    v
}
fn index_of(d: &Daemon, id: &str) -> Option<usize> {
    d.profiles.iter().position(|p| p["id"] == id)
}
fn set_optional(target: &mut V, key: &str, value: Option<u64>) {
    match value {
        Some(n) => target[key] = json!(n),
        None => {
            if let Some(map) = target.as_object_mut() {
                map.remove(key);
            }
        }
    }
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
    let candidate = json!({"format": format, "rawConfig": raw});
    let strict = config::list_nodes(&candidate);
    let (nodes, saved_raw, report) = match strict {
        Ok(nodes) if !nodes.is_empty() => {
            let report = config::inspect_import(&raw).ok();
            (nodes, raw.clone(), report)
        }
        _ => {
            let report =
                config::inspect_import(&raw).map_err(|_| bad("invalid profile configuration"))?;
            if report.accepted.is_empty() {
                return Err(bad("no valid nodes"));
            }
            let nodes = report.accepted.clone();
            let saved = report.sanitized_payload.clone();
            (nodes, saved, Some(report))
        }
    };
    let count = nodes.len();
    if count == 0 {
        return Err(bad("no valid nodes"));
    }
    let requested = match body.get("selectedNode") {
        None | Some(V::Null) => None,
        Some(V::String(name)) => {
            if !nodes.iter().any(|n| n.name == *name) {
                return Err(bad("unknown selected node"));
            }
            Some(name.clone())
        }
        Some(_) => return Err(bad("invalid selectedNode")),
    };
    let selected = if let Some(name) = requested {
        Some(name)
    } else if nodes.len() == 1 {
        Some(nodes[0].name.clone())
    } else {
        // Prefer an explicit environment pins when it matches a node, otherwise
        // activate the first usable node so desktop imports work without env.
        let env_name = std::env::var("LUMI_RILL_NODE").ok();
        Some(
            env_name
                .filter(|name| nodes.iter().any(|node| node.name == *name))
                .unwrap_or_else(|| nodes[0].name.clone()),
        )
    };
    let (skipped_count, warnings) = match &report {
        Some(report) => (report.skipped.len(), report.warnings.clone()),
        None => (0, Vec::new()),
    };
    let mut d = s.lock().await;
    let id = format!("local-{}", now());
    let mut p = json!({"id":id,"kind":"local","name":body["name"].as_str().unwrap_or("Local"),"updated":now(),"format":format,"injectTailscale":false,"nodes":count,"rawConfig":saved_raw});
    set_injection(&mut p, &body)?;
    p["sourceStats"] = subscription::stats(&raw);
    if let Some(name) = selected {
        p["selectedNode"] = json!(name);
    }
    let mut result = summary(&p);
    result["skippedCount"] = json!(skipped_count);
    result["warnings"] = json!(warnings);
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
    let display = match body.get("profileName") {
        None | Some(V::Null) => name.to_owned(),
        Some(V::String(s)) if s.is_empty() => name.to_owned(),
        Some(V::String(s))
            if s.len() <= 128 && !s.trim().is_empty() && !s.chars().any(char::is_control) =>
        {
            s.clone()
        }
        Some(_) => return Err(bad("invalid profileName")),
    };
    let url = match body.get("url") {
        None | Some(V::Null) => None,
        Some(V::String(s)) if s.is_empty() => None,
        Some(V::String(s)) => {
            let parsed = reqwest::Url::parse(s).map_err(|_| bad("invalid url"))?;
            if !subscription::allowed(&parsed) {
                return Err(bad("invalid url"));
            }
            Some(s.clone())
        }
        Some(_) => return Err(bad("invalid url")),
    };
    let raw = payload.trim().trim_start_matches('\u{feff}');
    let mut d = s.lock().await;
    let timestamp = now();
    let mut p = json!({
        "id":format!("subscription-{timestamp}"), "kind":"local", "name":display,
        "selectedNode":name, "updated":timestamp, "format":format,
        "injectTailscale":false, "nodes":nodes.len(), "rawConfig":raw
    });
    set_injection(&mut p, &body)?;
    p["sourceStats"] = subscription_refresh::public_stats(&body["sourceStats"]);
    if let Some(url) = url {
        p["kind"] = json!("remote");
        p["url"] = json!(url);
    }
    for key in ["used", "total", "expire"] {
        if let Some(value) = body.get(key)
            && !value.is_null()
        {
            let n = value.as_u64().ok_or_else(|| bad("invalid userinfo"))?;
            p[key] = json!(n);
        }
    }
    store(&mut d, p, true).await?;
    Ok(Json(d.status()))
}

async fn update_profile(State(s): State<Shared>, RoutePath(id): RoutePath<String>) -> Reply {
    subscription_refresh::refresh(s, id, false).await
}

#[path = "subscription_refresh.rs"]
mod subscription_refresh;
pub(crate) use subscription_refresh::schedule as schedule_subscriptions;

async fn profile_preview(State(s): State<Shared>, RoutePath(id): RoutePath<String>) -> Reply {
    let p = {
        let d = s.lock().await;
        let idx = index_of(&d, &id).ok_or_else(|| missing("profile not found"))?;
        d.profiles[idx].clone()
    };
    let nodes = config::list_nodes(&p).map_err(|_| bad(subscription::INVALID))?;
    let mut list = Vec::new();
    let mut redacted = Vec::new();
    for n in nodes.iter().take(100) {
        list.push(json!({"name":n.name,"protocol":n.protocol}));
        redacted.push(json!({"type":n.protocol,"udp":n.udp,"tls":n.tls,"ws":n.ws}));
    }
    let key = if p["format"] == "sing-box" {
        "outbounds"
    } else {
        "proxies"
    };
    let config = serde_json::to_string_pretty(&json!({(key):redacted})).unwrap_or_default();
    Ok(Json(json!({
        "id":id, "nodes":list, "config":config, "count":nodes.len(),
        "injectTailscale":p["injectTailscale"] == true,
        "injectTailscaleOverride":config::injection_override(&p).map_err(bad)?.is_some(),
    })))
}

async fn profile_editor(State(s): State<Shared>, RoutePath(id): RoutePath<String>) -> Reply {
    let d = s.lock().await;
    let idx = index_of(&d, &id).ok_or_else(|| missing("profile not found"))?;
    let p = &d.profiles[idx];
    let mut data = summary(p);
    if data["hasUrl"] == true {
        data["userAgent"] = json!(subscription_refresh::agent(p).unwrap_or_default());
    } else {
        data["rawConfig"] = p["rawConfig"].clone();
    }
    Ok(Json(data))
}

async fn raw_profile(State(s): State<Shared>, RoutePath(id): RoutePath<String>) -> Reply {
    let d = s.lock().await;
    let idx = index_of(&d, &id).ok_or_else(|| missing("profile not found"))?;
    let p = &d.profiles[idx];
    Ok(Json(json!({
        "id": p["id"].clone(),
        "name": p["name"].clone(),
        "format": p["format"].clone(),
        "kind": p["kind"].clone(),
        "selectedNode": p["selectedNode"].clone(),
        "injectTailscale": p["injectTailscale"] == true,
        "injectTailscaleOverride": config::injection_override(p).map_err(bad)?.is_some(),
        "rawConfig": p["rawConfig"].clone(),
        "hasUrl": p["url"].as_str().is_some_and(|u| !u.is_empty()),
    })))
}

async fn patch_profile(
    State(s): State<Shared>,
    RoutePath(id): RoutePath<String>,
    Json(body): Json<V>,
) -> Reply {
    let obj = body.as_object().ok_or_else(|| bad("object required"))?;
    if obj.is_empty() {
        return Err(bad("no changes"));
    }
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "name"
                | "rawConfig"
                | "url"
                | "userAgent"
                | "autoUpdate"
                | "intervalHours"
                | "injectTailscale"
                | "injectTailscaleOverride"
                | "ruleProfileId"
        ) {
            return Err(bad("unsupported profile field"));
        }
    }
    let new_name = match obj.get("name") {
        Some(v) => {
            let name = v.as_str().ok_or_else(|| bad("invalid name"))?;
            if name.is_empty()
                || name.len() > 128
                || name.trim().is_empty()
                || name.chars().any(char::is_control)
            {
                return Err(bad("invalid name"));
            }
            Some(name.to_owned())
        }
        None => None,
    };
    let new_raw = match obj.get("rawConfig") {
        Some(v) => {
            let raw = v.as_str().ok_or_else(|| bad("invalid rawConfig"))?;
            if raw.is_empty() || raw.len() > subscription::LIMIT {
                return Err(bad("invalid rawConfig"));
            }
            Some(raw.to_owned())
        }
        None => None,
    };
    let new_rule_profile = match obj.get("ruleProfileId") {
        None => None,
        Some(V::Null) => Some(String::new()),
        Some(V::String(text)) => Some(text.trim().to_owned()),
        Some(_) => return Err(bad("invalid ruleProfileId")),
    };
    let mut d = s.lock().await;
    let idx = index_of(&d, &id).ok_or_else(|| missing("profile not found"))?;
    let old = d.profiles[idx].clone();
    let mut next = old.clone();
    subscription_refresh::preferences(&mut next, &body).map_err(bad)?;
    set_injection(&mut next, &body)?;
    let mut rule_profile_changed = false;
    if let Some(rp_id) = new_rule_profile {
        if !config::rule_profile_exists(&d.settings, &rp_id) {
            return Err(bad(format!("unknown rule profile: {rp_id}")));
        }
        let prev_rp = old["ruleProfileId"].as_str().unwrap_or("");
        rule_profile_changed = prev_rp != rp_id;
        if rp_id.is_empty() {
            if let Some(map) = next.as_object_mut() {
                map.remove("ruleProfileId");
            }
        } else {
            next["ruleProfileId"] = json!(rp_id);
        }
    }
    let preference = config::injection_override(&next).map_err(bad)?;
    let previous = config::injection_override(&old).map_err(bad)?;
    if let Some(name) = new_name {
        next["name"] = json!(name);
    }
    let new_raw = new_raw.filter(|raw| old["rawConfig"] != raw.as_str());
    let raw_changed = new_raw.is_some();
    if let Some(raw) = new_raw {
        let format = if serde_json::from_str::<V>(&raw).is_ok_and(|v| v["outbounds"].is_array()) {
            "sing-box"
        } else {
            "Clash"
        };
        let candidate = json!({"format": format, "rawConfig": raw});
        let nodes =
            config::list_nodes(&candidate).map_err(|_| bad("invalid profile configuration"))?;
        if nodes.is_empty() {
            return Err(bad("no valid nodes"));
        }
        next["format"] = json!(format);
        next["sourceStats"] = subscription::stats(&raw);
        next["rawConfig"] = json!(raw);
        next["nodes"] = json!(nodes.len());
        next["updated"] = json!(now());
    }
    let active = d.settings["activeProfileId"] == id.as_str();
    let validate = active && (raw_changed || preference != previous || rule_profile_changed);
    let mut reload = false;
    d.profiles[idx] = next.clone();
    if validate {
        let route = d.tailscale().route_config();
        let split_changed = route
            .as_ref()
            .is_some_and(|ts| ts.applies_to(previous) != ts.applies_to(preference));
        reload = (raw_changed || split_changed) && d.is_running();
        if !config::no_active_profile(&d.settings, &d.profiles)
            && let Err(e) = config::worker_plan(&d.settings, &d.profiles, &d.dir, route.as_ref())
        {
            d.profiles[idx] = old;
            return Err(bad(e));
        }
    }
    let path = d.dir.join("profiles.json");
    if let Err(e) = save(&path, &V::Array(d.profiles.clone())) {
        d.profiles[idx] = old;
        return Err(bad(e));
    }
    if reload {
        // Settings are unchanged. apply() would retry with the candidate profile
        // on failure; restore the previous profile before any recovery launch.
        let result = async {
            d.stop().await?;
            d.start().await
        }
        .await;
        if let Err(e) = result {
            d.profiles[idx] = old;
            save(&path, &V::Array(d.profiles.clone()))
                .map_err(|_| bad("profile rollback failed; worker stopped"))?;
            d.start()
                .await
                .map_err(|_| bad("previous profile restored; worker stopped"))?;
            return Err(bad(e));
        }
    } else if active && rule_profile_changed && d.worker.is_some() {
        let ts_route = d.tailscale().route_config();
        let (_, routing) =
            compiled_routing_for(&d.dir, &d.settings, &d.profiles, ts_route.as_ref())
                .map_err(bad)?;
        if let Some(worker) = &d.worker
            && let Err(e) = worker.update_rules(routing).await
        {
            d.profiles[idx] = old;
            let _ = save(&path, &V::Array(d.profiles.clone()));
            return Err(bad(e));
        }
    }
    Ok(Json(summary(&next)))
}

async fn delete_profile(State(s): State<Shared>, RoutePath(id): RoutePath<String>) -> Reply {
    let mut d = s.lock().await;
    let idx = index_of(&d, &id).ok_or_else(|| missing("profile not found"))?;
    let active = d.settings["activeProfileId"] == id.as_str();
    let old_profile = d.profiles[idx].clone();
    let old_settings = d.settings.clone();
    if active {
        d.stop().await.map_err(bad)?;
    }
    d.profiles.remove(idx);
    let ppath = d.dir.join("profiles.json");
    if let Err(e) = save(&ppath, &V::Array(d.profiles.clone())) {
        d.profiles.insert(idx, old_profile);
        if active {
            let _ = d.start().await;
        }
        return Err(bad(e));
    }
    if active {
        let mut next = old_settings.clone();
        next["activeProfileId"] = json!("");
        next["autoSwitch"] = json!(false);
        next["directFallback"] = json!(false);
        next["backupNode"] = json!("");
        next["exitRoute"] = V::Null;
        d.settings = next;
        if let Err(e) = save(&d.dir.join("settings.json"), &d.settings) {
            d.settings = old_settings;
            d.profiles.insert(idx, old_profile);
            let _ = save(&ppath, &V::Array(d.profiles.clone()));
            let _ = save(&d.dir.join("settings.json"), &d.settings);
            let _ = d.start().await;
            return Err(bad(e));
        }
        if config::is_tailscale_profile(&old_profile) {
            d.tailscale().disable_and_stop().await;
        }
    }
    let status = d.status();
    Ok(Json(json!({
        "deleted": id,
        "activeProfileId": d.settings["activeProfileId"].clone(),
        "status": status,
    })))
}

async fn add_tailscale_profile(State(s): State<Shared>, body: Option<Json<V>>) -> Reply {
    let activate = body
        .as_ref()
        .and_then(|Json(v)| v["activate"].as_bool())
        .unwrap_or(true);
    let mut d = s.lock().await;
    let mut created_idx = None;
    let id = if let Some(existing) = d
        .profiles
        .iter()
        .find(|p| config::is_tailscale_profile(p))
        .and_then(|p| p["id"].as_str())
    {
        existing.to_owned()
    } else {
        let id = if d.profiles.iter().any(|p| p["id"] == "tailscale") {
            format!("tailscale-{}", now())
        } else {
            "tailscale".to_owned()
        };
        let profile = json!({
            "id": id,
            "kind": "tailscale",
            "name": "Tailscale",
            "format": config::TAILSCALE_PROFILE_FORMAT,
            "nodes": 1,
            "rawConfig": "",
            "selectedNode": "TAILSCALE",
            "updated": now(),
        });
        d.profiles.push(profile);
        let ppath = d.dir.join("profiles.json");
        if let Err(e) = save(&ppath, &V::Array(d.profiles.clone())) {
            d.profiles.pop();
            return Err(bad(e));
        }
        created_idx = Some(d.profiles.len() - 1);
        id
    };
    if activate {
        let mut next = d.settings.clone();
        next["activeProfileId"] = json!(id);
        if let Err(e) = d.apply(next, true).await {
            if let Some(idx) = created_idx {
                d.profiles.remove(idx);
                let _ = save(&d.dir.join("profiles.json"), &V::Array(d.profiles.clone()));
            }
            return Err(bad(e));
        }
    }
    let profile_summary = d
        .profiles
        .iter()
        .find(|p| p["id"] == id)
        .map(summary)
        .unwrap_or(V::Null);
    Ok(Json(json!({
        "profile": profile_summary,
        "status": d.status(),
    })))
}

async fn nodes_list(State(s): State<Shared>) -> Json<V> {
    let d = s.lock().await;
    let empty = json!({
        "activeProfileId": "",
        "selectedNode": "",
        "backupNode": d.settings["backupNode"].as_str().unwrap_or(""),
        "autoSwitch": d.settings["autoSwitch"] == true,
        "directFallback": d.settings["directFallback"] == true,
        "nodes": []
    });
    let Some(id) = d.settings["activeProfileId"]
        .as_str()
        .filter(|s| !s.is_empty())
    else {
        return Json(empty);
    };
    let Some(p) = d.profiles.iter().find(|p| p["id"] == id) else {
        return Json(empty);
    };
    let Ok(nodes) = config::list_nodes(p) else {
        return Json(empty);
    };
    Json(json!({
        "activeProfileId": id,
        "selectedNode": p["selectedNode"].as_str().unwrap_or(""),
        "backupNode": d.settings["backupNode"].as_str().unwrap_or(""),
        "autoSwitch": d.settings["autoSwitch"] == true,
        "directFallback": d.settings["directFallback"] == true,
        "nodes": nodes.iter().map(|n| json!({
            "name": n.name,
            "protocol": n.protocol,
            "udp": n.udp,
            "tls": n.tls,
            "ws": n.ws,
        })).collect::<Vec<_>>()
    }))
}

async fn nodes_select(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let name = body["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("name required"))?
        .to_owned();
    let activate = body["activate"] == true;
    let mut d = s.lock().await;
    let id = d.settings["activeProfileId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("no active profile"))?
        .to_owned();
    let idx = index_of(&d, &id).ok_or_else(|| bad("no active profile"))?;
    let nodes = config::list_nodes(&d.profiles[idx]).map_err(bad)?;
    if !nodes.iter().any(|n| n.name == name) {
        return Err(bad("unknown node"));
    }
    let old = d.profiles[idx].clone();
    let old_settings = d.settings.clone();
    let mut next = old.clone();
    next["selectedNode"] = json!(name);
    let mut settings = old_settings.clone();
    let backup_conflict =
        settings["autoSwitch"] == true && settings["backupNode"].as_str() == Some(name.as_str());
    if settings["backupNode"].as_str() == Some(name.as_str()) {
        settings["autoSwitch"] = json!(false);
        settings["backupNode"] = json!("");
    }
    if d.is_running() && !backup_conflict {
        let hot = match d.worker.as_mut() {
            Some(worker) => worker.select("GLOBAL", &name).await,
            None => Err("核心未运行".to_owned()),
        };
        match hot {
            Ok(_) => {
                let path = d.dir.join("profiles.json");
                d.profiles[idx] = next;
                if let Err(e) = save(&path, &V::Array(d.profiles.clone())) {
                    d.profiles[idx] = old.clone();
                    let previous = old["selectedNode"].as_str().unwrap_or("");
                    if let Some(worker) = d.worker.as_mut() {
                        let _ = worker.select("GLOBAL", previous).await;
                    }
                    return Err(bad(e));
                }
                let settings_changed = settings != old_settings;
                if settings_changed {
                    d.settings = settings;
                    if let Err(e) = save(&d.dir.join("settings.json"), &d.settings) {
                        d.settings = old_settings.clone();
                        d.profiles[idx] = old.clone();
                        let _ = save(&path, &V::Array(d.profiles.clone()));
                        let previous = old["selectedNode"].as_str().unwrap_or("");
                        if let Some(worker) = d.worker.as_mut() {
                            let _ = worker.select("GLOBAL", previous).await;
                        }
                        return Err(bad(e));
                    }
                }
                d.logs
                    .push("info", "daemon", &format!("热切换节点: {name}"));
                return Ok(Json(d.status()));
            }
            Err(e) => {
                d.logs
                    .push("warn", "daemon", &format!("热切换节点失败，回退重启: {e}"));
            }
        }
    }
    d.profiles[idx] = next.clone();
    let path = d.dir.join("profiles.json");
    if let Err(e) = save(&path, &V::Array(d.profiles.clone())) {
        d.profiles[idx] = old;
        return Err(bad(e));
    }
    if let Err(e) = d.apply(settings, activate).await {
        d.profiles[idx] = old;
        let _ = save(&path, &V::Array(d.profiles.clone()));
        d.settings = old_settings;
        let _ = save(&d.dir.join("settings.json"), &d.settings);
        return Err(bad(e));
    }
    Ok(Json(d.status()))
}

fn rule_type(rule: &str) -> &'static str {
    if rule.contains('/') {
        "IP-CIDR"
    } else if rule.parse::<IpAddr>().is_ok() {
        "IP"
    } else {
        "DOMAIN-SUFFIX"
    }
}

fn route_entries(value: &V) -> Vec<&V> {
    match value {
        V::Null => Vec::new(),
        V::Object(_) => vec![value],
        V::Array(items) => items.iter().collect(),
        _ => Vec::new(),
    }
}

fn route_target(entry: &V) -> (String, &'static str) {
    if let Some(node) = entry["node"].as_str() {
        return (node.to_owned(), "node");
    }
    let port = entry["port"].as_u64().unwrap_or(0);
    (format!("Tailscale 127.0.0.1:{port}"), "tailscale")
}

fn primary_node(d: &Daemon) -> String {
    if config::no_active_profile(&d.settings, &d.profiles) && d.tailscale().route_config().is_some()
    {
        return "TAILSCALE".into();
    }
    if let Some(id) = d.settings["activeProfileId"]
        .as_str()
        .filter(|s| !s.is_empty())
        && let Some(p) = d.profiles.iter().find(|p| p["id"] == id)
        && let Some(name) = p["selectedNode"].as_str().filter(|s| !s.is_empty())
    {
        return name.to_owned();
    }
    config::selected(&d.settings, &d.profiles)
        .map(|node| node.name)
        .unwrap_or_else(|_| "未选择节点".into())
}

fn settings_mode(settings: &V) -> Result<rill::router::RoutingMode, String> {
    let raw = settings["mode"].as_str().ok_or("invalid mode")?;
    rill::router::RoutingMode::parse(raw).map_err(str::to_string)
}

fn settings_rule_specs(settings: &V) -> Result<Vec<rill::router::RuleSpec>, String> {
    match settings.get("rules") {
        None | Some(V::Null) => Ok(Vec::new()),
        Some(value) => rill::router::parse_rules_value(value),
    }
}

/// Compile `settings["mode"]` + `settings["rules"]` with the referenced `.rrs`
/// sets on disk, returning the in-memory plan and the compact worker routing
/// document (`{"mode","rules","ruleSets"}`).
fn compiled_routing(dir: &Path, settings: &V) -> Result<(rill::router::RulePlan, V), String> {
    let mode = settings_mode(settings)?;
    let specs = settings_rule_specs(settings)?;
    let (sets, encoded) = rulesets::load_referenced(dir, &specs)?;
    let plan = rill::router::RulePlan::compile(mode, &specs, &sets)?;
    let rules = match settings.get("rules") {
        Some(value) if !value.is_null() => value.clone(),
        _ => json!([]),
    };
    let routing = json!({
        "mode": plan.mode.as_str(),
        "rules": rules,
        "ruleSets": encoded,
    });
    Ok((plan, routing))
}

/// Compile routing including the embedded Tailscale coexistence outbound and
/// its high-priority split rules when the helper is running.
fn compiled_routing_for(
    dir: &Path,
    settings: &V,
    profiles: &[V],
    tailscale_route: Option<&config::TailscaleRouteConfig>,
) -> Result<(rill::router::RulePlan, V), String> {
    let resolved = config::settings_with_resolved_rules(settings, profiles);
    let Some(route) = tailscale_route else {
        return compiled_routing(dir, &resolved);
    };
    let mode = settings_mode(&resolved)?;
    let Some(routing) = config::effective_routing_document(settings, profiles, dir, Some(route))?
    else {
        // A profile may opt out while the global helper is still running.
        return compiled_routing(dir, &resolved);
    };
    let plan = rill::router::compile_routing_value(&routing, mode, true)?;
    Ok((plan, routing))
}

fn rule_profiles_summary(settings: &V, profiles: &[V]) -> Vec<V> {
    let default_id = settings
        .get("defaultRuleProfile")
        .and_then(V::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("global");
    let used_by = |rp_id: &str| -> Vec<V> {
        profiles
            .iter()
            .filter(|p| {
                let bound = p["ruleProfileId"].as_str().unwrap_or("");
                if bound.is_empty() {
                    rp_id == default_id
                } else {
                    bound == rp_id
                }
            })
            .map(|p| {
                json!({
                    "id": p["id"],
                    "name": p["name"],
                })
            })
            .collect()
    };
    let mut out = Vec::new();
    for mut builtin in rill::router::builtin_rule_profiles() {
        let id = builtin["id"].as_str().unwrap_or("").to_owned();
        builtin["isDefault"] = json!(default_id == id);
        builtin["usedBy"] = json!(used_by(&id));
        out.push(builtin);
    }
    let global_rules = match settings.get("rules") {
        Some(v) if v.is_array() => v.clone(),
        _ => json!([]),
    };
    out.push(json!({
        "id": "global",
        "name": "全局自定义规则",
        "builtin": false,
        "editable": true,
        "deletable": false,
        "description": "默认全局分流规则列表",
        "rules": global_rules,
        "isDefault": default_id == "global",
        "usedBy": used_by("global"),
    }));
    if let Some(custom) = settings.get("ruleProfiles").and_then(V::as_array) {
        for item in custom {
            let id = item["id"].as_str().unwrap_or("");
            let mut entry = item.clone();
            entry["builtin"] = json!(false);
            entry["editable"] = json!(true);
            entry["deletable"] = json!(true);
            entry["isDefault"] = json!(default_id == id);
            entry["usedBy"] = json!(used_by(id));
            out.push(entry);
        }
    }
    out
}

fn exit_route_rows(d: &Daemon) -> Result<Vec<V>, String> {
    rill::exit_route::parse_routes(&d.settings["exitRoute"])?;
    let entries = route_entries(&d.settings["exitRoute"]);
    let mut rules = Vec::new();
    let mut index = 0u64;
    for (group, entry) in entries.iter().enumerate() {
        let (target, kind) = route_target(entry);
        for rule in entry["rules"].as_array().into_iter().flatten() {
            let payload = rule.as_str().unwrap_or("");
            index += 1;
            rules.push(json!({
                "index": index,
                "group": group + 1,
                "type": rule_type(payload),
                "payload": payload,
                "target": target,
                "targetKind": kind,
            }));
        }
    }
    index += 1;
    rules.push(json!({
        "index": index,
        "group": entries.len() + 1,
        "type": "MATCH",
        "payload": "*",
        "target": primary_node(d),
        "targetKind": "default",
    }));
    Ok(rules)
}

async fn rules_list(State(s): State<Shared>) -> Reply {
    let d = s.lock().await;
    let ts_route = d.tailscale().route_config();
    let (plan, _) =
        compiled_routing_for(&d.dir, &d.settings, &d.profiles, ts_route.as_ref()).map_err(bad)?;
    let mode = settings_mode(&d.settings).map_err(bad)?;
    let default_rp = d
        .settings
        .get("defaultRuleProfile")
        .and_then(V::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("global");
    Ok(Json(json!({
        "mode": mode.as_str(),
        "rules": plan.describe_rules(),
        "ruleSets": rulesets::list(&d.dir),
        "ruleProfiles": rule_profiles_summary(&d.settings, &d.profiles),
        "activeRuleProfileId": config::active_rule_profile_id(&d.settings, &d.profiles),
        "defaultRuleProfile": default_rp,
        "tailscaleRoutes": exit_route_rows(&d).map_err(bad)?,
    })))
}

fn parse_target(query: &str) -> Option<rill::Target> {
    use rill::{Host, Target};
    let ip_target = |ip: IpAddr, port: u16| {
        (port != 0).then_some(Target {
            host: Host::Ip(ip),
            port,
        })
    };
    if let Some(rest) = query.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let ip: IpAddr = host.parse().ok()?;
        let port = if tail.is_empty() {
            443
        } else {
            tail.strip_prefix(':')?.parse::<u16>().ok()?
        };
        return ip_target(ip, port);
    }
    if let Ok(socket) = query.parse::<SocketAddr>() {
        return ip_target(socket.ip(), socket.port());
    }
    if let Ok(ip) = query.parse::<IpAddr>() {
        return ip_target(ip, 443);
    }
    let (host, port) = if let Some((host, port)) = query.rsplit_once(':') {
        if host.contains(':') {
            return None;
        }
        (host, port.parse::<u16>().ok()?)
    } else {
        (query, 443)
    };
    if port == 0 {
        return None;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 || host.contains(':') {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        || host
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
    {
        return None;
    }
    Some(Target {
        host: Host::Domain(host.to_owned()),
        port,
    })
}

async fn rules_match(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let query = body["query"]
        .as_str()
        .ok_or_else(|| bad("query required"))?
        .trim();
    if query.is_empty() || query.chars().count() > 260 {
        return Err(bad("invalid query"));
    }
    let target = parse_target(query).ok_or_else(|| bad("invalid query"))?;
    let network = match body.get("network") {
        None | Some(V::Null) => rill::router::NetProto::Tcp,
        Some(V::String(raw)) => rill::router::NetProto::parse(raw).map_err(bad)?,
        Some(_) => return Err(bad("invalid network")),
    };
    let d = s.lock().await;
    let ts_route = d.tailscale().route_config();
    let (plan, _) =
        compiled_routing_for(&d.dir, &d.settings, &d.profiles, ts_route.as_ref()).map_err(bad)?;
    let mode = settings_mode(&d.settings).map_err(bad)?;
    let decision = plan.evaluate(network, &target);
    let matched = decision.rule_index.is_some();
    let (target_name, target_kind, policy) = match &decision.action {
        rill::router::RuleAction::Direct => ("DIRECT".to_owned(), "direct", "直接连接".to_owned()),
        rill::router::RuleAction::Reject => ("REJECT".to_owned(), "reject", "拒绝连接".to_owned()),
        rill::router::RuleAction::Outbound(name) if matched && name != "GLOBAL" => {
            (name.clone(), "node", "仅走指定出口，失败即断开".to_owned())
        }
        rill::router::RuleAction::Outbound(_) => {
            let ts_route = d.tailscale().route_config();
            if config::no_active_profile(&d.settings, &d.profiles) && ts_route.is_some() {
                let policy = if ts_route.as_ref().is_some_and(|route| route.exit_node) {
                    "经内置 Tailscale 出口节点"
                } else {
                    "经内置 Tailscale 小核"
                };
                ("TAILSCALE".to_owned(), "default", policy.to_owned())
            } else {
                let policy = match (
                    d.settings["autoSwitch"] == true,
                    d.settings["directFallback"] == true,
                ) {
                    (true, true) => "备用后允许直连",
                    (true, false) => "仅备用节点",
                    (false, true) => "允许直连",
                    (false, false) => "严格模式",
                };
                (primary_node(&d), "default", policy.to_owned())
            }
        }
    };
    Ok(Json(json!({
        "query": query,
        "network": network.as_str(),
        "mode": mode.as_str(),
        "matched": matched,
        "ruleIndex": decision.rule_index,
        "rule": decision.rule_label,
        "target": target_name,
        "targetKind": target_kind,
        "policy": policy,
    })))
}

async fn save_rules(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let obj = body.as_object().ok_or_else(|| bad("object required"))?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "rules" | "mode") {
            return Err(bad("unsupported rule field"));
        }
    }
    let rules = body.get("rules").ok_or_else(|| bad("rules required"))?;
    rill::router::parse_rules_value(rules).map_err(bad)?;
    let mut d = s.lock().await;
    let mode = match obj.get("mode") {
        None | Some(V::Null) => settings_mode(&d.settings).map_err(bad)?,
        Some(V::String(raw)) => rill::router::RoutingMode::parse(raw).map_err(bad)?,
        Some(_) => return Err(bad("invalid mode")),
    };
    let mut next = d.settings.clone();
    next["mode"] = json!(mode.as_str());
    next["rules"] = rules.clone();
    config::validate(&next).map_err(bad)?;
    let ts_route = d.tailscale().route_config();
    let (plan, routing) =
        compiled_routing_for(&d.dir, &next, &d.profiles, ts_route.as_ref()).map_err(bad)?;
    d.check();
    if let Some(worker) = &d.worker {
        let result = worker.update_rules(routing).await;
        if let Err(e) = result {
            return Err(bad(e));
        }
    }
    let prev = d.settings.clone();
    d.settings = next;
    if let Err(e) = save(&d.dir.join("settings.json"), &d.settings) {
        d.settings = prev.clone();
        if d.worker.is_some()
            && let Ok((_, old_routing)) =
                compiled_routing_for(&d.dir, &prev, &d.profiles, ts_route.as_ref())
        {
            let _ = d.worker.as_ref().unwrap().update_rules(old_routing).await;
        }
        return Err(bad(e));
    }
    d.logs.push(
        "info",
        "daemon",
        &format!("更新分流规则: {} 条", plan.rules.len()),
    );
    Ok(Json(json!({
        "mode": mode.as_str(),
        "rules": plan.describe_rules(),
        "ruleCount": plan.rules.len(),
    })))
}

async fn set_mode(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    body.as_object().ok_or_else(|| bad("object required"))?;
    let raw = body
        .get("mode")
        .and_then(V::as_str)
        .ok_or_else(|| bad("mode required"))?;
    let mode = rill::router::RoutingMode::parse(raw).map_err(bad)?.as_str();
    let mut d = s.lock().await;
    let mut next = d.settings.clone();
    next["mode"] = json!(mode);
    config::validate(&next).map_err(bad)?;
    d.check();
    let ts_route = d.tailscale().route_config();
    if d.worker.is_some() {
        if ts_route.is_some() {
            let (_, routing) =
                compiled_routing_for(&d.dir, &next, &d.profiles, ts_route.as_ref()).map_err(bad)?;
            let result = d.worker.as_ref().unwrap().update_rules(routing).await;
            if let Err(e) = result {
                return Err(bad(e));
            }
            let old = d.settings["mode"].as_str().unwrap_or("global").to_owned();
            d.settings = next;
            if let Err(e) = save(&d.dir.join("settings.json"), &d.settings) {
                d.settings["mode"] = json!(old);
                if d.worker.is_some()
                    && let Ok((_, old_routing)) =
                        compiled_routing_for(&d.dir, &d.settings, &d.profiles, ts_route.as_ref())
                {
                    let _ = d.worker.as_ref().unwrap().update_rules(old_routing).await;
                }
                return Err(bad(e));
            }
            d.logs
                .push("info", "daemon", &format!("切换运行模式: {mode}"));
            return Ok(Json(d.status()));
        }
        let result = d.worker.as_ref().unwrap().set_mode(mode).await;
        if let Err(e) = result {
            return Err(bad(e));
        }
        let old = d.settings["mode"].as_str().unwrap_or("global").to_owned();
        d.settings = next;
        if let Err(e) = save(&d.dir.join("settings.json"), &d.settings) {
            d.settings["mode"] = json!(old);
            if let Some(worker) = &d.worker {
                let _ = worker.set_mode(&old).await;
            }
            return Err(bad(e));
        }
        d.logs
            .push("info", "daemon", &format!("切换运行模式: {mode}"));
        return Ok(Json(d.status()));
    }
    d.apply(next, false).await.map_err(bad)?;
    d.logs
        .push("info", "daemon", &format!("切换运行模式: {mode}"));
    Ok(Json(d.status()))
}

fn rules_array_references_set(rules: &V, name: &str) -> bool {
    rules.as_array().into_iter().flatten().any(|rule| {
        rule["type"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("RULE-SET"))
            && rule["payload"].as_str() == Some(name)
    })
}

fn rules_reference_set(settings: &V, name: &str) -> bool {
    if rules_array_references_set(&settings["rules"], name) {
        return true;
    }
    settings["ruleProfiles"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|rp| rules_array_references_set(&rp["rules"], name))
}

async fn rulesets_list(State(s): State<Shared>) -> Json<V> {
    let d = s.lock().await;
    Json(json!({"ruleSets": rulesets::list(&d.dir)}))
}

async fn rulesets_create(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let obj = body.as_object().ok_or_else(|| bad("object required"))?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "name" | "source" | "rrsBase64" | "url") {
            return Err(bad("unsupported rule set field"));
        }
    }
    let name = obj
        .get("name")
        .and_then(V::as_str)
        .ok_or_else(|| bad("name required"))?
        .to_owned();
    if !rulesets::valid_name(&name) {
        return Err(bad("invalid rule set name"));
    }
    let source = match obj.get("source") {
        None | Some(V::Null) => None,
        Some(V::String(text)) => Some(text.clone()),
        Some(_) => return Err(bad("source must be a string")),
    };
    let encoded = match obj.get("rrsBase64") {
        None | Some(V::Null) => None,
        Some(V::String(text)) => Some(text.clone()),
        Some(_) => return Err(bad("rrsBase64 must be a string")),
    };
    let url = match obj.get("url") {
        None | Some(V::Null) => None,
        Some(V::String(text)) => Some(text.clone()),
        Some(_) => return Err(bad("url must be a string")),
    };
    let summary = match (source, encoded, url) {
        (Some(source), None, None) => {
            let d = s.lock().await;
            rulesets::save_from_source(&d.dir, &name, &source).map_err(bad)?
        }
        (None, Some(encoded), None) => {
            let d = s.lock().await;
            rulesets::save_from_base64(&d.dir, &name, &encoded).map_err(bad)?
        }
        (None, None, Some(url)) => {
            let dir = { s.lock().await.dir.clone() };
            let name_clone = name.clone();
            tokio::task::spawn_blocking(move || {
                rulesets::fetch_and_save_from_url(&dir, &name_clone, &url)
            })
            .await
            .map_err(|_| bad("规则集下载任务中断"))?
            .map_err(bad)?
        }
        _ => return Err(bad("provide exactly one of source, rrsBase64, or url")),
    };
    let d = s.lock().await;
    if rules_reference_set(&d.settings, &name) && d.worker.is_some() {
        let ts_route = d.tailscale().route_config();
        let (_, routing) =
            compiled_routing_for(&d.dir, &d.settings, &d.profiles, ts_route.as_ref())
                .map_err(bad)?;
        if let Some(worker) = &d.worker {
            let result = worker.update_rules(routing).await;
            if let Err(e) = result {
                return Err(bad(e));
            }
        }
        d.logs
            .push("info", "daemon", &format!("热更新规则集: {name}"));
    }
    Ok(Json(summary))
}

async fn rulesets_update(State(s): State<Shared>, RoutePath(name): RoutePath<String>) -> Reply {
    if !rulesets::valid_name(&name) {
        return Err(bad("invalid rule set name"));
    }
    let (dir, url) = {
        let d = s.lock().await;
        let url = rulesets::source_url(&d.dir, &name)
            .map_err(bad)?
            .ok_or_else(|| bad("该规则集未记录远程链接，无法自动更新"))?;
        (d.dir.clone(), url)
    };
    let name_clone = name.clone();
    let summary = tokio::task::spawn_blocking(move || {
        rulesets::fetch_and_save_from_url(&dir, &name_clone, &url)
    })
    .await
    .map_err(|_| bad("规则集更新任务中断"))?
    .map_err(bad)?;
    let d = s.lock().await;
    if rules_reference_set(&d.settings, &name) && d.worker.is_some() {
        let ts_route = d.tailscale().route_config();
        let (_, routing) =
            compiled_routing_for(&d.dir, &d.settings, &d.profiles, ts_route.as_ref())
                .map_err(bad)?;
        if let Some(worker) = &d.worker {
            let result = worker.update_rules(routing).await;
            if let Err(e) = result {
                return Err(bad(e));
            }
        }
        d.logs.push(
            "info",
            "daemon",
            &format!("已远程更新并热重载规则集: {name}"),
        );
    }
    Ok(Json(summary))
}

async fn rule_profiles_save(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let obj = body.as_object().ok_or_else(|| bad("object required"))?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "id" | "name" | "description" | "rules") {
            return Err(bad("unsupported rule profile field"));
        }
    }
    let id = obj
        .get("id")
        .and_then(V::as_str)
        .ok_or_else(|| bad("id required"))?
        .trim()
        .to_owned();
    if !config::valid_rule_profile_id(&id) {
        return Err(bad(
            "规则方案 ID 仅支持英文、数字、- 和 _，且不可与内置冲突",
        ));
    }
    let name = obj
        .get("name")
        .and_then(V::as_str)
        .ok_or_else(|| bad("name required"))?
        .trim()
        .to_owned();
    let description = obj
        .get("description")
        .and_then(V::as_str)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let rules = obj
        .get("rules")
        .ok_or_else(|| bad("rules required"))?
        .clone();
    let specs = rill::router::parse_rules_value(&rules).map_err(bad)?;
    let mut d = s.lock().await;
    // Validate referenced .rrs sets exist before saving.
    let (sets, _) = rulesets::load_referenced(&d.dir, &specs).map_err(bad)?;
    rill::router::RulePlan::compile(rill::router::RoutingMode::Rule, &specs, &sets).map_err(bad)?;

    let mut next = d.settings.clone();
    let mut list = next
        .get("ruleProfiles")
        .and_then(V::as_array)
        .cloned()
        .unwrap_or_default();
    let entry = json!({
        "id": id,
        "name": name,
        "description": description,
        "rules": rules,
    });
    if let Some(existing) = list
        .iter_mut()
        .find(|item| item["id"].as_str() == Some(&id))
    {
        *existing = entry;
    } else {
        list.push(entry);
    }
    next["ruleProfiles"] = V::Array(list);
    config::validate(&next).map_err(bad)?;

    let prev = d.settings.clone();
    let active_rp = config::active_rule_profile_id(&next, &d.profiles);
    let ts_route = d.tailscale().route_config();
    let hot_routing = if active_rp == id && d.worker.is_some() {
        let (_, routing) =
            compiled_routing_for(&d.dir, &next, &d.profiles, ts_route.as_ref()).map_err(bad)?;
        Some(routing)
    } else {
        None
    };
    d.settings = next;
    if let Err(e) = save(&d.dir.join("settings.json"), &d.settings) {
        d.settings = prev;
        return Err(bad(e));
    }
    if let (Some(worker), Some(routing)) = (&d.worker, hot_routing)
        && let Err(e) = worker.update_rules(routing).await
    {
        return Err(bad(e));
    }
    d.logs.push(
        "info",
        "daemon",
        &format!("保存分流规则方案: {name} ({id})"),
    );
    Ok(Json(json!({
        "ruleProfiles": rule_profiles_summary(&d.settings, &d.profiles),
        "activeRuleProfileId": config::active_rule_profile_id(&d.settings, &d.profiles),
    })))
}

async fn rule_profiles_set_default(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let id = body
        .get("id")
        .and_then(V::as_str)
        .ok_or_else(|| bad("id required"))?
        .trim()
        .to_owned();
    let mut d = s.lock().await;
    if !config::rule_profile_exists(&d.settings, &id) {
        return Err(bad(format!("unknown rule profile: {id}")));
    }
    let mut next = d.settings.clone();
    if id.is_empty() || id == "global" {
        if let Some(map) = next.as_object_mut() {
            map.remove("defaultRuleProfile");
        }
    } else {
        next["defaultRuleProfile"] = json!(id);
    }
    config::validate(&next).map_err(bad)?;
    let ts_route = d.tailscale().route_config();
    let hot_routing = if d.worker.is_some() {
        let (_, routing) =
            compiled_routing_for(&d.dir, &next, &d.profiles, ts_route.as_ref()).map_err(bad)?;
        Some(routing)
    } else {
        None
    };
    let prev = d.settings.clone();
    d.settings = next;
    if let Err(e) = save(&d.dir.join("settings.json"), &d.settings) {
        d.settings = prev;
        return Err(bad(e));
    }
    if let (Some(worker), Some(routing)) = (&d.worker, hot_routing)
        && let Err(e) = worker.update_rules(routing).await
    {
        return Err(bad(e));
    }
    Ok(Json(json!({
        "defaultRuleProfile": d.settings.get("defaultRuleProfile").and_then(V::as_str).unwrap_or("global"),
        "ruleProfiles": rule_profiles_summary(&d.settings, &d.profiles),
        "activeRuleProfileId": config::active_rule_profile_id(&d.settings, &d.profiles),
    })))
}

async fn rule_profiles_delete(State(s): State<Shared>, RoutePath(id): RoutePath<String>) -> Reply {
    if !config::valid_rule_profile_id(&id) {
        return Err(bad("内置或全局规则方案不可删除"));
    }
    let mut d = s.lock().await;
    if d.profiles
        .iter()
        .any(|p| p["ruleProfileId"].as_str() == Some(&id))
    {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({"error": "有订阅正在使用该规则方案，请先切换订阅的规则方案"})),
        ));
    }
    let mut next = d.settings.clone();
    let mut list = next
        .get("ruleProfiles")
        .and_then(V::as_array)
        .cloned()
        .unwrap_or_default();
    let before = list.len();
    list.retain(|item| item["id"].as_str() != Some(&id));
    if list.len() == before {
        return Err(missing("rule profile not found"));
    }
    next["ruleProfiles"] = V::Array(list);
    if next.get("defaultRuleProfile").and_then(V::as_str) == Some(&id)
        && let Some(map) = next.as_object_mut()
    {
        map.remove("defaultRuleProfile");
    }
    config::validate(&next).map_err(bad)?;
    let prev = d.settings.clone();
    d.settings = next;
    if let Err(e) = save(&d.dir.join("settings.json"), &d.settings) {
        d.settings = prev;
        return Err(bad(e));
    }
    if d.worker.is_some() {
        let ts_route = d.tailscale().route_config();
        if let (Ok((_, routing)), Some(worker)) = (
            compiled_routing_for(&d.dir, &d.settings, &d.profiles, ts_route.as_ref()),
            d.worker.as_ref(),
        ) {
            let _ = worker.update_rules(routing).await;
        }
    }
    Ok(Json(json!({"deleted": id})))
}

async fn rulesets_delete(State(s): State<Shared>, RoutePath(name): RoutePath<String>) -> Reply {
    if !rulesets::valid_name(&name) {
        return Err(bad("invalid rule set name"));
    }
    let d = s.lock().await;
    if rules_reference_set(&d.settings, &name) {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({"error": "该规则集正在被规则引用，请先移除相关规则"})),
        ));
    }
    match rulesets::delete(&d.dir, &name) {
        Ok(()) => Ok(Json(json!({"deleted": name}))),
        Err(e) if e.contains("not found") => Err(missing(e)),
        Err(e) => Err(bad(e)),
    }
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
fn merge_settings_patch(obj: &serde_json::Map<String, V>, next: &mut V) -> Result<(), String> {
    for (k, v) in obj {
        if !matches!(
            k.as_str(),
            "mode"
                | "rules"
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
                | "dns"
        ) {
            return Err("unsupported Rust setting".into());
        }
        next[k] = v.clone()
    }
    if obj.get("tunMode").and_then(V::as_bool) == Some(true) && !obj.contains_key("fakeIp") {
        next["fakeIp"] = json!(true);
    }
    Ok(())
}

async fn patch(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let mut d = s.lock().await;
    let obj = body.as_object().ok_or_else(|| bad("object required"))?;
    // A second window must not change the requested state mid-authorization.
    let _tun_guard = if obj.contains_key("tunMode") || obj.contains_key("fakeIp") {
        reserve_tun_admin(d.tun_service.is_dry_run()).map_err(bad)?
    } else {
        None
    };
    let mut next = d.settings.clone();
    merge_settings_patch(obj, &mut next).map_err(bad)?;
    config::validate(&next).map_err(bad)?;
    let routing_only = obj
        .keys()
        .all(|key| matches!(key.as_str(), "mode" | "rules"));
    let has_rules = obj.contains_key("rules");
    let has_mode = obj.contains_key("mode");
    let ts_route = d.tailscale().route_config();
    let compiled = if has_rules || (has_mode && ts_route.is_some()) {
        Some(compiled_routing_for(&d.dir, &next, &d.profiles, ts_route.as_ref()).map_err(bad)?)
    } else {
        None
    };
    d.check();
    if routing_only && d.worker.is_some() {
        if let Some((plan, routing)) = &compiled {
            let result = d
                .worker
                .as_ref()
                .unwrap()
                .update_rules(routing.clone())
                .await;
            if let Err(e) = result {
                return Err(bad(e));
            }
            let prev = d.settings.clone();
            let old_routing = compiled_routing_for(&d.dir, &prev, &d.profiles, ts_route.as_ref())
                .ok()
                .map(|(_, r)| r);
            let old_mode = prev["mode"].as_str().unwrap_or("global").to_owned();
            d.settings = next;
            if let Err(e) = save(&d.dir.join("settings.json"), &d.settings) {
                d.settings = prev;
                if let Some(old) = old_routing {
                    let _ = d.worker.as_ref().unwrap().update_rules(old).await;
                } else if let Some(worker) = &d.worker {
                    let _ = worker.set_mode(&old_mode).await;
                }
                return Err(bad(e));
            }
            if has_mode {
                let mode = d.settings["mode"].as_str().unwrap_or("global");
                d.logs
                    .push("info", "daemon", &format!("切换运行模式: {mode}"));
            }
            if has_rules {
                d.logs.push(
                    "info",
                    "daemon",
                    &format!("更新分流规则: {} 条", plan.rules.len()),
                );
            }
            return Ok(Json(d.public()));
        }
        let mode = next["mode"].as_str().unwrap_or("global").to_owned();
        let old_mode = d.settings["mode"].as_str().unwrap_or("global").to_owned();
        let result = d.worker.as_ref().unwrap().set_mode(&mode).await;
        if let Err(e) = result {
            return Err(bad(e));
        }
        d.settings = next;
        if let Err(e) = save(&d.dir.join("settings.json"), &d.settings) {
            d.settings["mode"] = json!(old_mode);
            let _ = d.worker.as_ref().unwrap().set_mode(&old_mode).await;
            return Err(bad(e));
        }
        d.logs
            .push("info", "daemon", &format!("切换运行模式: {mode}"));
        return Ok(Json(d.public()));
    }
    d.apply(next, false).await.map_err(bad)?;
    if has_rules {
        let count = d.settings["rules"].as_array().map_or(0, Vec::len);
        d.logs
            .push("info", "daemon", &format!("更新分流规则: {count} 条"));
    }
    if has_mode {
        let mode = d.settings["mode"].as_str().unwrap_or("global").to_owned();
        d.logs
            .push("info", "daemon", &format!("切换运行模式: {mode}"));
    }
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
// Native Windows health lives in the helper, not in the client. Keep the
// synchronous pipe exchange off the daemon's single-threaded runtime and
// outside its mutex. Dry-run and macOS use the original client's local state.
async fn windows_health_snapshot(s: &Shared) -> Option<V> {
    if !cfg!(windows) || s.lock().await.tun_service.is_dry_run() {
        return None;
    }
    Some(
        tokio::task::spawn_blocking(|| {
            crate::tun_service::TunServiceClient::with_dry_run(false).status()
        })
        .await
        .unwrap_or_else(|e| json!({"platform":"windows","error":e.to_string()})),
    )
}

async fn tun_service_status(State(s): State<Shared>) -> Json<V> {
    if let Some(service) = windows_health_snapshot(&s).await {
        return Json(service);
    }
    Json(s.lock().await.tun_service.status())
}

// One system service per Windows machine. Retain the reservation even if the
// caller disconnects or times out while a blocking UAC operation is running.
static TUN_ADMIN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn tun_admin_task(
    guard: Option<tokio::sync::MutexGuard<'static, ()>>,
    deadline: Duration,
    operation: impl FnOnce() -> Result<(), String> + Send + 'static,
) -> Result<Option<tokio::sync::MutexGuard<'static, ()>>, String> {
    let bounded = guard.is_some();
    let task = tokio::task::spawn_blocking(move || operation().map(|_| guard));
    let result = if bounded {
        tokio::time::timeout(deadline, task)
            .await
            .map_err(|_| "TUN 管理员操作超时，请稍后检查服务状态")?
    } else {
        task.await
    };
    result.map_err(|e| format!("TUN 服务任务失败: {e}"))?
}

fn reserve_tun_admin(
    dry_run: bool,
) -> Result<Option<tokio::sync::MutexGuard<'static, ()>>, String> {
    if cfg!(windows) && !dry_run {
        return TUN_ADMIN
            .try_lock()
            .map(Some)
            .map_err(|_| "TUN 服务操作正在进行".into());
    }
    Ok(None)
}

fn disable_tun_setting(d: &mut Daemon) -> Result<(), String> {
    if d.settings["tunMode"] == true {
        let mut next = d.settings.clone();
        next["tunMode"] = json!(false);
        config::validate(&next).map_err(|e| format!("关闭 TUN 设置失败: {e}"))?;
        save(&d.dir.join("settings.json"), &next).map_err(|e| format!("保存设置失败: {e}"))?;
        d.settings = next;
    }
    Ok(())
}

async fn tun_service_result(s: &Shared) -> Reply {
    let health = windows_health_snapshot(s).await;
    let mut d = s.lock().await;
    d.check();
    let status = d.status_with_tun(health.unwrap_or_else(|| d.tun_service.status()));
    Ok(Json(
        json!({"ok":true, "tunService":status["tunService"], "status":status}),
    ))
}

async fn tun_service_plan() -> Json<V> {
    Json(crate::tun_service::install_plan())
}

/// One-click privileged install. The administrator prompt runs on a blocking
/// thread without holding the daemon lock so other API calls stay responsive.
async fn tun_service_install(State(s): State<Shared>, body: Bytes) -> Reply {
    let enable_tun = if body.iter().all(u8::is_ascii_whitespace) {
        false
    } else {
        let value: V =
            serde_json::from_slice(&body).map_err(|e| bad(format!("请求体不是有效 JSON: {e}")))?;
        let obj = value.as_object().ok_or_else(|| bad("object required"))?;
        match obj.get("enableTun") {
            None | Some(V::Null) => false,
            Some(V::Bool(flag)) => *flag,
            Some(_) => return Err(bad("enableTun 必须为布尔值")),
        }
    };
    let dry_run = s.lock().await.tun_service.is_dry_run();
    let guard = reserve_tun_admin(dry_run).map_err(bad)?;
    let _guard = tun_admin_task(guard, Duration::from_secs(90), move || {
        crate::tun_service::TunServiceClient::install_blocking(dry_run)
    })
    .await
    .map_err(bad)?;
    let mut d = s.lock().await;
    d.logs.push("info", "daemon", "安装独立提权 TUN 服务成功");
    if enable_tun {
        let mut next = d.settings.clone();
        let patch = json!({"tunMode": true, "fakeIp": true});
        merge_settings_patch(patch.as_object().unwrap(), &mut next).map_err(bad)?;
        config::validate(&next).map_err(bad)?;
        d.apply(next, false).await.map_err(bad)?;
    }
    drop(d);
    tun_service_result(&s).await
}

async fn tun_service_uninstall(State(s): State<Shared>) -> Reply {
    let dry_run = {
        let mut d = s.lock().await;
        if !cfg!(windows) {
            if d.tun_service.is_active()
                && let Err(e) = d.tun_service.stop()
            {
                d.logs
                    .push("error", "daemon", &format!("停止独立 TUN 服务失败: {e}"));
            }
            disable_tun_setting(&mut d).map_err(bad)?;
        }
        d.tun_service.is_dry_run()
    };
    // On Windows SCM stops the helper (including pending jobs) after UAC
    // approval. Never stop it or persist a change before that approval.
    let guard = reserve_tun_admin(dry_run).map_err(bad)?;
    let _guard = tun_admin_task(guard, Duration::from_secs(90), move || {
        crate::tun_service::TunServiceClient::uninstall_blocking(dry_run)
    })
    .await
    .map_err(bad)?;
    let mut d = s.lock().await;
    d.tun_service.clear_state();
    if cfg!(windows) {
        disable_tun_setting(&mut d).map_err(bad)?;
    }
    d.logs.push("info", "daemon", "卸载独立提权 TUN 服务成功");
    drop(d);
    tun_service_result(&s).await
}

async fn configs_get(State(s): State<Shared>) -> Json<V> {
    let d = s.lock().await;
    Json(d.public())
}

fn query_value<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|part| part.split_once('='))
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value)
}

async fn status(State(s): State<Shared>) -> Json<V> {
    let tun = windows_health_snapshot(&s).await;
    let (mut st, active, pid) = {
        let mut d = s.lock().await;
        d.check();
        let mut st = d.status_with_tun(tun.unwrap_or_else(|| d.tun_service.status()));
        let health = match d.worker.as_ref() {
            Some(worker) => Some((worker.pid(), worker.health().await.ok())),
            None => None,
        };
        let (active, pid) = match health {
            Some((pid, Some(health))) => {
                let active = health["activeInboundTasks"].as_u64().unwrap_or(0);
                let upload = health["uploadTotal"].as_u64().unwrap_or(0);
                let download = health["downloadTotal"].as_u64().unwrap_or(0);
                let (upload_speed, download_speed) = d.speed.update(upload, download);
                st["uploadTotal"] = json!(upload);
                st["downloadTotal"] = json!(download);
                st["uploadSpeed"] = json!(upload_speed);
                st["downloadSpeed"] = json!(download_speed);
                st["activeConnections"] = json!(
                    health["activeConnections"]
                        .as_u64()
                        .unwrap_or(0)
                        .min(usize::MAX as u64) as usize
                );
                st["shards"] = json!(
                    health["shards"]
                        .as_u64()
                        .unwrap_or(0)
                        .min(usize::MAX as u64) as usize
                );
                st["poolSize"] = json!(
                    health["poolSize"]
                        .as_u64()
                        .unwrap_or(0)
                        .min(usize::MAX as u64) as usize
                );
                for key in ["allowLan", "dnsListen"] {
                    if let Some(value) = health.get(key) {
                        st[key] = value.clone();
                    }
                }
                (active, pid)
            }
            Some((pid, None)) => {
                d.speed.reset();
                (0, pid)
            }
            None => {
                d.speed.reset();
                (0, 0)
            }
        };
        (st, active, pid)
    };
    let memory = tokio::task::spawn_blocking(move || metrics::cached_total_memory_bytes(pid))
        .await
        .unwrap_or(0);
    st["activeInboundTasks"] = json!(active);
    st["goroutines"] = json!(active);
    st["memoryBytes"] = json!(memory);
    Json(st)
}

async fn logs_get(State(s): State<Shared>, req: Request) -> Reply {
    let query = req.uri().query().unwrap_or("");
    let after = query_value(query, "after")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let level = query_value(query, "level");
    let limit = query_value(query, "limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(200);
    let logs = { s.lock().await.logs.clone() };
    Ok(Json(logs.query(after, level, limit)))
}

async fn logs_clear(State(s): State<Shared>) -> Reply {
    let logs = { s.lock().await.logs.clone() };
    logs.clear();
    Ok(Json(json!({"ok": true})))
}

async fn connectivity_get() -> Json<V> {
    Json(connectivity::targets())
}

async fn connectivity_probe(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let obj = body.as_object().ok_or_else(|| bad("object required"))?;
    let id_param = match obj.get("id") {
        None | Some(V::Null) => None,
        Some(V::String(value)) => Some(value.as_str()),
        Some(_) => return Err(bad("invalid id")),
    };
    let url_param = match obj.get("url") {
        None | Some(V::Null) => None,
        Some(V::String(value)) => Some(value.as_str()),
        Some(_) => return Err(bad("invalid url")),
    };
    let (id, url) = match (id_param, url_param) {
        (Some(id), None) => {
            let (_, _, target) = connectivity::target(id).ok_or_else(|| bad("unknown target"))?;
            (id.to_owned(), target.to_owned())
        }
        (None, Some(raw)) => {
            let parsed = connectivity::safe_url(raw).map_err(bad)?;
            ("custom".to_owned(), parsed.to_string())
        }
        _ => return Err(bad("id or url required")),
    };
    let (running, port) = {
        let mut d = s.lock().await;
        let running = d.is_running();
        let port = d.settings["mixedPort"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
        (running, port)
    };
    let checked_at = now();
    if !running {
        return Ok(Json(json!({
            "id": id,
            "url": url,
            "status": "stopped",
            "httpStatus": 0,
            "latencyMs": 0,
            "checkedAt": checked_at,
            "detail": "核心未运行",
        })));
    }
    if port == 0 {
        return Err(bad("invalid mixedPort"));
    }
    let _permit = connectivity::probe_permit().await;
    let target = url.clone();
    let result = tokio::task::spawn_blocking(move || {
        connectivity::probe_blocking(&target, port, Duration::from_secs(10))
    })
    .await
    .map_err(|_| bad("probe task failed"))?;
    Ok(Json(json!({
        "id": id,
        "url": url,
        "status": result.status,
        "httpStatus": result.http_status,
        "latencyMs": result.latency_ms,
        "checkedAt": checked_at,
        "detail": result.detail,
    })))
}

fn core_stopped() -> (StatusCode, Json<V>) {
    (StatusCode::CONFLICT, Json(json!({"error": "核心未运行"})))
}

fn invalid_body() -> (StatusCode, Json<V>) {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": "invalid request body"})),
    )
}

/// Accept an optional JSON object body (UI callers may omit it entirely).
fn optional_object(body: &[u8]) -> Result<V, (StatusCode, Json<V>)> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(V::Null);
    }
    let value: V = serde_json::from_slice(body).map_err(|_| invalid_body())?;
    if !value.is_object() {
        return Err(invalid_body());
    }
    Ok(value)
}

fn node_arg_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.trim() == name
        && !name.chars().any(char::is_control)
}

fn requested_timeout(body: &V) -> Result<Option<u64>, (StatusCode, Json<V>)> {
    match body.get("timeoutMs") {
        None | Some(V::Null) => Ok(None),
        Some(value) => {
            let ms = value.as_u64().ok_or_else(|| bad("invalid timeoutMs"))?;
            if !(1..=120_000).contains(&ms) {
                return Err(bad("invalid timeoutMs"));
            }
            Ok(Some(ms))
        }
    }
}

#[allow(clippy::type_complexity)]
fn resolve_probe_target(
    d: &Daemon,
    body: &V,
) -> Result<(Option<String>, String, u64), (StatusCode, Json<V>)> {
    let name = match body.get("name") {
        None | Some(V::Null) => None,
        Some(V::String(name)) if node_arg_name(name) => Some(name.clone()),
        Some(_) => return Err(bad("invalid name")),
    };
    let url = match body.get("url") {
        None | Some(V::Null) => None,
        Some(V::String(url)) if !url.is_empty() => Some(url.clone()),
        Some(_) => return Err(bad("无效的测速地址")),
    };
    let timeout = requested_timeout(body)?;
    let url = url
        .or_else(|| {
            d.settings["delayTestUrl"]
                .as_str()
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_owned());
    let parsed = connectivity::safe_url(&url).map_err(|_| bad("无效的测速地址"))?;
    let timeout_ms = timeout.unwrap_or_else(|| {
        d.settings["delayTestTimeout"]
            .as_u64()
            .unwrap_or(5000)
            .clamp(500, 15000)
    });
    Ok((name, parsed.to_string(), timeout_ms))
}

fn normalize_delay(requested: &str, value: &V, checked_at: u64) -> V {
    json!({
        "node": value["node"].as_str().unwrap_or(requested),
        "ok": value["ok"] == true,
        "delayMs": value["delayMs"].as_u64().unwrap_or(0),
        "httpStatus": value["httpStatus"].as_u64().unwrap_or(0),
        "checkedAt": checked_at,
        "error": value["error"].as_str().unwrap_or(""),
    })
}

async fn node_delay(State(s): State<Shared>, body: Bytes) -> Reply {
    let body = optional_object(&body)?;
    let checked_at = now();
    let (ipc, node, url, timeout_ms) = {
        let mut d = s.lock().await;
        let (requested, url, timeout_ms) = resolve_probe_target(&d, &body)?;
        if !d.is_running() {
            return Err(core_stopped());
        }
        let worker = d.worker.as_ref().ok_or_else(core_stopped)?;
        let node = requested.unwrap_or_else(|| worker.selected_node.clone());
        let ipc = worker.ipc_if_alive().map_err(bad)?;
        (ipc, node, url, timeout_ms)
    };
    let result = crate::worker::probe_delay_ipc(ipc, &node, &url, timeout_ms)
        .await
        .map_err(bad)?;
    Ok(Json(normalize_delay(&node, &result, checked_at)))
}

async fn nodes_delays(State(s): State<Shared>, body: Bytes) -> Reply {
    let body = optional_object(&body)?;
    let names = match body.get("names") {
        None | Some(V::Null) => None,
        Some(V::Array(items)) => {
            if items.len() > 256 {
                return Err(bad("too many names"));
            }
            let mut names = Vec::with_capacity(items.len());
            for item in items {
                let name = item
                    .as_str()
                    .filter(|name| node_arg_name(name))
                    .ok_or_else(|| bad("invalid names"))?;
                names.push(name.to_owned());
            }
            Some(names)
        }
        _ => return Err(bad("invalid names")),
    };
    let (ipc, url, timeout_ms) = {
        let mut d = s.lock().await;
        let (_, url, timeout_ms) = resolve_probe_target(&d, &body)?;
        if !d.is_running() {
            return Err(core_stopped());
        }
        let worker = d.worker.as_ref().ok_or_else(core_stopped)?;
        let ipc = worker.ipc_if_alive().map_err(bad)?;
        (ipc, url, timeout_ms)
    };
    let result = crate::worker::probe_delays_ipc(ipc, names, &url, timeout_ms)
        .await
        .map_err(bad)?;
    let checked_at = now();
    let results = result["results"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|value| {
            let node = value["node"].as_str().unwrap_or("");
            normalize_delay(node, value, checked_at)
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({"results": results})))
}

fn empty_connections() -> V {
    json!({
        "uploadTotal": 0u64,
        "downloadTotal": 0u64,
        "activeCount": 0usize,
        "shards": 0usize,
        "connections": []
    })
}

async fn connections_get(State(s): State<Shared>) -> Reply {
    let mut d = s.lock().await;
    if !d.is_running() {
        return Ok(Json(empty_connections()));
    }
    let result = match d.worker.as_ref() {
        Some(worker) => worker.connections().await,
        None => return Ok(Json(empty_connections())),
    };
    result.map(Json).map_err(bad)
}

async fn connections_close_all(State(s): State<Shared>) -> Reply {
    let mut d = s.lock().await;
    if !d.is_running() {
        return Err(core_stopped());
    }
    let result = match d.worker.as_ref() {
        Some(worker) => worker.close_all_connections().await,
        None => return Err(core_stopped()),
    };
    result.map(Json).map_err(bad)
}

async fn connection_close(State(s): State<Shared>, RoutePath(id): RoutePath<String>) -> Reply {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad("invalid connection id"));
    }
    let id: u64 = id
        .parse::<u64>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| bad("invalid connection id"))?;
    let mut d = s.lock().await;
    if !d.is_running() {
        return Err(core_stopped());
    }
    let result = match d.worker.as_ref() {
        Some(worker) => worker.close_connection(id).await,
        None => return Err(core_stopped()),
    };
    result.map(Json).map_err(bad)
}

async fn backup_export(State(s): State<Shared>) -> Response {
    let d = s.lock().await;
    let body = backup::export(d.public(), &d.profiles);
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

async fn backup_import(State(s): State<Shared>, Json(body): Json<V>) -> Reply {
    let mut d = s.lock().await;
    match backup::restore(&mut d, &body).await {
        Ok(value) => Ok(Json(value)),
        Err(backup::RestoreError::Invalid(message)) => Err(bad(message)),
        Err(backup::RestoreError::Failed(message)) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": message})),
        )),
    }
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
            "GET, POST, PATCH, DELETE, OPTIONS".parse().unwrap(),
        );
    }
    r
}
pub(crate) fn app(s: Shared, addr: SocketAddr) -> Router {
    let api=Router::new().route("/status",get(status))
 .route("/logs",get(logs_get))
 .route("/logs/clear",post(logs_clear))
 .route("/connectivity",get(connectivity_get).post(connectivity_probe))
 .route("/nodes/delay",post(node_delay))
 .route("/nodes/delays",post(nodes_delays))
 .route("/connections",get(connections_get).delete(connections_close_all))
 .route("/connections/{id}",delete(connection_close))
 .route("/backup/export",get(backup_export))
 .route("/backup/import",post(backup_import))
 .route("/settings",get(|State(s):State<Shared>|async move{Json(s.lock().await.public())}).patch(patch))
 .route("/core/{action}",post(manage))
 .route("/profiles",get(|State(s):State<Shared>|async move{let d=s.lock().await;Json(json!({"profiles":d.profiles.iter().map(summary).collect::<Vec<_>>(),"activeProfileId":d.settings["activeProfileId"]}))}))
 .route("/profiles/tailscale",post(add_tailscale_profile))
 .route("/profiles/import-file",post(import))
 .route("/profiles/{id}",method_patch(patch_profile).delete(delete_profile))
 .route("/profiles/{id}/raw",get(raw_profile))
 .route("/profiles/{id}/editor",get(profile_editor))
 .route("/profiles/{id}/preview",get(profile_preview))
 .route("/profiles/{id}/update",post(update_profile))
 .route("/subscription/preview",post(preview))
 .route("/subscription/select",post(select))
 .route("/profiles/{id}/activate",post(|State(s):State<Shared>,RoutePath(id):RoutePath<String>|async move{let mut d=s.lock().await;let mut next=d.settings.clone();next["activeProfileId"]=json!(id);d.apply(next,true).await.map_err(bad)?;Ok::<_,(StatusCode,Json<V>)>(Json(d.status()))}))
 .route("/nodes",get(nodes_list))
 .route("/nodes/select",post(nodes_select))
 .route("/clash/proxies",get(|State(s):State<Shared>|async move{let d=s.lock().await;d.worker.as_ref().ok_or_else(||bad("worker stopped"))?.proxies().await.map(Json).map_err(bad)}))
 .route("/mode",post(set_mode))
 .route("/rules",get(rules_list).put(save_rules).post(save_rules))
 .route("/rules/match",post(rules_match))
 .route("/rule-profiles",post(rule_profiles_save))
 .route("/rule-profiles/default",put(rule_profiles_set_default).post(rule_profiles_set_default))
 .route("/rule-profiles/{id}",delete(rule_profiles_delete))
 .route("/rulesets",get(rulesets_list).post(rulesets_create))
 .route("/rulesets/{name}",delete(rulesets_delete))
 .route("/rulesets/{name}/update",post(rulesets_update))
 .route("/tun/service",get(tun_service_status).post(tun_service_status))
 .route("/tun/service/plan",post(tun_service_plan))
 .route("/tun/service/install",post(tun_service_install))
 .route("/tun/service/uninstall",post(tun_service_uninstall))
 .route("/configs",get(configs_get))
 .with_state(s.clone())
 .nest("/tailscale", crate::tailscale::routes(s));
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

#[cfg(test)]
mod patch_tests {
    use super::*;

    fn patch_settings(base: V, patch: V) -> Result<V, String> {
        let mut next = base;
        merge_settings_patch(patch.as_object().unwrap(), &mut next)?;
        config::validate(&next)?;
        Ok(next)
    }

    #[test]
    fn tun_patch_autofills_fakeip_and_enforces_invariant() {
        let base = json!({"mode":"global","mixedPort":7890,"apiPort":9090});
        let next = patch_settings(base.clone(), json!({"tunMode": true})).unwrap();
        assert_eq!(next["tunMode"], json!(true));
        assert_eq!(next["fakeIp"], json!(true));
        // Explicitly disabling FakeIP while enabling TUN is rejected.
        let err =
            patch_settings(base.clone(), json!({"tunMode": true, "fakeIp": false})).unwrap_err();
        assert_eq!(err, "TUN 模式必须与 FakeIP 一同启用");
        // Unsupported keys are rejected before validation.
        assert_eq!(
            patch_settings(base.clone(), json!({"bindAddress": "0.0.0.0"})).unwrap_err(),
            "unsupported Rust setting"
        );
        let dns = json!({"override": true, "fakeIpRange": "198.18.0.0/15",
                         "hosts": ["local.invalid=192.0.2.10"]});
        let next = patch_settings(
            base,
            json!({"tunMode": true, "fakeIp": true, "dns": dns, "allowLan": true,
                   "systemProxy": cfg!(any(target_os = "macos", target_os = "windows"))}),
        )
        .unwrap();
        assert_eq!(next["allowLan"], json!(true));
        assert_eq!(next["dns"]["hosts"][0], json!("local.invalid=192.0.2.10"));
    }
}

#[cfg(test)]
mod tun_service_api_tests {
    use super::*;

    fn fixture(dir: &Path, tun_enabled: bool) -> Shared {
        let (mut settings, _) = config::load(dir).unwrap();
        let mixed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let api_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        settings["mixedPort"] = json!(mixed);
        settings["apiPort"] = json!(api_port);
        settings["tunMode"] = json!(tun_enabled);
        settings["fakeIp"] = json!(tun_enabled);
        save(&dir.join("settings.json"), &settings).unwrap();
        let listen: SocketAddr = "127.0.0.1:29091".parse().unwrap();
        let ipc: SocketAddr = "127.0.0.1:29092".parse().unwrap();
        Shared::new(tokio::sync::Mutex::new(Daemon {
            dir: dir.to_owned(),
            listen,
            ipc,
            settings,
            profiles: Vec::new(),
            worker: None,
            started: 0,
            restarts: 0,
            error: String::new(),
            logs: crate::logs::LogBuffer::new(),
            speed: crate::metrics::SpeedMeter::default(),
            sysproxy: crate::sysproxy::SysProxyManager::with_dry_run(true),
            tun_service: crate::tun_service::TunServiceClient::with_dry_run(true),
            dns_listen: None,
        }))
    }

    #[tokio::test]
    async fn windows_tun_health_is_one_snapshot_not_the_saved_preference() {
        let dir = tempfile::tempdir().unwrap();
        let s = fixture(dir.path(), true);
        let d = s.lock().await;
        for (pending, active, error) in [
            (true, false, None),
            (false, true, None),
            (false, false, Some("Wintun 探测失败")),
        ] {
            let service =
                json!({"platform":"windows", "pending":pending,"active":active,"error":error});
            let st = d.status_with_tun(service.clone());
            assert_eq!(st["tunService"], service);
            assert_eq!(st["tunActive"], active);
            assert_eq!(st["tunPending"], pending);
            assert_eq!(st["tunError"], json!(error));
        }
    }

    #[tokio::test]
    async fn admin_timeout_does_not_allow_another_prompt_until_task_exits() {
        static GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let (tx, rx) = std::sync::mpsc::channel();
        let task = tun_admin_task(
            Some(GATE.try_lock().unwrap()),
            Duration::from_millis(20),
            move || {
                rx.recv_timeout(Duration::from_secs(2)).unwrap();
                Ok(())
            },
        );
        assert!(task.await.unwrap_err().contains("超时"));
        assert!(GATE.try_lock().is_err());
        tx.send(()).unwrap();
        let guard = tokio::time::timeout(Duration::from_secs(1), GATE.lock())
            .await
            .unwrap();
        let cancelled = tun_admin_task(Some(guard), Duration::from_secs(1), || Err("取消".into()));
        assert_eq!(cancelled.await.unwrap_err(), "取消");
        assert!(GATE.try_lock().is_ok());
    }

    #[tokio::test]
    async fn install_endpoint_accepts_empty_body_and_enables_tun() {
        let dir = tempfile::tempdir().unwrap();
        let s = fixture(dir.path(), false);
        let Json(res) = tun_service_install(State(s.clone()), Bytes::new())
            .await
            .unwrap();
        assert_eq!(res["ok"], json!(true));
        assert!(res["tunService"]["canOneClickInstall"].is_boolean());
        assert_eq!(res["status"]["settings"]["tunMode"], json!(false));

        let Json(res) = tun_service_install(
            State(s.clone()),
            Bytes::from_static(br#"{"enableTun":true}"#),
        )
        .await
        .unwrap();
        assert_eq!(res["ok"], json!(true));
        assert_eq!(
            res["tunService"]["canOneClickInstall"],
            json!(cfg!(any(target_os = "macos", target_os = "windows")))
        );
        assert_eq!(res["status"]["settings"]["tunMode"], json!(true));
        assert_eq!(res["status"]["settings"]["fakeIp"], json!(true));
        {
            let d = s.lock().await;
            assert_eq!(d.settings["tunMode"], json!(true));
            assert_eq!(d.settings["fakeIp"], json!(true));
        }
        let saved: V =
            serde_json::from_slice(&std::fs::read(dir.path().join("settings.json")).unwrap())
                .unwrap();
        assert_eq!(saved["tunMode"], json!(true));
        assert_eq!(saved["fakeIp"], json!(true));

        assert!(
            tun_service_install(
                State(s.clone()),
                Bytes::from_static(br#"{"enableTun":"yes"}"#)
            )
            .await
            .is_err()
        );
        assert!(
            tun_service_install(State(s.clone()), Bytes::from_static(b"not-json"))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn failed_enable_preserves_both_preferences() {
        let dir = tempfile::tempdir().unwrap();
        let s = fixture(dir.path(), false);
        let saved = std::fs::read(dir.path().join("settings.json")).unwrap();
        // A valid dry-run install but the subsequent settings save fails.
        let before = {
            let mut d = s.lock().await;
            d.dir = dir.path().join("settings.json");
            d.settings.clone()
        };
        let result = tun_service_install(
            State(s.clone()),
            Bytes::from_static(br#"{"enableTun":true}"#),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(s.lock().await.settings, before);
        assert_eq!(
            std::fs::read(dir.path().join("settings.json")).unwrap(),
            saved
        );
    }

    #[tokio::test]
    async fn uninstall_endpoint_stops_tun_and_persists_false() {
        let dir = tempfile::tempdir().unwrap();
        let s = fixture(dir.path(), true);
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            s.lock()
                .await
                .tun_service
                .start(7890, 5353, "198.18.0.0/15")
                .unwrap();
            assert!(s.lock().await.tun_service.is_active());
        }
        let Json(res) = tun_service_uninstall(State(s.clone())).await.unwrap();
        assert_eq!(res["ok"], json!(true));
        assert_eq!(res["tunService"]["active"], json!(false));
        assert_eq!(res["status"]["settings"]["tunMode"], json!(false));
        {
            let d = s.lock().await;
            assert!(!d.tun_service.is_active());
            assert_eq!(d.settings["tunMode"], json!(false));
        }
        let saved: V =
            serde_json::from_slice(&std::fs::read(dir.path().join("settings.json")).unwrap())
                .unwrap();
        assert_eq!(saved["tunMode"], json!(false));
        // Settings that were already off are left intact (idempotent uninstall).
        let Json(res) = tun_service_uninstall(State(s.clone())).await.unwrap();
        assert_eq!(res["ok"], json!(true));
        assert_eq!(res["status"]["settings"]["tunMode"], json!(false));
    }
}
