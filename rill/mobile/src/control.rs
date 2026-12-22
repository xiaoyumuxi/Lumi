use super::*;
use rill::{
    Target,
    dns::DnsConfig,
    pool::OutboundPool,
    router::NetProto,
    tracker::{Tracker, now_ms},
};
use serde_json::Value;
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Instant,
};
use store::text;

#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;

const STOP: &str = "请先断开 VPN";
const INVALID: &str = "无效操作";
const CHECKS: [(&str, &str); 4] = [
    ("Google", "https://www.gstatic.com/generate_204"),
    ("Cloudflare", "https://www.cloudflare.com/cdn-cgi/trace"),
    ("GitHub", "https://github.com/robots.txt"),
    ("Apple", "https://captive.apple.com/hotspot-detect.html"),
];

pub struct Live {
    pub pool: Arc<OutboundPool>,
    pub tracker: Arc<Tracker>,
    pub up: AtomicU64,
    pub down: AtomicU64,
    samples: Mutex<VecDeque<(u64, u64)>>,
    started: u64,
}
impl Live {
    pub fn new(pool: Arc<OutboundPool>) -> Arc<Self> {
        Arc::new(Self {
            pool,
            tracker: Tracker::new(1),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            samples: Mutex::default(),
            started: now_ms(),
        })
    }
    fn totals(&self) -> (u64, u64) {
        (self.up.load(Relaxed), self.down.load(Relaxed))
    }
    fn sample(&self, last: (u64, u64), dt: Duration) -> (u64, u64) {
        let now = self.totals();
        let rate = |n: u64| (n as f64 / dt.as_secs_f64()) as u64;
        let mut history = self.samples.lock().unwrap();
        if history.len() == 24 {
            history.pop_front();
        }
        history.push_back((rate(now.0 - last.0), rate(now.1 - last.1)));
        now
    }
    pub async fn monitor(&self) {
        let mut last = (0, 0);
        let mut start = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            last = self.sample(last, start.elapsed());
            start = Instant::now();
        }
    }
}

static LOG: Mutex<VecDeque<Value>> = Mutex::new(VecDeque::new());
pub fn log(level: &'static str, message: &'static str) {
    let mut entries = LOG.lock().unwrap();
    if entries.len() == 200 {
        entries.pop_front();
    }
    entries.push_back(json!({"ts":now_ms(),"source":"Rill","level":level,"message":message}));
}

fn public_nodes(profile: &Value) -> Value {
    Value::Array(
        profile["items"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|n| json!({"name":n["name"].as_str(),"protocol":n["protocol"].as_str()}))
            .collect(),
    )
}

fn snapshot(dir: &Path, db: &Value, session: Option<&Session>, tab: u64) -> Value {
    let active = store::active(db).unwrap_or(&Value::Null);
    let active_is_ts = active != &Value::Null && store::is_tailscale_profile(active);
    let ts_route = tailscale::active_route();
    let ts_status = if tab == 3 || tab == 0 {
        Some(tailscale::status_json(dir))
    } else {
        None
    };
    let ts_state = ts_status
        .as_ref()
        .and_then(|v| v["backendState"].as_str())
        .unwrap_or(if ts_route.is_some() {
            "Running"
        } else {
            "Stopped"
        });
    let tailscale_only = active_is_ts || (active == &Value::Null && ts_route.is_some());
    let tailscale_exit_node = ts_route.as_ref().is_some_and(|r| r.exit_node)
        || ts_status
            .as_ref()
            .and_then(|v| v["exitNode"].as_str())
            .is_some_and(|s| !s.is_empty());
    let mut status = json!({"supervisor":"lumi-android-rust","engine":"rill","version":updater::current_version(),"coreState":"stopped","activeProfileId":db["active"],"selectedNode":active["selected"],"tailscaleState":ts_state,"tailscaleOnly":tailscale_only,"tailscaleExitNode":tailscale_exit_node,"settings":{"mode":db["routing"]["mode"],"dns":db["dns"]},"revision":db["revision"]});
    let mut connections = json!({"connections":[]});
    if let Some(s) = session {
        let live = &s.live;
        status["coreState"] = json!(if s.task.is_finished() {
            "error"
        } else {
            "running"
        });
        status["startedAt"] = json!(live.started);
        let (up, down) = live.totals();
        status["uploadTotal"] = json!(up);
        status["downloadTotal"] = json!(down);
        let samples = live.samples.lock().unwrap();
        status["samples"] = json!(*samples);
        if let Some((u, d)) = samples.back() {
            status["uploadSpeed"] = json!(u);
            status["downloadSpeed"] = json!(d);
        }
        if tab == 5 {
            connections = live.tracker.snapshot();
        }
    }
    // Allow-list metadata. No raw subscription, server credentials or refresh URL cross the ABI.
    let profiles:Vec<_>=db["profiles"].as_array().into_iter().flatten().map(|p|{
        let mut item=json!({"id":p["id"].as_str(),"name":p["name"].as_str(),"format":p["format"].as_str(),"hasUrl":p["hasUrl"].as_bool()});
        for key in ["nodes","used","total","expire","skipped"]{item[key]=json!(p[key].as_u64());}
        if tab==2 {item["items"]=public_nodes(p);}
        item
    }).collect();
    let mut out = json!({"status":status,"profiles":{"profiles":profiles,"activeProfileId":db["active"]},"connections":connections});
    match tab {
        0..=2 => {
            out["nodes"] = json!({"nodes":public_nodes(active),"selectedNode":active["selected"]});
            if let Some(ts) = ts_status {
                out["tailscale"] = ts;
            }
        }
        3 => {
            if let Some(ts) = ts_status {
                out["tailscale"] = ts;
            }
        }
        4 => out["rules"] = routing::snapshot(dir, db),
        6 => out["logs"] = json!({"entries":*LOG.lock().unwrap()}),
        7 => {
            out["targets"] = json!({"targets":CHECKS.map(|(name,_)|json!({"id":name,"name":name}))})
        }
        _ => (),
    }
    out
}

fn mutate(
    dir: &Path,
    db: &mut Value,
    q: &Value,
    live: Option<&Live>,
    report: Option<Value>,
) -> Result<(), String> {
    let op = text(q, "op")?;
    if live.is_some() && !matches!(op, "select" | "mode" | "rules" | "protocolRouting") {
        return Err(STOP.into());
    }
    let prev_active_ts = store::active_is_tailscale(db);
    let mut start_ts = false;
    let mut stop_ts = false;
    match op {
        "select" => {
            let i = store::index(db, &db["active"])?;
            let name = text(q, "name")?;
            if !db["profiles"][i]["items"]
                .as_array()
                .ok_or(INVALID)?
                .iter()
                .any(|n| n["name"] == name)
                || live.is_some_and(|s| !s.pool.node_names().iter().any(|n| n == name))
            {
                return Err(INVALID.into());
            }
            db["profiles"][i]["selected"] = json!(name);
        }
        "add_tailscale_profile" => {
            store::add_tailscale_profile(db)?;
            start_ts = true;
        }
        "activate" | "delete" | "update" => {
            let i = store::index(db, &q["id"])?;
            match op {
                "activate" => {
                    let target_is_ts = store::is_tailscale_profile(&db["profiles"][i]);
                    db["active"] = q["id"].clone();
                    if target_is_ts {
                        start_ts = true;
                    } else if prev_active_ts {
                        stop_ts = true;
                    }
                }
                "delete" => {
                    let deleting_active_ts =
                        db["active"] == q["id"] && store::is_tailscale_profile(&db["profiles"][i]);
                    db["profiles"].as_array_mut().ok_or(INVALID)?.remove(i);
                    if db["active"] == q["id"] {
                        db["active"] = json!("");
                    }
                    if deleting_active_ts {
                        stop_ts = true;
                    }
                }
                _ => {
                    let selected = text(&db["profiles"][i], "selected")?.to_owned();
                    store::insert(db, &report.ok_or(INVALID)?, &selected, Some(text(q, "id")?))?;
                }
            }
        }
        "rules" => routing::edit_rules(db, &q["rules"])?,
        "protocolRouting" | "mode" => {
            let patch = match op {
                "protocolRouting" => json!({"protocolRouting":q}),
                "mode" => json!({"mode":text(q,"mode")?}),
                _ => json!({"rules":q["rules"]}),
            };
            lumi_shared::runtime::patch_routing(&mut db["routing"], &patch)?;
        }
        "dns" => {
            let dns = &q["dns"];
            let config =
                DnsConfig::from_value(dns).map_err(|_| "DNS 参数无效，请检查地址与端口")?;
            if config.remote_server.port() == 0 || config.direct_server.port() == 0 {
                return Err(INVALID.into());
            }
            db["dns"] = dns.clone();
        }
        _ => return Err(INVALID.into()),
    }
    let plan = store::plan_with_tailscale(
        dir,
        db,
        tailscale::active_route().as_ref(),
        store::is_tailscale_only(db),
    )?;
    store::save(dir, db)?;
    if start_ts {
        let _ = tailscale::ensure_running(dir);
    } else if stop_ts {
        tailscale::stop_and_disable(dir);
    }
    if let Some(live) = live {
        // The session lock serializes all mutations. Membership was checked before commit.
        if op == "select" {
            live.pool
                .select("GLOBAL", text(q, "name")?)
                .map_err(|_| INVALID)?;
        }
        live.pool.router().replace_plan(plan);
    }
    log(
        "info",
        match op {
            "select" => "已切换节点",
            "add_tailscale_profile" => "已切换到 Tailscale 模式",
            "protocolRouting" => "已更新协议分流",
            "rules" => "已更新路由规则",
            "mode" => "已切换路由模式",
            "dns" => "已保存 DNS",
            _ => "已变更订阅配置",
        },
    );
    Ok(())
}

fn probe_runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    static RT: std::sync::OnceLock<Result<tokio::runtime::Runtime, String>> =
        std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .map_err(|_| INVALID.to_owned())
    })
    .as_ref()
    .map_err(Clone::clone)
}

fn probe_pool(
    dir: &Path,
    db: &Value,
    live_pool: Option<Arc<OutboundPool>>,
    name: Option<&str>,
) -> Result<Arc<OutboundPool>, String> {
    if let Some(pool) = live_pool
        && name.is_none_or(|n| pool.node_names().iter().any(|item| item == n))
    {
        return Ok(pool);
    }
    store::pool(dir, db, name)
}

pub fn request(dir: &Path, q: &Value) -> Result<Value, String> {
    let op = text(q, "op")?;
    let mut guard = SESSION.lock().map_err(|_| INVALID)?;
    let mut db = store::read(dir)?;
    if op == "snapshot" {
        return Ok(snapshot(
            dir,
            &db,
            guard.as_ref(),
            q["tab"].as_u64().unwrap_or(0),
        ));
    }
    match op {
        "tailscale_config" => {
            let live = guard.as_ref().map(|s| s.live.clone());
            drop(guard);
            let res = tailscale::apply_config(dir, q)?;
            if let Some(live) = live
                && let Ok(plan) = store::plan_with_tailscale(
                    dir,
                    &db,
                    tailscale::active_route().as_ref(),
                    store::is_tailscale_only(&db),
                )
            {
                live.pool.router().replace_plan(plan);
            }
            log("info", "已更新内置 Tailscale 配置");
            return Ok(res);
        }
        "tailscale_login" => {
            drop(guard);
            let res = tailscale::login(dir)?;
            log("info", "已发起内置 Tailscale 登录");
            return Ok(res);
        }
        "tailscale_logout" => {
            drop(guard);
            let res = tailscale::logout(dir)?;
            log("info", "已退出内置 Tailscale");
            return Ok(res);
        }
        "tailscale_ping" => {
            drop(guard);
            return tailscale::ping(text(q, "ip")?);
        }
        "update_check" => {
            drop(guard);
            let res = updater::check_update(dir)?;
            if res["hasUpdate"] == true {
                log("info", "检测到 Android 新版本");
            }
            return Ok(res);
        }
        "update_download" => {
            drop(guard);
            let res = updater::download_update(dir)?;
            log("info", "已下载并校验 Android 更新包");
            return Ok(res);
        }
        "backup_export" => {
            let raw = routing::export(dir, db)?;
            drop(guard);
            log("info", "已导出移动端配置备份");
            return Ok(json!({"backup": raw}));
        }
        "backup_import" => {
            if guard.is_some() {
                return Err(STOP.into());
            }
            let raw = text(q, "raw")?.trim();
            if raw.is_empty() {
                return Err("请先粘贴备份 JSON".into());
            }
            let mut incoming: Value =
                serde_json::from_str(raw).map_err(|_| "备份格式无效，请检查 JSON 内容")?;
            let next_rev = db["revision"].as_u64().unwrap_or(0);
            incoming["revision"] = json!(next_rev);
            routing::restore(dir, &mut incoming)?;
            log("info", "已从备份恢复移动端配置");
            return Ok(json!({"restored": true}));
        }
        _ => {}
    }
    if q["revision"] != db["revision"] {
        return Err("配置已变化，请刷新后重试".into());
    }
    if routing::handles(op) {
        drop(guard);
        return routing::change(dir, q, db);
    }
    if op == "match" {
        let host = text(q, "host")?.trim();
        if host.is_empty() || host.contains(['/', ':', ' ']) {
            return Err("请输入域名或 IPv4 地址".into());
        }
        let target = Target::from_address(&format!("{host}:443")).ok_or(INVALID)?;
        let active = store::active(&db).ok();
        let protocol = active
            .and_then(|p| {
                p["items"]
                    .as_array()?
                    .iter()
                    .find(|item| item["name"] == p["selected"])?["protocol"]
                    .as_str()
            })
            .unwrap_or("");
        let decision = store::plan_with_tailscale(
            dir,
            &db,
            tailscale::active_route().as_ref(),
            store::is_tailscale_only(&db),
        )?
        .evaluate_for(protocol, NetProto::Tcp, &target);
        return Ok(json!({"action":decision.action.label(),"rule":decision.rule_label}));
    }
    if op == "probe_all" {
        let live_pool = guard.as_ref().map(|s| s.live.pool.clone());
        drop(guard);
        let url = CHECKS[0].1;
        let rt = probe_runtime()?;
        return rt.block_on(async {
            let pool = probe_pool(dir, &db, live_pool, None)?;
            let names: Vec<String> = pool
                .node_names()
                .into_iter()
                .filter(|n| n != "TAILSCALE")
                .collect();
            let total = names.len();
            let response = pool.probe_delays(Some(names), url, 5000).await;
            let mut results = serde_json::Map::new();
            let mut ok_count = 0usize;
            for entry in response["results"].as_array().into_iter().flatten() {
                if let Some(name) = entry["node"].as_str() {
                    let ok = entry["ok"] == true;
                    if ok {
                        ok_count += 1;
                    }
                    let item = if ok {
                        json!({
                            "ok": true,
                            "delayMs": entry["delayMs"],
                            "httpStatus": entry["httpStatus"],
                        })
                    } else {
                        json!({"ok": false})
                    };
                    results.insert(name.to_owned(), item);
                }
            }
            log("info", "已完成全量节点测速");
            Ok(json!({
                "results": Value::Object(results),
                "okCount": ok_count,
                "total": total,
            }))
        });
    }
    if op == "probe_connectivity_all" {
        let live_pool = guard.as_ref().map(|s| s.live.pool.clone());
        drop(guard);
        let name = q["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                store::active(&db)
                    .ok()
                    .and_then(|p| p["selected"].as_str())
                    .map(ToOwned::to_owned)
            })
            .ok_or_else(|| "请先激活配置并选择节点".to_owned())?;
        let rt = probe_runtime()?;
        return rt.block_on(async {
            let pool = probe_pool(dir, &db, live_pool, Some(&name))?;
            let mut set = tokio::task::JoinSet::new();
            for (id, url) in CHECKS {
                let pool = pool.clone();
                let node = name.clone();
                set.spawn(async move {
                    let res = pool.probe_delay(&node, url, 6000).await;
                    let item = match res {
                        Ok(r) => json!({
                            "ok": r["ok"] == true,
                            "delayMs": r["delayMs"],
                            "httpStatus": r["httpStatus"],
                        }),
                        Err(_) => json!({"ok": false}),
                    };
                    (id, item)
                });
            }
            let mut results = serde_json::Map::new();
            let mut ok_count = 0usize;
            while let Some(joined) = set.join_next().await {
                if let Ok((id, item)) = joined {
                    if item["ok"] == true {
                        ok_count += 1;
                    }
                    results.insert(id.to_owned(), item);
                }
            }
            log("info", "已完成批量连通性检测");
            Ok(json!({
                "results": Value::Object(results),
                "okCount": ok_count,
                "total": CHECKS.len(),
            }))
        });
    }
    if op == "probe" {
        let live_pool = guard.as_ref().map(|s| s.live.pool.clone());
        drop(guard);
        let name = text(q, "name")?;
        let (_, url) = CHECKS
            .iter()
            .find(|(id, _)| q["target"] == *id)
            .ok_or(INVALID)?;
        let rt = probe_runtime()?;
        return rt.block_on(async {
            let pool = probe_pool(dir, &db, live_pool, Some(name))?;
            let result = pool
                .probe_delay(name, url, 6000)
                .await
                .map_err(|_| "无法执行探测")?;
            let ok = result["ok"] == true;
            log(
                if ok { "info" } else { "warn" },
                if ok {
                    "节点收到 HTTP 响应"
                } else {
                    "节点探测失败"
                },
            );
            Ok(json!({"ok":ok,"delayMs":result["delayMs"],"httpStatus":result["httpStatus"]}))
        });
    }
    let mut report = None;
    if op == "update" {
        if guard.is_some() {
            return Err(STOP.into());
        }
        let p = &db["profiles"][store::index(&db, &q["id"])?];
        let url = text(p, "source").map_err(|_| "本地配置请重新导入")?;
        drop(guard);
        let new = profile::report(url).map_err(|_| "订阅更新失败，已保留原配置")?;
        if new["warnings"].as_array().is_some_and(|a| !a.is_empty()) {
            return Err("更新包含安全警告，请手动重新导入并确认".into());
        }
        report = Some(new);
        guard = SESSION.lock().map_err(|_| INVALID)?;
        if store::read(dir)?["revision"] != db["revision"] {
            return Err("配置已变化，请重试".into());
        }
    }
    mutate(
        dir,
        &mut db,
        q,
        guard.as_ref().map(|s| s.live.as_ref()),
        report,
    )?;
    Ok(json!({}))
}

// Private in-process ABI. The caller owns the input for the call and copies the
// response synchronously; allocations never cross Rust dynamic library heaps.
#[unsafe(no_mangle)]
unsafe extern "C" fn lumi_mobile_v1(
    data: *const u8,
    len: usize,
    context: *mut libc::c_void,
    reply: extern "C" fn(*mut libc::c_void, *const u8, usize),
) {
    let result = std::panic::catch_unwind(|| -> Result<Value, String> {
        if data.is_null() || len > 32 << 20 {
            return Err(INVALID.into());
        }
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        let q: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        if len > 1 << 20
            && !(q["op"] == "backup_import"
                && q["raw"].as_str().is_some_and(|s| s.len() <= 16 << 20))
        {
            return Err(INVALID.into());
        }
        let dir = Path::new(text(&q, "dir")?);
        if !dir.is_absolute() || !dir.is_dir() {
            return Err(INVALID.into());
        }
        #[cfg(target_os = "android")]
        if !dir.ends_with("files")
            || dir
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(INVALID.into());
        }
        request(dir, &q)
    })
    .unwrap_or_else(|_| Err("移动核心异常".into()));
    let output = match result {
        Ok(v) => v,
        Err(e) => json!({"error":e}),
    }
    .to_string();
    reply(context, output.as_ptr(), output.len());
}
