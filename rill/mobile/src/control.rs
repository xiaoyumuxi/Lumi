use super::*;
use lumi_shared::{config, state};
use lumi_types::{CoreState, Profile, ProfileNode, Profiles, Settings, Status, TAILSCALE, pick};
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
use store::{Store, text};

#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;

const INVALID: &str = "无效操作";
use lumi_shared::CONNECTIVITY_TARGETS as CHECKS;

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
pub fn log(level: &'static str, message: &str) {
    let mut entries = LOG.lock().unwrap();
    if entries.len() == 200 {
        entries.pop_front();
    }
    entries.push_back(json!({"ts":now_ms(),"source":"Rill","level":level,"message":message}));
}

/// Names and protocols only: no endpoint or credential crosses the ABI.
fn public_nodes(profile: &Value) -> Vec<ProfileNode> {
    if config::is_tailscale_profile(profile) {
        return vec![ProfileNode {
            name: state::TAILSCALE_NODE.into(),
            protocol: TAILSCALE.into(),
        }];
    }
    state::nodes(profile)
        .unwrap_or_default()
        .iter()
        .map(|n| ProfileNode {
            name: n.name.clone(),
            protocol: n.protocol.to_string(),
        })
        .collect()
}

fn snapshot(dir: &Path, db: &Store, session: Option<&Session>, tab: u64) -> Value {
    let active = db.active().unwrap_or(&Value::Null);
    let ts_status = if tab == 3 || tab == 0 {
        tailscale::manager(dir).ok().map(|m| m.status_snapshot())
    } else {
        None
    };
    let ts_route = tailscale::active_route(dir);
    // The helper learns subnet routes some time after it starts.
    if let (Some((_, true)), Some(s)) = (&ts_status, session)
        && s.live
            .pool
            .node_names()
            .iter()
            .any(|n| n == state::TAILSCALE_NODE)
        && let Ok(plan) = store::plan(dir, db, ts_route.as_ref())
    {
        s.live.pool.router().replace_plan(plan);
    }
    let ts_status = ts_status.map(|(status, _)| status);
    let ts_state = ts_status
        .as_ref()
        .and_then(|v| v["backendState"].as_str())
        .unwrap_or(if ts_route.is_some() {
            "Running"
        } else {
            "Stopped"
        });
    let tailscale_only = db.active_is_tailscale() || (active == &Value::Null && ts_route.is_some());
    let tailscale_exit_node = ts_route.as_ref().is_some_and(|r| r.exit_node)
        || ts_status
            .as_ref()
            .and_then(|v| v["exitNode"].as_str())
            .is_some_and(|s| !s.is_empty());
    let mut status = Status {
        core_state: CoreState::Stopped,
        supervisor: "lumi-android-rust".into(),
        engine: "rill".into(),
        version: updater::current_version(),
        active_profile_id: pick(&db.settings["activeProfileId"]),
        selected_node: pick(&active["selectedNode"]),
        tailscale_state: ts_state.into(),
        tailscale_only,
        tailscale_exit_node,
        settings: Some(Settings {
            mode: pick(&db.settings["mode"]),
            dns: pick(&db.dns()),
            ..Default::default()
        }),
        revision: Some(json!(db.revision)),
        ..Default::default()
    };
    let mut connections = json!({"connections":[]});
    if let Some(s) = session {
        let live = &s.live;
        status.core_state = if s.task.is_finished() {
            CoreState::Error
        } else {
            status.network_health = pick(&live.tracker.network_health());
            CoreState::Running
        };
        status.started_at = Some(live.started);
        status.active_connections = Some(live.tracker.active_count() as u64);
        if tab == 0 {
            status.memory_bytes = std::fs::read_to_string("/proc/self/status").ok().and_then(|s| {
                s.lines().find_map(|line| line.strip_prefix("VmRSS:")?.split_whitespace().next()?.parse::<u64>().ok()?.checked_mul(1024))
            });
        }
        let (up, down) = live.totals();
        status.upload_total = Some(up);
        status.download_total = Some(down);
        status.samples = live.samples.lock().unwrap().iter().copied().collect();
        if let Some(&(up, down)) = status.samples.back() {
            status.upload_speed = Some(up);
            status.download_speed = Some(down);
        }
        if tab == 5 {
            connections = live.tracker.snapshot();
        }
    }
    // Allow-list metadata. No raw subscription, server credentials or refresh URL cross the ABI.
    let profiles = db
        .profiles
        .iter()
        .map(|p| Profile {
            has_url: p["url"].as_str().is_some_and(|u| !u.is_empty()),
            items: (tab == 2).then(|| public_nodes(p)),
            ..pick(p)
        })
        .collect();
    let profiles = Profiles {
        active_profile_id: status.active_profile_id.clone(),
        profiles: Some(profiles),
    };
    let mut out = json!({"status": status, "profiles": profiles, "connections": connections});
    match tab {
        0..=2 => {
            out["nodes"] =
                json!({"nodes":public_nodes(active),"selectedNode":active["selectedNode"]});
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
            out["targets"] = json!({"targets":CHECKS.iter().map(|(id,name,_)|json!({"id":id,"name":name})).collect::<Vec<_>>()})
        }
        _ => (),
    }
    out
}

/// Changes a running tunnel takes without interrupting its connections.
fn in_place(op: &str) -> bool {
    matches!(op, "select" | "mode" | "rules" | "protocolRouting")
}

/// Whether the packet path must be rebuilt to go from `old` to `new`.
fn tunnel_differs(old: &Store, new: &Store) -> bool {
    let node = |db: &Store| {
        db.active()
            .map(|p| ["id", "rawConfig", "selectedNode"].map(|key| p[key].clone()))
    };
    node(old) != node(new) || old.dns() != new.dns()
}

/// Save a change and bring the running tunnel in line with it.
fn change(
    dir: &Path,
    db: &mut Store,
    q: &Value,
    report: Option<Value>,
    session: &mut Option<Session>,
) -> Result<(), String> {
    let op = text(q, "op")?;
    if in_place(op) {
        return mutate(
            dir,
            db,
            q,
            session.as_ref().map(|s| s.live.as_ref()),
            report,
        );
    }
    if session.is_some() && op == "deactivate" {
        return Err("请先断开 VPN，或直接启用另一个订阅".into());
    }
    if session.is_some() && op == "delete" && q["id"] == db.settings["activeProfileId"] {
        return Err("正在使用的订阅不能删除，请先切换到其他订阅或断开 VPN".into());
    }
    let before = db.clone();
    mutate(dir, db, q, None, report)?;
    if tunnel_differs(&before, db) {
        reload(dir, session, &before)?;
    }
    Ok(())
}

fn mutate(
    dir: &Path,
    db: &mut Store,
    q: &Value,
    live: Option<&Live>,
    report: Option<Value>,
) -> Result<(), String> {
    let op = text(q, "op")?;
    if live.is_some() && !in_place(op) {
        return Err(INVALID.into());
    }
    // Edit a copy: a rejected change must leave the caller's state alone.
    let mut next = db.clone();
    let Store {
        settings, profiles, ..
    } = &mut next;
    let mut helper = state::Helper::Keep;
    match op {
        "select" => {
            let name = text(q, "name")?;
            if live.is_some_and(|s| !s.pool.node_names().iter().any(|n| n == name)) {
                return Err(INVALID.into());
            }
            state::select_node(settings, profiles, name)?;
        }
        "add_tailscale_profile" => {
            let (id, _) = state::ensure_tailscale(profiles, now_ms());
            helper = state::activate(settings, profiles, &id)?;
        }
        "deactivate" => {
            if settings["activeProfileId"] != text(q, "id")? { return Err(INVALID.into()); }
            let previous = settings.clone();
            settings["activeProfileId"] = json!("");
            state::settle_switch(&previous, settings)?;
            helper = state::Helper::after(db.active_is_tailscale(), false);
        }
        "activate" => helper = state::activate(settings, profiles, text(q, "id")?)?,
        "delete" => helper = state::remove(settings, profiles, text(q, "id")?)?,
        "update" => {
            let id = text(q, "id")?;
            let i = state::position(profiles, id).ok_or("请选择有效配置")?;
            let report = report.ok_or(INVALID)?;
            let names: Vec<_> = report["names"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str().map(str::to_owned))
                .collect();
            let update = state::Update {
                payload: text(&report, "payload")?,
                names: &names,
                stats: report["sourceStats"].clone(),
                usage: profile::subscription::UserInfo::from_report(&report),
                skipped: report["skipped"].as_array().map_or(0, Vec::len) as u64,
            };
            let active = settings["activeProfileId"] == id;
            profiles[i] = state::refreshed(&profiles[i], active, update, now_ms())?;
        }
        "rules" => routing::edit_rules(&mut next, &q["rules"])?,
        "protocolRouting" | "mode" => {
            let patch = match op {
                "protocolRouting" => json!({"protocolRouting":q}),
                "mode" => json!({"mode":text(q,"mode")?}),
                _ => json!({"rules":q["rules"]}),
            };
            lumi_shared::runtime::patch_routing(settings, &patch)?;
        }
        "dns" => {
            let dns = &q["dns"];
            let parsed =
                DnsConfig::from_value(dns).map_err(|_| "DNS 参数无效，请检查地址与端口")?;
            if parsed.remote_server.port() == 0 || parsed.direct_server.port() == 0 {
                return Err(INVALID.into());
            }
            settings["fakeIp"] = json!(parsed.fake_ip);
            for key in ["fakeIpRange", "directServer", "remoteServer"] {
                if let Some(value) = dns.get(key) {
                    settings["dns"][key] = value.clone();
                }
            }
            config::validate_portable(settings).map_err(|_| "DNS 参数无效，请检查地址与端口")?;
        }
        _ => return Err(INVALID.into()),
    }
    let plan = store::plan(dir, &next, tailscale::active_route(dir).as_ref())?;
    store::save(dir, &mut next)?;
    *db = next;
    match helper {
        // The card stays selected and shows the reason when this fails.
        state::Helper::Start => {
            if let Err(e) = tailscale::manager(dir)?.ensure_enabled_and_running() {
                log("error", &e);
            }
        }
        state::Helper::Stop => tailscale::manager(dir)?.disable_and_stop(),
        state::Helper::Keep => (),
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
    db: &Store,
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

// The UI and the VPN service can be alive independently. They share one
// scheduler; no download occurs on a transfer thread or under SESSION.
static REFRESH_SCAN: Mutex<Option<Instant>> = Mutex::new(None);
static REFRESH_SLOT: Mutex<()> = Mutex::new(());
static RETRY: std::sync::LazyLock<Mutex<std::collections::HashMap<String,u64>>> = std::sync::LazyLock::new(|| Mutex::new(Default::default()));

pub(super) fn tick_subscriptions(dir: &Path) {
    let Ok(mut last) = REFRESH_SCAN.try_lock() else { return; };
    if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) { return; }
    *last = Some(Instant::now());
    let dir = dir.to_owned();
    let _ = thread::Builder::new().name("lumi-refresh".into()).spawn(move || {
        let Ok(_scan) = SCANNING.try_lock() else { return; };
        let mut ids = Vec::new();
        {
            let Ok(_session) = SESSION.lock() else { return; };
            let Ok(db) = store::read(&dir) else { return; };
            let now = now_ms();
            let Ok(mut retry) = RETRY.lock() else { return; };
            retry.retain(|_,at| *at > now);
            for p in &db.profiles {
                if profile::subscription::refresh_due(p,now) && let Some(id) = p["id"].as_str() && !retry.contains_key(id) {
                    ids.push(id.to_owned());
                }
            }
        }
        for id in ids {
            // Recheck eligibility under the session lock immediately before
            // downloading. The normal update path rejects stale commits.
            let result = request(&dir,&json!({"op":"update","id":id,"automatic":true}));
            if result.is_err() {
                if let Ok(mut retry) = RETRY.lock() { retry.insert(id,now_ms() + 900_000); }
                log("warn","订阅自动更新未完成，已保留原配置，15 分钟后重试");
            }
        }
    });
}

static SCANNING: Mutex<()> = Mutex::new(());

pub fn request(dir: &Path, q: &Value) -> Result<Value, String> {
    let op = text(q, "op")?;
    if op == "update_progress" { return Ok(updater::progress()); }
    let mut guard = SESSION.lock().map_err(|_| INVALID)?;
    let mut db = store::read(dir)?;
    if op == "snapshot" {
        if guard.is_none() && db.profiles.iter().any(|p|p["autoUpdate"] == true) { tick_subscriptions(dir); }
        return Ok(snapshot(
            dir,
            &db,
            guard.as_ref(),
            q["tab"].as_u64().unwrap_or(0),
        ));
    }
    match op {
        "egress" => {
            let pool = guard.as_ref().filter(|s|!s.task.is_finished()).map(|s|s.live.pool.clone()).ok_or("请先连接 VPN")?;
            drop(guard);
            let exit = tailscale::active_route(dir).is_some_and(|r| r.exit_node);
            let raw = probe_runtime()?.block_on(pool.egress_info(exit))?;
            return Ok(lumi_shared::egress::parse(&raw)?);
        }
        "profile_link" => {
            let i = state::position(&db.profiles, text(q,"id")?).ok_or(INVALID)?;
            return Ok(json!({"url":text(&db.profiles[i],"url")?}));
        }
        "tailscale_config" => {
            let live = guard.as_ref().map(|s| s.live.clone());
            drop(guard);
            let res = tailscale::apply_config(dir, q)?;
            if let Some(live) = live
                && let Ok(plan) = store::plan(dir, &db, tailscale::active_route(dir).as_ref())
            {
                live.pool.router().replace_plan(plan);
            }
            log("info", "已更新内置 Tailscale 配置");
            return Ok(res);
        }
        "tailscale_login" => {
            drop(guard);
            let (res, _) = tailscale::manager(dir)?.login()?;
            log("info", "已发起内置 Tailscale 登录");
            return Ok(res);
        }
        "tailscale_logout" => {
            drop(guard);
            let (res, _) = tailscale::manager(dir)?.logout()?;
            log("info", "已退出内置 Tailscale");
            return Ok(res);
        }
        "tailscale_ping" => {
            drop(guard);
            return tailscale::manager(dir)?.ping(text(q, "ip")?);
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
            if res["joined"] != true { log("info", "已下载并校验 Android 更新包"); }
            return Ok(res);
        }
        "backup_export" => {
            let raw = routing::export(dir, &db)?;
            drop(guard);
            log("info", "已导出移动端配置备份");
            return Ok(json!({"backup": raw}));
        }
        "backup_import" => {
            let raw = text(q, "raw")?.trim();
            if raw.is_empty() {
                return Err("请先粘贴备份 JSON".into());
            }
            let incoming: Value =
                serde_json::from_str(raw).map_err(|_| "备份格式无效，请检查 JSON 内容")?;
            let before = db.clone();
            routing::restore(dir, &mut db, &incoming)?;
            if state::Helper::after(before.active_is_tailscale(), db.active_is_tailscale())
                == state::Helper::Stop
            {
                tailscale::manager(dir)?.disable_and_stop();
            }
            reload(dir, &mut guard, &before)?;
            log("info", "已从备份恢复移动端配置");
            return Ok(json!({"restored": true}));
        }
        _ => {}
    }
    let automatic = op == "update" && q["automatic"] == true;
    if !automatic && q["revision"] != db.revision {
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
        let protocol = state::selected_protocol(&db.settings, &db.profiles);
        let decision = store::plan(dir, &db, tailscale::active_route(dir).as_ref())?.evaluate_for(
            protocol,
            NetProto::Tcp,
            &target,
        );
        return Ok(json!({"action":decision.action.label(),"rule":decision.rule_label}));
    }
    if op == "probe_all" {
        let live_pool = guard.as_ref().map(|s| s.live.pool.clone());
        drop(guard);
        let url = "https://www.gstatic.com/generate_204";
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
                db.active()
                    .and_then(|p| p["selectedNode"].as_str())
                    .map(ToOwned::to_owned)
            })
            .ok_or_else(|| "请先激活配置并选择节点".to_owned())?;
        let rt = probe_runtime()?;
        return rt.block_on(async {
            let pool = probe_pool(dir, &db, live_pool, Some(&name))?;
            let mut set = tokio::task::JoinSet::new();
            let permits = Arc::new(tokio::sync::Semaphore::new(4));
            for &(id, _, url) in CHECKS {
                let limit = permits.clone();
                let pool = pool.clone();
                let node = name.clone();
                set.spawn(async move {
                    let _permit = limit.acquire().await.expect("local semaphore");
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
        let custom;
        let url = if q["target"] == "custom" {
            custom = lumi_shared::connectivity::safe_url(text(q, "url")?)?;
            custom.as_str()
        } else {
            CHECKS.iter().find(|(id,label,_)| q["target"] == *id || q["target"] == *label)
                .map(|entry|entry.2).ok_or(INVALID)?
        };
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
    let _slot;
    if op == "update" {
        _slot = REFRESH_SLOT.try_lock().map_err(|_| "订阅正在同步")?;
        let i = state::position(&db.profiles, text(q, "id")?).ok_or("请选择有效配置")?;
        let p = db.profiles[i].clone();
        if automatic && !profile::subscription::refresh_due(&p,now_ms()) { return Ok(json!({})); }
        text(&p, "url").map_err(|_| "本地配置请重新导入")?;
        drop(guard);
        let new = profile::subscription::refresh_for_pool(&p)
            .map_err(|_| "订阅更新失败，已保留原配置")?;
        if new["warnings"].as_array().is_some_and(|a| !a.is_empty()) {
            return Err("更新包含安全警告，请手动重新导入并确认".into());
        }
        report = Some(new);
        guard = SESSION.lock().map_err(|_| INVALID)?;
        if store::read(dir)?.revision != db.revision {
            return Err("配置已变化，请重试".into());
        }
    }
    change(dir, &mut db, q, report, &mut guard)?;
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
