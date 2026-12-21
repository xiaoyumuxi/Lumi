use super::*;
use rill::{
    dns::DnsConfig,
    pool::{OutboundPool, build_node, protocol_info},
    router::RulePlan,
};
use serde_json::Value;
use std::fs;

const STORE: &str = "rill-mobile-v2.json";
const LIMIT: usize = 16 << 20;
const INVALID: &str = "移动配置无效";
const SAVE: &str = "无法保存移动配置";
pub const TAILSCALE_FORMAT: &str = "Tailscale";

pub fn is_tailscale_profile(p: &Value) -> bool {
    p["format"] == TAILSCALE_FORMAT
}

pub fn active_is_tailscale(db: &Value) -> bool {
    active(db).is_ok_and(is_tailscale_profile)
}

pub fn is_tailscale_only(db: &Value) -> bool {
    active(db).map_or(true, is_tailscale_profile)
}

pub fn add_tailscale_profile(db: &mut Value) -> Result<String, String> {
    if let Some(existing) = db["profiles"]
        .as_array()
        .ok_or(INVALID)?
        .iter()
        .find(|p| is_tailscale_profile(p))
        .and_then(|p| p["id"].as_str())
    {
        let id = existing.to_owned();
        db["active"] = json!(id);
        return Ok(id);
    }
    let next = db["next"].as_u64().ok_or(INVALID)?;
    db["next"] = json!(next.checked_add(1).ok_or(INVALID)?);
    let id = format!("m{next}");
    let item = json!({
        "id": id,
        "name": "Tailscale",
        "format": TAILSCALE_FORMAT,
        "payload": "",
        "source": null,
        "hasUrl": false,
        "nodes": 1,
        "items": [{"name": "TAILSCALE", "protocol": "Tailscale"}],
        "selected": "TAILSCALE",
        "expire": null,
        "total": null,
        "used": null,
        "skipped": 0
    });
    db["profiles"].as_array_mut().ok_or(INVALID)?.push(item);
    db["active"] = json!(id);
    Ok(id)
}

pub fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v[key].as_str().ok_or_else(|| INVALID.into())
}

const LEGACY: &str = "rill-mobile-node.json";

// JNI and NSH both pass Context.filesDir. Keep secrets out of Auto Backup.
pub fn private_dir(dir: &Path) -> Result<PathBuf, String> {
    if !dir.ends_with("files") {
        return Ok(dir.to_owned());
    }
    let root = dir.parent().ok_or(INVALID)?.join("no_backup");
    if !root.exists() {
        fs::create_dir(&root).map_err(|_| SAVE)?;
    }
    if !fs::symlink_metadata(&root).is_ok_and(|m| m.is_dir()) {
        return Err(INVALID.into());
    }
    Ok(root)
}

pub fn validate(dir: &Path, db: &Value) -> Result<(), String> {
    let profiles = db["profiles"].as_array().ok_or(INVALID)?;
    let next = db["next"].as_u64().ok_or(INVALID)?;
    let mut ids = std::collections::HashSet::new();
    if next == 0
        || !db["revision"].is_u64()
        || !db["routing"]["rules"].is_array()
        || !db["routing"]["mode"].is_string()
    {
        return Err(INVALID.into());
    }
    for p in profiles {
        let id = text(p, "id")?;
        if !ids.insert(id)
            || !id
                .strip_prefix('m')
                .and_then(|s| s.parse::<u64>().ok())
                .is_some_and(|n| n > 0 && n < next)
        {
            return Err(INVALID.into());
        }
        let items = p["items"].as_array().ok_or(INVALID)?;
        let selected = text(p, "selected")?;
        if !p["payload"].is_string()
            || !items.iter().any(|n| n["name"] == selected)
            || items
                .iter()
                .any(|n| !n["name"].is_string() || !n["protocol"].is_string())
        {
            return Err(INVALID.into());
        }
    }
    let current = text(db, "active")?;
    if !current.is_empty() && !ids.contains(current) {
        return Err(INVALID.into());
    }
    DnsConfig::from_value(&db["dns"]).map_err(|_| INVALID)?;
    crate::routing::validate(dir, db)?;
    Ok(())
}

pub fn read(dir: &Path) -> Result<Value, String> {
    let root = private_dir(dir)?;
    let path = root.join(STORE);
    let old = dir.join(STORE);
    if root != dir
        && !path.try_exists().map_err(|_| INVALID)?
        && old.try_exists().map_err(|_| INVALID)?
    {
        if !fs::symlink_metadata(&old).is_ok_and(|m| m.is_file()) {
            return Err(INVALID.into());
        }
        fs::rename(old, &path).map_err(|_| SAVE)?;
    }
    if let Some(db) = lumi_shared::config::read_json(&path, LIMIT).map_err(|_| INVALID)? {
        validate(dir, &db)?;
        return Ok(db);
    }
    let dns = DnsConfig::default();
    let mut db = json!({"profiles":[],"active":"","next":1,"revision":0,"routing":{"mode":"global","rules":[]},"dns":{"fakeIp":dns.fake_ip,"fakeIpRange":dns.fake_ip_v4_cidr,"directServer":dns.direct_server.to_string(),"remoteServer":dns.remote_server.to_string()}});
    let legacy = dir.join(LEGACY);
    if legacy.try_exists().map_err(|_| INVALID)? {
        let meta = fs::symlink_metadata(&legacy).map_err(|_| INVALID)?;
        if !meta.is_file() || meta.len() > 1 << 20 {
            return Err(INVALID.into());
        }
        let raw = fs::read_to_string(legacy).map_err(|_| INVALID)?;
        let [(node, _)]: [_; 1] = profile::subscription::nodes(&raw)?
            .try_into()
            .map_err(|_| INVALID)?;
        insert(&mut db, &json!({"payload":raw}), &node.name, None)?;
        save(dir, &mut db)?;
    }
    Ok(db)
}

pub fn save(dir: &Path, db: &mut Value) -> Result<(), String> {
    db["revision"] = json!(
        db["revision"]
            .as_u64()
            .ok_or(INVALID)?
            .checked_add(1)
            .ok_or(INVALID)?
    );
    let root = private_dir(dir)?;
    lumi_shared::runtime::save_json(&root.join(STORE), db, LIMIT).map_err(|_| SAVE)?;
    // Only retire the old credentials after atomic replacement succeeded.
    let _ = fs::remove_file(dir.join(LEGACY));
    Ok(())
}

pub fn insert(
    db: &mut Value,
    report: &Value,
    name: &str,
    replace: Option<&str>,
) -> Result<(), String> {
    let raw = text(report, "payload")?;
    let nodes = profile::subscription::nodes(raw)?;
    if nodes
        .iter()
        .skip(1)
        .any(|(n, _)| !rill::pool::valid_node_name(&n.name))
    {
        return Err(INVALID.into());
    }
    let list: Vec<_> = nodes
        .iter()
        .map(|(node, _)| json!({"name":node.name,"protocol":protocol_info(&node.args).0}))
        .collect();
    if !list.iter().any(|n| n["name"] == name) {
        return Err("所选节点已不存在，原配置未变更，请重新导入".into());
    }
    let source = report["sourceUrl"].as_str();
    if let Some(link) = source
        && !reqwest::Url::parse(link).is_ok_and(|u| profile::subscription::allowed(&u))
    {
        return Err(INVALID.into());
    }
    let format = if serde_json::from_str::<Value>(raw).is_ok_and(|v| v["outbounds"].is_array()) {
        "sing-box"
    } else {
        "Clash"
    };
    let id = if let Some(id) = replace {
        id.to_owned()
    } else {
        let next = db["next"].as_u64().ok_or(INVALID)?;
        db["next"] = json!(next.checked_add(1).ok_or(INVALID)?);
        format!("m{next}")
    };
    let item = json!({"id":id,"name":format!("{id} · {name}"),"format":format,"payload":raw,"source":source,"hasUrl":source.is_some(),"nodes":list.len(),"items":list,"selected":name,"expire":report["expire"].as_u64(),"total":report["total"].as_u64(),"used":report["used"].as_u64(),"skipped":report["skipped"].as_array().map_or(0,Vec::len)});
    let profiles = db["profiles"].as_array_mut().ok_or(INVALID)?;
    if replace.is_some() {
        let current = profiles.iter_mut().find(|p| p["id"] == id).ok_or(INVALID)?;
        let mut item = item;
        if let Some(binding) = current.get("ruleProfileId") {
            item["ruleProfileId"] = binding.clone();
        }
        *current = item;
    } else {
        profiles.push(item);
        db["active"] = json!(id);
    }
    Ok(())
}

pub fn index(db: &Value, id: &Value) -> Result<usize, String> {
    db["profiles"]
        .as_array()
        .ok_or(INVALID)?
        .iter()
        .position(|p| p["id"] == *id)
        .ok_or_else(|| "请选择有效配置".into())
}
pub fn active(db: &Value) -> Result<&Value, String> {
    Ok(&db["profiles"][index(db, &db["active"])?])
}

pub fn plan_with_tailscale(
    dir: &Path,
    db: &Value,
    ts: Option<&crate::tailscale::TailscaleRoute>,
    tailscale_only: bool,
) -> Result<RulePlan, String> {
    let root = private_dir(dir)?;
    let settings = crate::routing::resolved(db);
    let routing = if let Some(ts) = ts {
        let route = lumi_shared::config::TailscaleRouteConfig {
            socks_addr: ts.socks_addr.clone(),
            subnets: if ts.accept_routes {
                ts.advertised_subnets.clone()
            } else {
                Vec::new()
            },
            exit_node: ts.exit_node,
        };
        lumi_shared::config::routing_with_tailscale(&root, &settings, &route, tailscale_only)?
    } else {
        lumi_shared::config::routing_document(&settings, &root, None)?
            .unwrap_or_else(|| json!({"mode":"global","rules":[]}))
    };
    let plan = lumi_shared::runtime::compile(&routing).map_err(|_| "规则或模式无效")?;
    if plan.rules.iter().any(|r| {
        !matches!(
            r.action.label(),
            "DIRECT" | "GLOBAL" | "REJECT" | "TAILSCALE"
        )
    }) {
        return Err("规则目标无效".into());
    }
    Ok(plan)
}

pub fn pool(dir: &Path, db: &Value, only: Option<&str>) -> Result<Arc<OutboundPool>, String> {
    let ts_route = if only.is_none() || only == Some("TAILSCALE") {
        crate::tailscale::active_route()
    } else {
        None
    };
    let active_proxy = active(db).ok().filter(|p| !is_tailscale_profile(p));
    let mut pool: Option<Arc<OutboundPool>> = None;
    if let Some(p) = active_proxy {
        for (node, _) in profile::subscription::nodes(text(p, "payload")?)? {
            if only.is_some_and(|name| name != node.name) {
                continue;
            }
            let (protocol, udp) = protocol_info(&node.args);
            let driver = Arc::new(build_node(&node.args, &node.env).map_err(|_| "节点初始化失败")?);
            match &pool {
                None => pool = Some(OutboundPool::new(node.name, protocol, udp, driver)),
                Some(pool) => pool
                    .add_node(node.name, driver, protocol, udp)
                    .map_err(|_| INVALID)?,
            }
        }
    }

    if let Some(ref ts) = ts_route {
        let ts_args = vec![
            "socks5".to_owned(),
            "--server".to_owned(),
            ts.socks_addr.clone(),
        ];
        let ts_driver =
            Arc::new(build_node(&ts_args, &[]).map_err(|_| "Tailscale 出站初始化失败")?);
        match &pool {
            None => {
                // Tailscale-only mode without an active proxy subscription.
                pool = Some(OutboundPool::new(
                    "TAILSCALE".to_owned(),
                    "Tailscale",
                    true,
                    ts_driver,
                ));
            }
            Some(pool) => {
                let _ = pool.add_node("TAILSCALE".to_owned(), ts_driver, "Tailscale", true);
            }
        }
    }

    let pool = pool.ok_or(INVALID)?;
    if let Some(p) = active_proxy {
        pool.select("GLOBAL", only.unwrap_or(text(p, "selected")?))
            .map_err(|_| INVALID)?;
    } else {
        pool.select("GLOBAL", "TAILSCALE").map_err(|_| INVALID)?;
    }
    pool.router().replace_plan(plan_with_tailscale(
        dir,
        db,
        ts_route.as_ref(),
        active_proxy.is_none(),
    )?);
    Ok(pool)
}
