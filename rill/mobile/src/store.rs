//! Android persistence around the settings/profiles model shared with desktop.
use super::*;
use lumi_shared::{backup, config, state};
use rill::{
    dns::DnsConfig,
    pool::OutboundPool,
    router::RulePlan,
};
use serde_json::Value;
use std::fs;

const STORE: &str = "rill-mobile-v2.json";
const LEGACY: &str = "rill-mobile-node.json";
/// The old document had no `schema`; it is converted when read and replaced by
/// the first change, so an unchanged file still opens in the previous release.
const SCHEMA: u64 = 3;
const LIMIT: usize = 16 << 20;
const INVALID: &str = "移动配置无效";
const SAVE: &str = "无法保存移动配置";

#[derive(Clone, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub struct Store {
    pub revision: u64,
    pub settings: Value,
    pub profiles: Vec<Value>,
}

impl Default for Store {
    fn default() -> Self {
        let dns = DnsConfig::default();
        Self {
            revision: 0,
            settings: json!({
                "mode": "global", "rules": [], "activeProfileId": "", "fakeIp": dns.fake_ip,
                "dns": {
                    "fakeIpRange": dns.fake_ip_v4_cidr,
                    "directServer": dns.direct_server.to_string(),
                    "remoteServer": dns.remote_server.to_string(),
                },
            }),
            profiles: Vec::new(),
        }
    }
}

impl Store {
    pub fn active(&self) -> Option<&Value> {
        state::active(&self.settings, &self.profiles)
    }
    pub fn active_is_tailscale(&self) -> bool {
        config::active_is_tailscale(&self.settings, &self.profiles)
    }
    pub fn dns(&self) -> Value {
        config::dns_document(&self.settings, self.settings["fakeIp"] == true)
    }

    fn parse(mut doc: Value) -> Result<Self, String> {
        let revision = doc["revision"].as_u64().ok_or(INVALID)?;
        if let Some(migrated) = backup::migrate_mobile(&doc) {
            doc = migrated;
        } else if doc["schema"] != SCHEMA {
            return Err(INVALID.into());
        }
        let Value::Array(profiles) = doc["profiles"].take() else {
            return Err(INVALID.into());
        };
        Ok(Self {
            revision,
            settings: doc["settings"].take(),
            profiles,
        })
    }
}

pub fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v[key].as_str().ok_or_else(|| INVALID.into())
}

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

pub fn validate(dir: &Path, db: &Store) -> Result<(), String> {
    config::validate_portable(&db.settings).map_err(|_| INVALID)?;
    DnsConfig::from_value(&db.dns()).map_err(|_| INVALID)?;
    backup::validate_profiles(&db.settings, &db.profiles)?;
    plan(dir, db, None)?;
    Ok(())
}

pub fn read(dir: &Path) -> Result<Store, String> {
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
    if let Some(doc) = config::read_json(&path, LIMIT).map_err(|_| INVALID)? {
        let db = Store::parse(doc)?;
        validate(dir, &db)?;
        return Ok(db);
    }
    let mut db = Store::default();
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
        insert(&mut db, &json!({"payload":raw}), &node.name)?;
        save(dir, &mut db)?;
    }
    Ok(db)
}

pub fn save(dir: &Path, db: &mut Store) -> Result<(), String> {
    let revision = db.revision.checked_add(1).ok_or(INVALID)?;
    let doc = json!({
        "schema": SCHEMA, "revision": revision,
        "settings": db.settings, "profiles": db.profiles,
    });
    let root = private_dir(dir)?;
    lumi_shared::runtime::save_json(&root.join(STORE), &doc, LIMIT).map_err(|_| SAVE)?;
    db.revision = revision;
    // Only retire the old credentials after atomic replacement succeeded.
    let _ = fs::remove_file(dir.join(LEGACY));
    Ok(())
}

/// Store a previewed subscription and make it active.
pub fn insert(db: &mut Store, report: &Value, name: &str) -> Result<state::Helper, String> {
    let payload = text(report, "payload")?;
    if profile::subscription::nodes(payload)?
        .iter()
        .any(|(n, _)| !rill::pool::valid_node_name(&n.name))
    {
        return Err(INVALID.into());
    }
    let source = state::Source {
        payload,
        node: name,
        name: report["profileName"].as_str().filter(|s| !s.is_empty()),
        url: report["sourceUrl"].as_str(),
        stats: report["sourceStats"].clone(),
        usage: profile::subscription::UserInfo::from_report(report),
        skipped: report["skipped"].as_array().map_or(0, Vec::len) as u64,
    };
    let mut item = state::subscription_profile(&db.profiles, source, rill::tracker::now_ms())?;
    if item["kind"] == "remote" {
        profile::subscription::apply_metadata(&mut item,report)?;
    } else if let Some(description) = report.get("description") {
        profile::subscription::apply_metadata(&mut item,&json!({"description":description}))?;
    }
    let id = text(&item, "id")?.to_owned();
    db.profiles.push(item);
    Ok(state::activate(&mut db.settings, &db.profiles, &id)?)
}

pub fn plan(
    dir: &Path,
    db: &Store,
    ts: Option<&config::TailscaleRouteConfig>,
) -> Result<RulePlan, String> {
    let root = private_dir(dir)?;
    let routing = config::effective_routing_document(&db.settings, &db.profiles, &root, ts)?
        .unwrap_or_else(|| json!({"mode":"global","rules":[]}));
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

pub fn pool(dir: &Path, db: &Store, only: Option<&str>) -> Result<Arc<OutboundPool>, String> {
    let ts_route = if only.is_none() || only == Some("TAILSCALE") {
        crate::tailscale::active_route(dir)
    } else {
        None
    };
    let active_proxy = db.active().filter(|p| !config::is_tailscale_profile(p));
    let mut pool: Option<Arc<OutboundPool>> = None;
    if let Some(p) = active_proxy {
        for (node, _) in profile::subscription::nodes(text(p, "rawConfig")?)? {
            if only.is_some_and(|name| name != node.name) {
                continue;
            }
            let (protocol, udp) = (node.config.protocol(), node.config.udp());
            let driver = Arc::new(node.config.build().map_err(|_| "节点初始化失败")?);
            match &pool {
                None => pool = Some(OutboundPool::new(node.name, protocol, udp, driver)),
                Some(pool) => pool
                    .add_node(node.name, driver, protocol, udp)
                    .map_err(|_| INVALID)?,
            }
        }
    }

    if let Some(ref ts) = ts_route {
        let ts_driver = Arc::new(
            config::tailscale_node(ts)?
                .config
                .build()
                .map_err(|_| "Tailscale 出站初始化失败")?,
        );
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
        pool.select("GLOBAL", only.unwrap_or(text(p, "selectedNode")?))
            .map_err(|_| INVALID)?;
    } else {
        pool.select("GLOBAL", "TAILSCALE").map_err(|_| INVALID)?;
    }
    pool.router()
        .replace_plan(plan(dir, db, ts_route.as_ref())?);
    Ok(pool)
}
