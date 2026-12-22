//! One backup format for desktop and Android, including older documents.
use crate::{config, rulesets, state};
use serde_json::{Map, Value, json};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

pub const SCHEMA: u64 = 1;
pub const APP: &str = "Lumi";
const MAX_RAW_CONFIG: usize = 1 << 20;
const MAX_RULE_SETS: usize = 512;
const MAX_RULE_SET_BYTES: usize = 12 << 20;
const RULE_SETS: &str = "rrsBackup";

/// Settings that mean the same thing on every device. Ports, system proxy,
/// TUN and failover permissions stay with the device they were set on.
const PORTABLE: &[&str] = &[
    "mode",
    "rules",
    "ruleProfiles",
    "defaultRuleProfile",
    "protocolRouting",
    "activeProfileId",
    "dns",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Desktop,
    Android,
}
impl Platform {
    fn name(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Android => "android",
        }
    }
}

/// Build a portable backup. Rule sets are included because the rules that
/// refer to them would otherwise be unusable after a restore. Their source
/// URLs may contain credentials, so restored sets become local copies.
pub fn export(
    settings: Value,
    profiles: &[Value],
    root: &Path,
    platform: Platform,
    now: u64,
) -> Result<Value, String> {
    let mut out = json!({
        "schema": SCHEMA,
        "app": APP,
        "platform": platform.name(),
        "exportedAt": now,
        "settings": settings,
        "profiles": profiles,
    });
    let mut sets = Map::new();
    let mut total = 0;
    for item in rulesets::list(root) {
        if item["builtin"] == true {
            continue;
        }
        let name = item["name"]
            .as_str()
            .filter(|s| rulesets::valid_name(s))
            .ok_or("规则集名称无效")?;
        let data = fs::read(root.join("rulesets").join(format!("{name}.rrs")))
            .map_err(|_| "读取规则集失败")?;
        total += data.len();
        if total > MAX_RULE_SET_BYTES {
            return Err("规则集超过备份限制".into());
        }
        sets.insert(name.into(), json!(rill::router::encode_base64(&data)));
    }
    if !sets.is_empty() {
        out[RULE_SETS] = Value::Object(sets);
    }
    Ok(out)
}

#[derive(Debug)]
pub struct Restored {
    pub settings: Value,
    pub profiles: Vec<Value>,
}

fn valid_id(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
}

/// Structure every stored document must have. Node contents are not parsed
/// here: a stricter parser in a later release must not lock users out of the
/// rest of their configuration.
pub fn validate_profiles(settings: &Value, profiles: &[Value]) -> Result<(), String> {
    let mut ids = HashSet::new();
    for p in profiles {
        let id = p["id"]
            .as_str()
            .filter(|s| valid_id(s))
            .ok_or("备份中的配置文件缺少有效 id")?;
        if !ids.insert(id) {
            return Err("备份中存在重复的配置文件 id".into());
        }
        if !p["name"].as_str().is_some_and(state::valid_name) {
            return Err("备份中的配置文件缺少有效名称".into());
        }
        if let Some(binding) = p.get("ruleProfileId")
            && !binding
                .as_str()
                .is_some_and(|id| config::rule_profile_exists(settings, id))
        {
            return Err("分流方案不存在或仍被引用".into());
        }
    }
    match &settings["activeProfileId"] {
        Value::Null => Ok(()),
        Value::String(s) if s.is_empty() || ids.contains(s.as_str()) => Ok(()),
        Value::String(_) => Err("活动配置文件不在备份中".into()),
        _ => Err("配置中的 activeProfileId 无效".into()),
    }
}

/// Validate a backup without touching live state. `local` supplies this
/// device's own settings when the backup comes from another platform.
pub fn validate_import(
    body: &Value,
    local: &Value,
    platform: Platform,
) -> Result<Restored, String> {
    let legacy = migrate_mobile(body);
    let body = legacy.as_ref().unwrap_or(body);
    if body["schema"].as_u64() != Some(SCHEMA) {
        return Err("不支持的备份版本（需要 schema 1）".into());
    }
    if body["app"] != APP {
        return Err("不是 Lumi 备份文件".into());
    }
    let mut settings = body
        .get("settings")
        .filter(|v| v.is_object())
        .cloned()
        .ok_or("备份缺少有效的 settings")?;
    // Backups older than the shared format all came from the desktop.
    let origin = body["platform"].as_str().unwrap_or("desktop");
    if origin != platform.name() {
        settings = adopt(&settings, local);
    }
    if let Some(map) = settings.as_object_mut() {
        // Never persist or restore WebDAV credentials from imported backups.
        map.remove("webdav");
        map.remove("webDav");
    }
    match platform {
        Platform::Desktop => config::validate(&settings),
        Platform::Android => config::validate_portable(&settings),
    }
    .map_err(|e| format!("配置校验失败: {e}"))?;
    let profiles = body["profiles"]
        .as_array()
        .cloned()
        .ok_or("备份缺少有效的 profiles")?;
    if !profiles.iter().all(Value::is_object) {
        return Err("备份中包含无效的配置文件".into());
    }
    validate_profiles(&settings, &profiles)?;
    for p in &profiles {
        if !config::is_tailscale_profile(p) {
            validate_nodes(p)?;
        }
    }
    if state::active(&settings, &profiles).is_some_and(|p| !config::is_tailscale_profile(p)) {
        config::selected(&settings, &profiles).map_err(|e| format!("活动配置文件校验失败: {e}"))?;
    }
    Ok(Restored { settings, profiles })
}

/// Take the portable part of another platform's settings.
fn adopt(incoming: &Value, local: &Value) -> Value {
    let mut out = local.clone();
    let Some(map) = out.as_object_mut() else {
        return incoming.clone();
    };
    for key in PORTABLE {
        map.remove(*key);
        if let Some(value) = incoming.get(*key) {
            map.insert((*key).into(), value.clone());
        }
    }
    // These name nodes of profiles that are being replaced.
    for key in ["autoSwitch", "directFallback", "backupNode", "exitRoute"] {
        map.remove(key);
    }
    out
}

fn validate_nodes(profile: &Value) -> Result<(), String> {
    let format = profile["format"]
        .as_str()
        .filter(|s| s.eq_ignore_ascii_case("clash") || s.eq_ignore_ascii_case("sing-box"))
        .ok_or("备份中的配置文件缺少有效格式")?;
    let raw = profile["rawConfig"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= MAX_RAW_CONFIG)
        .ok_or("备份中的配置文件缺少有效配置内容")?;
    let strict = config::list_nodes(profile).is_ok_and(|nodes| !nodes.is_empty());
    let tolerant = || {
        config::inspect_import(raw)
            .is_ok_and(|r| !r.accepted.is_empty() && r.format.eq_ignore_ascii_case(format))
    };
    if strict || tolerant() {
        return Ok(());
    }
    Err(format!(
        "备份中的配置文件没有可用节点: {}",
        profile["name"].as_str().unwrap_or("")
    ))
}

/// Rule sets added by a restore, so a later failure can take them back.
#[must_use]
pub struct InstalledSets(Vec<PathBuf>);
impl InstalledSets {
    pub fn rollback(self) {
        for path in self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

/// Install the rule sets of a backup. Existing sets are never overwritten.
pub fn install_rule_sets(root: &Path, body: &Value) -> Result<InstalledSets, String> {
    let mut added = InstalledSets(Vec::new());
    let Some(sets) = body.get(RULE_SETS) else {
        return Ok(added);
    };
    let sets = sets
        .as_object()
        .filter(|s| s.len() <= MAX_RULE_SETS)
        .ok_or("规则集列表无效")?;
    let mut install = || -> Result<(), String> {
        let staging = tempfile::tempdir_in(root).map_err(|_| "暂存失败")?;
        let path = root.join("rulesets");
        fs::create_dir_all(&path).map_err(|_| "规则目录不可用")?;
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            return Err("规则目录无效".into());
        }
        for (name, data) in sets {
            rulesets::save_from_base64(staging.path(), name, data.as_str().ok_or("无效规则集")?)?;
            let file = format!("{name}.rrs");
            let src = staging.path().join("rulesets").join(&file);
            let dst = path.join(file);
            if dst.exists() {
                let read = |p: &Path| fs::read(p).map_err(|_| "读取失败");
                if read(&dst)? != read(&src)? {
                    return Err("同名规则集内容不同，已取消恢复".into());
                }
            } else {
                fs::rename(src, &dst).map_err(|_| "无法恢复规则集")?;
                added.0.push(dst);
            }
        }
        Ok(())
    };
    match install() {
        Ok(()) => Ok(added),
        Err(e) => {
            added.rollback();
            Err(e)
        }
    }
}

/// Convert the Android document used before the formats were unified, either
/// from storage or from an exported backup. `None` when it is something else.
pub fn migrate_mobile(old: &Value) -> Option<Value> {
    if old.get("schema").is_some() || !old["revision"].is_u64() {
        return None;
    }
    let mut settings = old
        .get("routing")
        .filter(|r| r["rules"].is_array())?
        .clone();
    settings["mode"].as_str()?;
    settings["activeProfileId"] = json!(old["active"].as_str()?);
    let dns = &old["dns"];
    settings["fakeIp"] = json!(dns["fakeIp"] != false);
    let mut next = json!({});
    for key in ["fakeIpRange", "directServer", "remoteServer"] {
        if let Some(value) = dns.get(key) {
            next[key] = value.clone();
        }
    }
    settings["dns"] = next;
    // A resolver the shared validation refuses must not block the profiles.
    if config::validate_portable(&settings).is_err() {
        settings["dns"] = json!({});
    }
    let profiles = old["profiles"]
        .as_array()?
        .iter()
        .map(migrate_mobile_profile)
        .collect::<Option<Vec<_>>>()?;
    let mut out = json!({
        "schema": SCHEMA, "app": APP, "platform": Platform::Android.name(),
        "settings": settings, "profiles": profiles,
    });
    if let Some(sets) = old.get(RULE_SETS) {
        out[RULE_SETS] = sets.clone();
    }
    Some(out)
}

fn migrate_mobile_profile(old: &Value) -> Option<Value> {
    let url = old["source"].as_str().filter(|s| !s.is_empty());
    let tailscale = config::is_tailscale_profile(old);
    let name = old["name"].as_str()?;
    let mut p = json!({
        "id": old["id"].as_str()?,
        "kind": if tailscale { "tailscale" } else if url.is_some() { "remote" } else { "local" },
        // The old name had an id prefix, so it could exceed the shared limit.
        "name": name[..name.floor_char_boundary(128)].trim_end(),
        "format": old["format"].as_str()?,
        "rawConfig": old["payload"].as_str()?,
        "selectedNode": old["selected"].as_str()?,
        "nodes": old["nodes"].as_u64().unwrap_or(0),
    });
    if let Some(url) = url {
        p["url"] = json!(url);
    }
    if let Some(id) = old["ruleProfileId"].as_str().filter(|s| !s.is_empty()) {
        p["ruleProfileId"] = json!(id);
    }
    for key in ["used", "total", "expire", "skipped"] {
        state::set_optional(&mut p, key, old[key].as_u64());
    }
    Some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &str = "proxies: [{name: A, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}]";

    fn profile(id: &str, name: &str, raw: &str) -> Value {
        json!({
            "id": id, "kind": "local", "name": name, "format": "Clash",
            "nodes": 1, "rawConfig": raw, "selectedNode": "A"
        })
    }

    fn settings() -> Value {
        json!({
            "mode": "global", "engine": "rill", "mixedPort": 7890, "apiPort": 9090,
            "activeProfileId": "p1", "systemProxy": false, "tunMode": false,
            "allowLan": false, "fakeIp": false
        })
    }

    fn backup() -> Value {
        json!({
            "schema": 1, "app": "Lumi", "exportedAt": 1,
            "settings": settings(),
            "profiles": [profile("p1", "Primary", RAW)]
        })
    }

    #[test]
    fn validates_and_strips_webdav() {
        let mut body = backup();
        body["settings"]["webdav"] = json!({"url":"https://secret.invalid","password":"cred"});
        let restored = import(&body).unwrap();
        assert_eq!(restored.settings["activeProfileId"], "p1");
        assert!(restored.settings.get("webdav").is_none());
        assert!(!restored.settings.to_string().contains("secret.invalid"));
        assert_eq!(restored.profiles.len(), 1);
    }

    #[test]
    fn rejects_malformed_or_unsafe_backups() {
        let cases = [
            json!({"schema":2,"app":"Lumi","settings":settings(),"profiles":[]}),
            json!({"schema":"1","app":"Lumi","settings":settings(),"profiles":[]}),
            json!({"schema":1,"app":"Other","settings":settings(),"profiles":[]}),
            json!({"schema":1,"app":"Lumi","settings":[],"profiles":[]}),
            json!({"schema":1,"app":"Lumi","settings":settings(),"profiles":{}}),
            json!({"schema":1,"app":"Lumi","settings":json!({"mode":"rule"}),"profiles":[]}),
            json!({"schema":1,"app":"Lumi","settings":settings(),"profiles":[profile("p1","A",RAW),profile("p1","B",RAW)]}),
            json!({"schema":1,"app":"Lumi","settings":settings(),"profiles":[profile("","A",RAW)]}),
            json!({"schema":1,"app":"Lumi","settings":settings(),"profiles":[profile("p1","",RAW)]}),
            json!({"schema":1,"app":"Lumi","settings":settings(),"profiles":[json!({"id":"p1","name":"A","format":"Clash","rawConfig":"proxies: [{name: A, type: direct}]"})]}),
            json!({"schema":1,"app":"Lumi","settings":settings(),"profiles":[json!({"id":"p1","name":"A","format":"unknown","rawConfig":RAW})]}),
            json!({"schema":1,"app":"Lumi","settings":json!({"activeProfileId":"missing", "mode":"global","mixedPort":7890,"apiPort":9090,"systemProxy":false,"tunMode":false,"allowLan":false,"fakeIp":false}),"profiles":[profile("p1","A",RAW)]}),
            json!({"schema":1,"app":"Lumi","settings":json!({"mode":"global","mixedPort":7890,"apiPort":7890,"activeProfileId":""}),"profiles":[]}),
        ];
        for case in cases {
            assert!(import(&case).is_err(), "{case}");
        }
    }

    #[test]
    fn accepts_tolerant_profile_and_empty_active() {
        let raw = "proxies:\n  - {name: A, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}\n  - {name: B, type: ss, server: 192.0.2.1, port: 443, password: example}\ndns: {}\n";
        let mut s = settings();
        s["activeProfileId"] = json!("");
        let body = json!({
            "schema": 1, "app": "Lumi",
            "settings": s,
            "profiles": [json!({"id":"p1","name":"Tolerant","format":"Clash","rawConfig":raw})]
        });
        let restored = import(&body).unwrap();
        assert_eq!(restored.settings["activeProfileId"], "");
        assert_eq!(restored.profiles.len(), 1);
    }

    #[test]
    fn export_contract_shape() {
        let root = tempfile::tempdir().unwrap();
        let value = export(
            settings(),
            &[profile("p1", "Primary", RAW)],
            root.path(),
            Platform::Desktop,
            1,
        )
        .unwrap();
        assert_eq!(value["schema"], 1);
        assert_eq!(value["app"], "Lumi");
        assert!(value["exportedAt"].as_u64().is_some());
        assert_eq!(value["profiles"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn accepts_tailscale_profile_card_in_backup() {
        let mut s = settings();
        s["activeProfileId"] = json!("tailscale");
        let ts_card = json!({
            "id": "tailscale",
            "kind": "tailscale",
            "name": "Tailscale",
            "format": "Tailscale",
            "nodes": 1,
            "rawConfig": "",
            "selectedNode": "TAILSCALE"
        });
        let body = json!({
            "schema": 1, "app": "Lumi",
            "settings": s,
            "profiles": [profile("p1", "Primary", RAW), ts_card]
        });
        let restored = import(&body).unwrap();
        assert_eq!(restored.settings["activeProfileId"], "tailscale");
        assert_eq!(restored.profiles.len(), 2);
        assert!(config::active_is_tailscale(
            &restored.settings,
            &restored.profiles
        ));
        assert!(config::no_active_profile(
            &restored.settings,
            &restored.profiles
        ));
    }

    fn import(body: &Value) -> Result<Restored, String> {
        validate_import(body, &json!({}), Platform::Desktop)
    }

    fn old_mobile() -> Value {
        json!({
            "profiles": [
                {"id": "m1", "name": "m1 · A", "format": "Clash", "payload": RAW,
                 "source": "https://example.invalid/sub", "hasUrl": true, "nodes": 1,
                 "items": [{"name": "A", "protocol": "VLESS"}], "selected": "A",
                 "expire": null, "total": 9, "used": 3, "skipped": 2, "ruleProfileId": "office"},
                {"id": "m2", "name": "Tailscale", "format": "Tailscale", "payload": "",
                 "source": null, "hasUrl": false, "nodes": 1,
                 "items": [{"name": "TAILSCALE", "protocol": "Tailscale"}],
                 "selected": "TAILSCALE", "skipped": 0, "ruleProfileId": ""}
            ],
            "active": "m1", "next": 3, "revision": 8,
            "routing": {"mode": "rule", "rules": [],
                "ruleProfiles": [{"id": "office", "name": "工作", "rules": []}]},
            "dns": {"fakeIp": true, "fakeIpRange": "198.18.0.0/16",
                "directServer": "192.0.2.1:53", "remoteServer": "192.0.2.2:53"}
        })
    }

    #[test]
    fn old_mobile_documents_restore_on_both_platforms() {
        let mut local = settings();
        local["mixedPort"] = json!(17890);
        local["autoSwitch"] = json!(true);
        local["backupNode"] = json!("gone");
        for platform in [Platform::Desktop, Platform::Android] {
            let r = validate_import(&old_mobile(), &local, platform).unwrap();
            assert_eq!(r.settings["activeProfileId"], "m1");
            assert_eq!(r.settings["mode"], "rule");
            assert_eq!(r.settings["dns"]["fakeIpRange"], "198.18.0.0/16");
            let p = &r.profiles[0];
            assert_eq!(p["rawConfig"], RAW);
            assert_eq!(p["kind"], "remote");
            assert_eq!(p["selectedNode"], "A");
            assert_eq!(p["ruleProfileId"], "office");
            assert_eq!(p["used"], 3);
            assert!(r.profiles[1].get("ruleProfileId").is_none());
            if platform == Platform::Desktop {
                // The phone has no ports and must not change this device's TUN.
                assert_eq!(r.settings["mixedPort"], 17890);
                assert_eq!(r.settings["fakeIp"], false);
                assert!(r.settings.get("backupNode").is_none());
            }
        }
        let desktop = validate_import(&backup(), &json!({"fakeIp": true}), Platform::Android);
        let desktop = desktop.unwrap().settings;
        assert!(desktop.get("mixedPort").is_none());
        assert_eq!(desktop["fakeIp"], true);
    }

    #[test]
    fn migration_survives_long_names_and_rejected_dns() {
        let mut old = old_mobile();
        old["profiles"][0]["name"] = json!(format!("m1 · {}", "节".repeat(42)));
        old["dns"]["directServer"] = json!("192.0.2.1:0");
        let r = validate_import(&old, &json!({}), Platform::Android).unwrap();
        assert!(r.profiles[0]["name"].as_str().unwrap().len() <= 128);
        assert_eq!(r.settings["dns"], json!({}));
        for broken in [
            json!({}),
            json!({"revision": 1}),
            json!({"schema": 1, "revision": 1}),
        ] {
            assert!(migrate_mobile(&broken).is_none());
        }
    }

    #[test]
    fn rule_sets_travel_with_the_backup() {
        let from = tempfile::tempdir().unwrap();
        let to = tempfile::tempdir().unwrap();
        rulesets::save_from_source(from.path(), "work", "DOMAIN-SUFFIX,internal.example").unwrap();
        let body = export(settings(), &[], from.path(), Platform::Desktop, 1).unwrap();
        let file = to.path().join("rulesets/work.rrs");
        install_rule_sets(to.path(), &body).unwrap().rollback();
        assert!(!file.exists());
        let _ = install_rule_sets(to.path(), &body).unwrap();
        assert!(file.is_file());
        // A restore that adds nothing must not remove what was there before.
        install_rule_sets(to.path(), &body).unwrap().rollback();
        assert!(file.is_file());
        rulesets::save_from_source(from.path(), "work", "DOMAIN-SUFFIX,other.example").unwrap();
        let body = export(settings(), &[], from.path(), Platform::Desktop, 1).unwrap();
        assert!(install_rule_sets(to.path(), &body).is_err());
    }
}
