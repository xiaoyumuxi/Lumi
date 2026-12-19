use crate::{
    config,
    engine::{Daemon, now, save},
};
use serde_json::{Value as V, json};
use std::collections::HashSet;

pub const SCHEMA: u64 = 1;
pub const APP: &str = "Lumi";
const MAX_RAW_CONFIG: usize = 1 << 20;

pub enum RestoreError {
    Invalid(String),
    Failed(String),
}

/// Build a portable JSON backup. Settings come from `Daemon::public()` which
/// already strips WebDAV credentials.
pub fn export(settings_public: V, profiles: &[V]) -> V {
    json!({
        "schema": SCHEMA,
        "app": APP,
        "exportedAt": now(),
        "settings": settings_public,
        "profiles": profiles,
    })
}

pub struct Restored {
    pub settings: V,
    pub profiles: Vec<V>,
    pub active_profile: String,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.trim().is_empty() && !s.chars().any(char::is_control)
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.trim().is_empty() && !s.chars().any(char::is_control)
}

/// Strictly validate an imported backup without touching any live state.
pub fn validate_import(body: &V) -> Result<Restored, String> {
    if body.get("schema").and_then(V::as_u64) != Some(SCHEMA) {
        return Err("不支持的备份版本（需要 schema 1）".into());
    }
    if body.get("app").and_then(V::as_str) != Some(APP) {
        return Err("不是 Lumi 备份文件".into());
    }
    let mut settings = body
        .get("settings")
        .filter(|v| v.is_object())
        .cloned()
        .ok_or_else(|| "备份缺少有效的 settings".to_string())?;
    if let Some(map) = settings.as_object_mut() {
        // Never persist or restore WebDAV credentials from imported backups.
        map.remove("webdav");
        map.remove("webDav");
    }
    config::validate(&settings).map_err(|e| format!("配置校验失败: {e}"))?;
    let items = body
        .get("profiles")
        .and_then(V::as_array)
        .ok_or_else(|| "备份缺少有效的 profiles".to_string())?;
    let mut profiles = Vec::with_capacity(items.len());
    let mut ids = HashSet::new();
    for profile in items {
        if !profile.is_object() {
            return Err("备份中包含无效的配置文件".into());
        }
        let id = profile["id"]
            .as_str()
            .filter(|s| valid_id(s))
            .ok_or_else(|| "备份中的配置文件缺少有效 id".to_string())?;
        let name = profile["name"]
            .as_str()
            .filter(|s| valid_name(s))
            .ok_or_else(|| "备份中的配置文件缺少有效名称".to_string())?;
        if !ids.insert(id.to_owned()) {
            return Err("备份中存在重复的配置文件 id".into());
        }
        if config::is_tailscale_profile(profile) {
            profiles.push(profile.clone());
            continue;
        }
        let format = profile["format"]
            .as_str()
            .filter(|s| s.eq_ignore_ascii_case("clash") || s.eq_ignore_ascii_case("sing-box"))
            .ok_or_else(|| "备份中的配置文件缺少有效格式".to_string())?;
        let raw = profile["rawConfig"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= MAX_RAW_CONFIG)
            .ok_or_else(|| "备份中的配置文件缺少有效配置内容".to_string())?;
        let candidate = json!({"format": format, "rawConfig": raw});
        let strict_ok = config::list_nodes(&candidate)
            .map(|nodes| !nodes.is_empty())
            .unwrap_or(false);
        let tolerant_ok = config::inspect_import(raw)
            .map(|report| !report.accepted.is_empty() && report.format.eq_ignore_ascii_case(format))
            .unwrap_or(false);
        if !strict_ok && !tolerant_ok {
            return Err(format!("备份中的配置文件没有可用节点: {name}"));
        }
        profiles.push(profile.clone());
    }
    let active = match settings.get("activeProfileId") {
        None | Some(V::Null) => String::new(),
        Some(V::String(s)) if s.is_empty() => String::new(),
        Some(V::String(s)) => {
            if !profiles.iter().any(|p| p["id"] == s.as_str()) {
                return Err("活动配置文件不在备份中".into());
            }
            s.clone()
        }
        Some(_) => return Err("配置中的 activeProfileId 无效".into()),
    };
    if !active.is_empty() && !config::active_is_tailscale(&settings, &profiles) {
        config::selected(&settings, &profiles).map_err(|e| format!("活动配置文件校验失败: {e}"))?;
    }
    Ok(Restored {
        settings,
        profiles,
        active_profile: active,
    })
}

/// Transactionally replace settings and profiles. The running worker is stopped
/// first and either restarted from the restored state or fully rolled back.
pub async fn restore(d: &mut Daemon, body: &V) -> Result<V, RestoreError> {
    let restored = validate_import(body).map_err(RestoreError::Invalid)?;
    let old_settings = d.settings.clone();
    let old_profiles = d.profiles.clone();
    let was_running = d.is_running();
    if was_running {
        d.stop().await.map_err(RestoreError::Failed)?;
    }
    let profiles_path = d.dir.join("profiles.json");
    let settings_path = d.dir.join("settings.json");
    let write = |settings: &V, profiles: &[V]| -> Result<(), String> {
        save(&profiles_path, &V::Array(profiles.to_vec()))?;
        save(&settings_path, settings)?;
        Ok(())
    };
    d.settings = restored.settings;
    d.profiles = restored.profiles;
    if let Err(error) = write(&d.settings, &d.profiles) {
        d.settings = old_settings;
        d.profiles = old_profiles;
        let _ = write(&d.settings, &d.profiles);
        if was_running {
            let _ = d.start().await;
        }
        return Err(RestoreError::Failed(error));
    }
    if was_running
        && !restored.active_profile.is_empty()
        && let Err(error) = d.start().await
    {
        d.settings = old_settings;
        d.profiles = old_profiles;
        let _ = write(&d.settings, &d.profiles);
        if was_running {
            let _ = d.start().await;
        }
        return Err(RestoreError::Failed(error));
    }
    let count = d.profiles.len();
    Ok(json!({"restoredProfiles": count, "status": d.status()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(id: &str, name: &str, raw: &str) -> V {
        json!({
            "id": id, "kind": "local", "name": name, "format": "Clash",
            "nodes": 1, "rawConfig": raw, "selectedNode": "A"
        })
    }

    const RAW: &str = "proxies: [{name: A, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}]";

    fn settings() -> V {
        json!({
            "mode": "global", "engine": "rill", "mixedPort": 7890, "apiPort": 9090,
            "activeProfileId": "p1", "systemProxy": false, "tunMode": false,
            "allowLan": false, "fakeIp": false
        })
    }

    fn backup() -> V {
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
        let restored = validate_import(&body).unwrap();
        assert_eq!(restored.active_profile, "p1");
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
            assert!(validate_import(&case).is_err(), "{case}");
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
        let restored = validate_import(&body).unwrap();
        assert_eq!(restored.active_profile, "");
        assert_eq!(restored.profiles.len(), 1);
    }

    #[test]
    fn export_contract_shape() {
        let value = export(settings(), &[profile("p1", "Primary", RAW)]);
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
        let restored = validate_import(&body).unwrap();
        assert_eq!(restored.active_profile, "tailscale");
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
}
