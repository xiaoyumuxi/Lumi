//! Android adapter for shared rule sets and subscription policy selection.
use crate::{
    SESSION,
    store::{self, Store},
    tailscale,
};
use lumi_shared::{
    backup::{self, Platform},
    config, rulesets, state,
};
use rill::router::{BUILTIN_CN_DIRECT_PROFILE, is_builtin_rule_set};
use serde_json::{Value, json};
use std::{fs, path::Path};

pub fn snapshot(dir: &Path, db: &Store) -> Value {
    let mut v = config::settings_with_resolved_rules(&db.settings, &db.profiles);
    let choices = state::rule_profiles_summary(&db.settings, &db.profiles);
    let sets = store::private_dir(dir)
        .map(|root| rulesets::list(&root))
        .unwrap_or_default();
    v["ruleSets"] = sets
        .iter()
        .map(|s| {
            json!({"name": s["name"], "builtin": s["builtin"],
                "remote": s["sourceUrl"].is_string(), "bytes": s["bytes"]})
        })
        .collect();
    v["ruleProfiles"] = choices
        .iter()
        .map(|p| {
            json!({"id": p["id"], "name": p["name"], "builtin": p["builtin"],
                "custom": p["deletable"], "isDefault": p["isDefault"], "usedBy": p["usedBy"]})
        })
        .collect();
    v["activeRuleProfileId"] = json!(config::active_rule_profile_id(&db.settings, &db.profiles));
    v["binding"] = db
        .active()
        .map_or(Value::Null, |p| p["ruleProfileId"].clone());
    v
}
pub fn handles(op: &str) -> bool {
    matches!(
        op,
        "setImport"
            | "setRefresh"
            | "setDelete"
            | "planCreate"
            | "planDelete"
            | "planDefault"
            | "planBind"
    )
}
fn active_position(db: &Store) -> Option<usize> {
    state::position(&db.profiles, db.settings["activeProfileId"].as_str()?)
}
/// Edit the rules in effect: the phone shows one list, that of the active plan.
pub fn edit_rules(db: &mut Store, rules: &Value) -> Result<(), String> {
    let id = config::active_rule_profile_id(&db.settings, &db.profiles);
    if id == BUILTIN_CN_DIRECT_PROFILE {
        return Err("内置方案只读，请先复制".into());
    }
    rill::router::parse_rules_value(rules)?;
    if id == "global" {
        db.settings["rules"] = rules.clone();
    } else {
        let item = db.settings["ruleProfiles"]
            .as_array_mut()
            .and_then(|items| items.iter_mut().find(|p| p["id"] == id))
            .ok_or("方案不存在")?;
        item["rules"] = rules.clone();
    }
    Ok(())
}
fn patch(db: &mut Store, q: &Value) -> Result<(), String> {
    let id = store::text(q, "id")?;
    match store::text(q, "op")? {
        "planCreate" => {
            if config::rule_profile_exists(&db.settings, id) {
                return Err("方案 ID 重复或无效".into());
            }
            let rules =
                config::settings_with_resolved_rules(&db.settings, &db.profiles)["rules"].take();
            let name = store::text(q, "name")?;
            state::save_rule_profile(&mut db.settings, id, name, "", &rules)?;
            // The phone edits the plan in effect, so the copy takes over from it.
            if q["use"] == true {
                match active_position(db) {
                    Some(i) if !db.active_is_tailscale() => {
                        state::bind_rule_profile(&db.settings, &mut db.profiles[i], id)?
                    }
                    _ => state::set_default_rule_profile(&mut db.settings, id)?,
                }
            }
        }
        "planDefault" => state::set_default_rule_profile(&mut db.settings, id)?,
        "planBind" => {
            if q["profile"] != db.settings["activeProfileId"] || db.active_is_tailscale() {
                return Err("请先选择代理订阅".into());
            }
            let i = state::position(&db.profiles, store::text(q, "profile")?)
                .ok_or("请选择有效配置")?;
            state::bind_rule_profile(&db.settings, &mut db.profiles[i], id)?;
        }
        "planDelete" => {
            // The phone shows the plan in effect. Once the user confirms, the
            // subscription in use goes back to the default plan first.
            let mut profiles = db.profiles.clone();
            if q["release"] == true
                && let Some(i) = active_position(db)
                && profiles[i]["ruleProfileId"] == id
            {
                state::bind_rule_profile(&db.settings, &mut profiles[i], "")?;
            }
            state::delete_rule_profile(&mut db.settings, &profiles, id)?;
            db.profiles = profiles;
        }
        _ => return Err("不支持的方案操作".into()),
    }
    Ok(())
}

pub fn export(dir: &Path, db: &Store) -> Result<String, String> {
    let root = store::private_dir(dir)?;
    let doc = backup::export(
        db.settings.clone(),
        &db.profiles,
        &root,
        Platform::Android,
        rill::tracker::now_ms(),
    )?;
    let raw = doc.to_string();
    if raw.len() > 16 << 20 {
        return Err("备份超过 16 MiB".into());
    }
    Ok(raw)
}

pub fn restore(dir: &Path, db: &mut Store, body: &Value) -> Result<(), String> {
    let root = store::private_dir(dir)?;
    let restored = backup::validate_import(body, &db.settings, Platform::Android)?;
    let sets = backup::install_rule_sets(&root, body)?;
    let mut next = Store {
        revision: db.revision,
        settings: restored.settings,
        profiles: restored.profiles,
    };
    let result = store::validate(dir, &next)
        .map_err(|_| "备份配置校验未通过，已保留原配置".to_owned())
        .and_then(|()| store::save(dir, &mut next));
    match result {
        Ok(()) => *db = next,
        Err(_) => sets.rollback(),
    }
    result
}

pub fn change(dir: &Path, q: &Value, mut db: Store) -> Result<Value, String> {
    let root = store::private_dir(dir)?;
    let op = store::text(q, "op")?;
    let staging = tempfile::tempdir_in(&root).map_err(|_| "无法创建规则暂存目录")?;
    let mut files = Vec::new();
    if op.starts_with("set") {
        let name = store::text(q, "name")?.trim();
        if !rulesets::valid_name(name) || is_builtin_rule_set(name) {
            return Err("规则集名称无效或为内置名称".into());
        }
        let path = root.join("rulesets");
        fs::create_dir_all(&path).map_err(|_| "规则目录不可用")?;
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            return Err("规则目录无效".into());
        }
        let exists = path.join(format!("{name}.rrs")).is_file();
        if op == "setDelete" {
            if !exists {
                return Err("规则集不存在".into());
            }
            if state::rule_set_in_use(&db.settings, name) {
                return Err("规则集仍被方案引用".into());
            }
        } else {
            let temp = staging.path();
            let result = if op == "setRefresh" {
                let link = rulesets::source_url(&root, name)?.ok_or("没有远程来源")?;
                rulesets::fetch_and_save_from_url(temp, name, &link)?
            } else {
                if exists {
                    return Err("同名规则集已存在".into());
                }
                let input = store::text(q, "source")?.trim();
                if input.starts_with("https://") {
                    rulesets::fetch_and_save_from_url(temp, name, input)?
                } else if let Some(raw) = input.strip_prefix("base64:") {
                    rulesets::save_from_base64(temp, name, raw.trim())?
                } else if input.contains("://") {
                    return Err("只支持 HTTPS 规则来源".into());
                } else {
                    rulesets::save_from_source(temp, name, input)?
                }
            };
            if result["accepted"] == 0 || result["skipped"].as_u64().unwrap_or(0) > 0 {
                return Err("规则为空或包含不支持的条目，未替换原规则集".into());
            }
        }
        for ext in ["rrs", "meta.json"] {
            let file = format!("{name}.{ext}");
            files.push((
                path.join(&file),
                staging.path().join("rulesets").join(&file),
                staging.path().join(file),
            ));
        }
    } else {
        patch(&mut db, q)?;
    }
    // Downloads never hold the session lock. Recheck revision before publishing.
    let guard = SESSION.lock().map_err(|_| "会话不可用")?;
    if store::read(dir)?.revision != db.revision {
        return Err("配置已变化，请刷新后重试".into());
    }
    let mut installed = Vec::new();
    let mut commit = || -> Result<_, String> {
        for (dest, src, backup) in &files {
            if dest.exists() {
                fs::hard_link(dest, backup).map_err(|_| "无法保留旧规则")?;
            }
            if src.exists() {
                fs::rename(src, dest).map_err(|_| "无法保存规则")?;
            } else if dest.exists() {
                fs::remove_file(dest).map_err(|_| "无法删除规则")?;
            }
            installed.push((dest, backup));
        }
        store::validate(dir, &db)?;
        let plan = store::plan(dir, &db, tailscale::active_route(dir).as_ref())?;
        store::save(dir, &mut db)?;
        Ok(plan)
    };
    match commit() {
        Ok(plan) => {
            if let Some(session) = guard.as_ref() {
                session.live.pool.router().replace_plan(plan);
            }
            Ok(json!({}))
        }
        Err(err) => {
            for (dest, old) in installed.into_iter().rev() {
                if old.exists() {
                    fs::rename(old, dest).map_err(|_| "规则回滚失败")?;
                } else if dest.exists() {
                    fs::remove_file(dest).map_err(|_| "规则回滚失败")?;
                }
            }
            Err(err)
        }
    }
}
