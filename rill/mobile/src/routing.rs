//! Android adapter for shared rule sets and subscription policy selection.
use crate::{SESSION, store, tailscale};
use lumi_shared::{config, rulesets};
use rill::router::{BUILTIN_CN_DIRECT_PROFILE, is_builtin_rule_set};
use serde_json::{Value, json};
use std::{fs, path::Path};

fn selected(db: &Value) -> String {
    let mut settings = db["routing"].clone();
    settings["activeProfileId"] = db["active"].clone();
    config::active_rule_profile_id(
        &settings,
        db["profiles"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default(),
    )
}
pub fn resolved(db: &Value) -> Value {
    let mut v = db["routing"].clone();
    v["rules"] = config::rules_for_profile_id(&v, &selected(db));
    v
}
fn profiles(db: &Value) -> impl Iterator<Item = &Value> {
    db["routing"]["ruleProfiles"]
        .as_array()
        .into_iter()
        .flatten()
}
pub fn validate(dir: &Path, db: &Value) -> Result<(), String> {
    let r = &db["routing"];
    if let Some(items) = r.get("ruleProfiles") {
        config::validate_rule_profiles(items)?;
    }
    for binding in db["profiles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p.get("ruleProfileId"))
        .chain(r.get("defaultRuleProfile"))
    {
        if !binding
            .as_str()
            .is_some_and(|id| config::rule_profile_exists(r, id))
        {
            return Err("分流方案不存在或仍被引用".into());
        }
    }
    store::plan_with_tailscale(dir, db, None, false)?;
    Ok(())
}
pub fn snapshot(dir: &Path, db: &Value) -> Value {
    let mut v = resolved(db);
    let mut choices = vec![json!({"id":"global","name":"全局规则"})];
    choices.extend(
        rill::router::builtin_rule_profiles()
            .iter()
            .map(|p| json!({"id":p["id"],"name":p["name"],"builtin":true})),
    );
    choices.extend(profiles(db).map(|p| json!({"id":p["id"],"name":p["name"],"custom":true})));
    let sets = store::private_dir(dir)
        .map(|root| rulesets::list(&root))
        .unwrap_or_default();
    v["ruleSets"]=Value::Array(sets.iter().map(|s|json!({"name":s["name"],"builtin":s["builtin"],"remote":s["sourceUrl"].is_string(),"bytes":s["bytes"]})).collect());
    v["ruleProfiles"] = Value::Array(choices);
    v["activeRuleProfileId"] = json!(selected(db));
    v["binding"] = store::active(db)
        .ok()
        .and_then(|p| p.get("ruleProfileId"))
        .cloned()
        .unwrap_or_default();
    v["activeProfileId"] = db["active"].clone();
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
pub fn edit_rules(db: &mut Value, rules: &Value) -> Result<(), String> {
    let id = selected(db);
    if id == BUILTIN_CN_DIRECT_PROFILE {
        return Err("内置方案只读，请先复制".into());
    }
    rill::router::parse_rules_value(rules)?;
    if id == "global" {
        db["routing"]["rules"] = rules.clone();
    } else {
        let item = db["routing"]["ruleProfiles"]
            .as_array_mut()
            .and_then(|items| items.iter_mut().find(|p| p["id"] == id))
            .ok_or("方案不存在")?;
        item["rules"] = rules.clone();
    }
    Ok(())
}
fn patch(db: &mut Value, q: &Value) -> Result<(), String> {
    let id = store::text(q, "id")?;
    match store::text(q, "op")? {
        "planCreate" => {
            if !config::valid_rule_profile_id(id) || config::rule_profile_exists(&db["routing"], id)
            {
                return Err("方案 ID 重复或无效".into());
            }
            let rules = resolved(db)["rules"].clone();
            let items = &mut db["routing"]["ruleProfiles"];
            if items.is_null() {
                *items = json!([]);
            }
            items
                .as_array_mut()
                .ok_or("方案列表无效")?
                .push(json!({"id":id,"name":store::text(q,"name")?,"rules":rules}));
        }
        "planDefault" if !id.is_empty() => db["routing"]["defaultRuleProfile"] = json!(id),
        "planBind" => {
            if q["profile"] != db["active"] || store::active_is_tailscale(db) {
                return Err("请先选择代理订阅".into());
            }
            let i = store::index(db, &q["profile"])?;
            db["profiles"][i]["ruleProfileId"] = json!(id);
        }
        "planDelete" if config::valid_rule_profile_id(id) => {
            let items = db["routing"]["ruleProfiles"]
                .as_array_mut()
                .ok_or("方案不存在")?;
            let i = items
                .iter()
                .position(|p| p["id"] == id)
                .ok_or("方案不存在")?;
            items.remove(i);
        }
        _ => return Err("不支持的方案操作".into()),
    }
    Ok(())
}

// Store validated, compressed rule sets in the private backup, never in public snapshots.
// Remote URLs can contain credentials: restored sets are local copies.
pub fn export(dir: &Path, mut db: Value) -> Result<String, String> {
    let root = store::private_dir(dir)?;
    let mut sets = json!({});
    let mut total = 0;
    for item in rulesets::list(&root) {
        if item["builtin"] == true {
            continue;
        }
        let name = store::text(&item, "name")?;
        if !rulesets::valid_name(name) {
            return Err("规则集名称无效".into());
        }
        let data = fs::read(root.join("rulesets").join(format!("{name}.rrs")))
            .map_err(|_| "读取规则集失败")?;
        total += data.len();
        if total > 12 << 20 {
            return Err("规则集超过备份限制".into());
        }
        sets[name] = json!(rill::router::encode_base64(&data));
    }
    if total > 0 {
        db["rrsBackup"] = sets;
    }
    let raw = serde_json::to_string(&db).map_err(|_| "无法导出配置")?;
    if raw.len() > 16 << 20 {
        return Err("备份超过 16 MiB".into());
    }
    Ok(raw)
}

pub fn restore(dir: &Path, db: &mut Value) -> Result<(), String> {
    let root = store::private_dir(dir)?;
    let mut added = Vec::new();
    let result = (|| {
        if let Some(sets) = db.as_object_mut().ok_or("无效备份")?.remove("rrsBackup") {
            let sets = sets
                .as_object()
                .filter(|s| s.len() <= 512)
                .ok_or("规则集列表无效")?;
            let staging = tempfile::tempdir_in(&root).map_err(|_| "暂存失败")?;
            let path = root.join("rulesets");
            fs::create_dir_all(&path).map_err(|_| "规则目录不可用")?;
            if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                return Err("规则目录无效".into());
            }
            for (name, data) in sets {
                rulesets::save_from_base64(
                    staging.path(),
                    name,
                    data.as_str().ok_or("无效规则集")?,
                )?;
                let file = format!("{name}.rrs");
                let src = staging.path().join("rulesets").join(&file);
                let dst = path.join(file);
                if dst.exists() {
                    if fs::read(&dst).map_err(|_| "读取失败")?
                        != fs::read(&src).map_err(|_| "读取失败")?
                    {
                        return Err("同名规则集内容不同，已取消恢复".into());
                    }
                } else {
                    fs::hard_link(src, &dst).map_err(|_| "无法恢复规则集")?;
                    added.push(dst);
                }
            }
        }
        store::validate(dir, db).map_err(|_| "备份配置校验未通过，已保留原配置")?;
        store::save(dir, db)
    })();
    if result.is_err() {
        for path in added {
            let _ = fs::remove_file(path);
        }
    }
    result
}

pub fn change(dir: &Path, q: &Value, mut db: Value) -> Result<Value, String> {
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
            if std::iter::once(&db["routing"])
                .chain(profiles(&db))
                .any(|p| {
                    p["rules"].as_array().into_iter().flatten().any(|r| {
                        r["type"]
                            .as_str()
                            .is_some_and(|t| t.trim().eq_ignore_ascii_case("RULE-SET"))
                            && r["payload"] == name
                    })
                })
            {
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
    if store::read(dir)?["revision"] != db["revision"] {
        return Err("配置已变化，请刷新后重试".into());
    }
    let mut installed = Vec::new();
    let commit = || -> Result<_, String> {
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
        validate(dir, &db)?;
        let plan = store::plan_with_tailscale(
            dir,
            &db,
            tailscale::active_route().as_ref(),
            store::is_tailscale_only(&db),
        )?;
        store::save(dir, &mut db)?;
        Ok(plan)
    };
    match {
        let mut run = commit;
        run()
    } {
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
