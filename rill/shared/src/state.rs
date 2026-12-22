//! One settings/profiles model for the desktop daemon and Android.
//!
//! Every function edits candidate values in memory. The caller persists them,
//! then applies the result to its worker, VPN session and Tailscale helper, so
//! a rejected change never leaves a half-written state behind.
use crate::{
    config::{self, NodeSummary},
    subscription::{self, UserInfo},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fmt,
    hash::{DefaultHasher, Hash, Hasher},
    sync::{Arc, Mutex},
};

pub const TAILSCALE_NODE: &str = "TAILSCALE";

/// The kind lets HTTP pick a status code; JNI only shows the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid(String),
    Missing(String),
    Conflict(String),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::Invalid(s) | Self::Missing(s) | Self::Conflict(s)) = self;
        f.write_str(s)
    }
}
impl From<String> for Error {
    fn from(s: String) -> Self {
        Self::Invalid(s)
    }
}
impl From<&str> for Error {
    fn from(s: &str) -> Self {
        Self::Invalid(s.into())
    }
}
impl From<Error> for String {
    fn from(e: Error) -> Self {
        e.to_string()
    }
}

/// What a profile change means for the embedded Tailscale helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Helper {
    Keep,
    Start,
    Stop,
}
impl Helper {
    /// Choosing the Tailscale card starts the helper, leaving it stops it.
    pub fn after(was_tailscale: bool, is_tailscale: bool) -> Self {
        match (was_tailscale, is_tailscale) {
            (_, true) => Self::Start,
            (true, false) => Self::Stop,
            _ => Self::Keep,
        }
    }
}

pub fn position(profiles: &[Value], id: &str) -> Option<usize> {
    profiles.iter().position(|p| p["id"] == id)
}

pub fn active<'a>(settings: &Value, profiles: &'a [Value]) -> Option<&'a Value> {
    let id = settings["activeProfileId"]
        .as_str()
        .filter(|s| !s.is_empty())?;
    profiles.iter().find(|p| p["id"] == id)
}

pub fn valid_name(name: &str) -> bool {
    name.len() <= 128 && !name.trim().is_empty() && !name.chars().any(char::is_control)
}

/// Profile format label for a raw document.
pub fn format_of(raw: &str) -> &'static str {
    if serde_json::from_str::<Value>(raw).is_ok_and(|v| v["outbounds"].is_array()) {
        "sing-box"
    } else {
        "Clash"
    }
}

pub fn set_optional(target: &mut Value, key: &str, value: Option<u64>) {
    match value {
        Some(n) => target[key] = json!(n),
        None => {
            if let Some(map) = target.as_object_mut() {
                map.remove(key);
            }
        }
    }
}

/// Parsed nodes of a profile. Status polling asks for these every second, and
/// a subscription can hold thousands of nodes, so remember recent documents.
pub fn nodes(profile: &Value) -> Result<Arc<Vec<NodeSummary>>, String> {
    static CACHE: Mutex<Option<HashMap<u64, Arc<Vec<NodeSummary>>>>> = Mutex::new(None);
    let mut hasher = DefaultHasher::new();
    (profile["format"].as_str(), profile["rawConfig"].as_str()).hash(&mut hasher);
    let key = hasher.finish();
    let lock = || CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(found) = lock().as_ref().and_then(|cache| cache.get(&key)) {
        return Ok(found.clone());
    }
    let parsed = Arc::new(config::list_nodes(profile)?);
    let mut guard = lock();
    let cache = guard.get_or_insert_default();
    if cache.len() >= 64 {
        cache.clear();
    }
    cache.insert(key, parsed.clone());
    Ok(parsed)
}

/// Protocol of the node a profile currently uses, as routing switches name it.
pub fn selected_protocol(settings: &Value, profiles: &[Value]) -> &'static str {
    let Some(profile) = active(settings, profiles) else {
        return "";
    };
    if config::is_tailscale_profile(profile) {
        return "Tailscale";
    }
    nodes(profile)
        .ok()
        .and_then(|list| {
            list.iter()
                .find(|n| profile["selectedNode"] == n.name.as_str())
                .map(|n| n.protocol)
        })
        .unwrap_or("")
}

/// An already validated subscription and the node chosen from it.
pub struct Source<'a> {
    pub payload: &'a str,
    pub node: &'a str,
    /// Display name; the node name is used when absent.
    pub name: Option<&'a str>,
    pub url: Option<&'a str>,
    pub stats: Value,
    pub usage: UserInfo,
    pub skipped: u64,
}

fn apply_usage(profile: &mut Value, usage: &UserInfo) {
    set_optional(profile, "used", usage.used);
    set_optional(profile, "total", usage.total);
    set_optional(profile, "expire", usage.expire);
}

/// Build a stored profile. Never fetches: the user has already seen a preview.
pub fn subscription_profile(profiles: &[Value], src: Source, now: u64) -> Result<Value, Error> {
    let nodes = subscription::nodes(src.payload)?;
    if !nodes.iter().any(|(node, _)| node.name == src.node) {
        return Err(subscription::INVALID.into());
    }
    let name = match src.name.filter(|s| !s.is_empty()) {
        None => src.node,
        Some(name) if valid_name(name) => name,
        Some(_) => return Err("invalid profileName".into()),
    };
    let raw = src.payload.trim().trim_start_matches('\u{feff}');
    // Two imports within one millisecond must not collide.
    let id = (now..)
        .map(|stamp| format!("subscription-{stamp}"))
        .find(|id| position(profiles, id).is_none())
        .ok_or("invalid timestamp")?;
    let mut p = json!({
        "id": id, "kind": "local", "name": name, "selectedNode": src.node,
        "updated": now, "format": format_of(raw), "injectTailscale": false,
        "nodes": nodes.len(), "rawConfig": raw, "sourceStats": src.stats,
        "skipped": src.skipped,
    });
    if let Some(url) = src.url.filter(|s| !s.is_empty()) {
        if !reqwest::Url::parse(url).is_ok_and(|u| subscription::allowed(&u)) {
            return Err("invalid url".into());
        }
        p["kind"] = json!("remote");
        p["url"] = json!(url);
    }
    apply_usage(&mut p, &src.usage);
    Ok(p)
}

/// Downloaded replacement for an existing profile.
pub struct Update<'a> {
    pub payload: &'a str,
    pub names: &'a [String],
    pub stats: Value,
    pub usage: UserInfo,
    pub skipped: u64,
}

/// Merge a refresh. The active profile keeps its node or the update is
/// refused; an inactive one falls back to the first node.
pub fn refreshed(profile: &Value, active: bool, up: Update, now: u64) -> Result<Value, Error> {
    let first = up.names.first().ok_or(subscription::INVALID)?;
    let mut next = profile.clone();
    if let Some(name) = profile["selectedNode"].as_str()
        && !up.names.iter().any(|n| n == name)
    {
        if active {
            return Err(Error::Conflict(
                "当前所选节点已不在新订阅中，已保留原配置；请先切换节点再更新".into(),
            ));
        }
        next["selectedNode"] = json!(first);
    }
    next["sourceStats"] = up.stats;
    next["rawConfig"] = json!(up.payload);
    next["format"] = json!(format_of(up.payload));
    next["nodes"] = json!(up.names.len());
    next["skipped"] = json!(up.skipped);
    next["updated"] = json!(now);
    apply_usage(&mut next, &up.usage);
    Ok(next)
}

/// Select a node of the active profile. A backup equal to the new primary
/// cannot take over, so automatic switching is turned off with it.
pub fn select_node(settings: &mut Value, profiles: &mut [Value], name: &str) -> Result<(), Error> {
    let index = active(settings, profiles)
        .and_then(|p| p["id"].as_str())
        .and_then(|id| position(profiles, id))
        .ok_or("no active profile")?;
    let profile = &mut profiles[index];
    let known = if config::is_tailscale_profile(profile) {
        name == TAILSCALE_NODE
    } else {
        nodes(profile)?.iter().any(|n| n.name == name)
    };
    if !known {
        return Err("unknown node".into());
    }
    profile["selectedNode"] = json!(name);
    if settings["backupNode"] == name {
        settings["autoSwitch"] = json!(false);
        settings["backupNode"] = json!("");
    }
    Ok(())
}

/// Failover permissions belong to the profile they were granted for.
fn revoke_failover(settings: &mut Value) {
    settings["autoSwitch"] = json!(false);
    settings["directFallback"] = json!(false);
    settings["backupNode"] = json!("");
}

/// Finish a settings change that may switch profiles. Returns whether it did.
pub fn settle_switch(previous: &Value, next: &mut Value) -> Result<bool, Error> {
    if next["activeProfileId"] == previous["activeProfileId"] {
        return Ok(false);
    }
    // Never rebind a trusted destination to a different subscription by name.
    if rill::exit_route::parse_routes(&next["exitRoute"])?
        .iter()
        .any(|r| r.node.is_some())
    {
        return Err("Remove node routes before switching profile".into());
    }
    revoke_failover(next);
    Ok(true)
}

pub fn activate(settings: &mut Value, profiles: &[Value], id: &str) -> Result<Helper, Error> {
    let target = position(profiles, id).ok_or(Error::Missing("profile not found".into()))?;
    let was = config::active_is_tailscale(settings, profiles);
    let mut next = settings.clone();
    next["activeProfileId"] = json!(id);
    settle_switch(settings, &mut next)?;
    *settings = next;
    Ok(Helper::after(
        was,
        config::is_tailscale_profile(&profiles[target]),
    ))
}

/// Delete a profile. Removing the active one leaves nothing selected and
/// drops the routes and permissions that referred to its nodes.
pub fn remove(settings: &mut Value, profiles: &mut Vec<Value>, id: &str) -> Result<Helper, Error> {
    let index = position(profiles, id).ok_or(Error::Missing("profile not found".into()))?;
    let removed = profiles.remove(index);
    if settings["activeProfileId"] != id {
        return Ok(Helper::Keep);
    }
    settings["activeProfileId"] = json!("");
    settings["exitRoute"] = Value::Null;
    revoke_failover(settings);
    Ok(Helper::after(config::is_tailscale_profile(&removed), false))
}

/// The single built-in Tailscale card: returns its id and whether it is new.
pub fn ensure_tailscale(profiles: &mut Vec<Value>, now: u64) -> (String, bool) {
    if let Some(id) = profiles
        .iter()
        .find(|p| config::is_tailscale_profile(p))
        .and_then(|p| p["id"].as_str())
    {
        return (id.to_owned(), false);
    }
    let id = if position(profiles, "tailscale").is_some() {
        format!("tailscale-{now}")
    } else {
        "tailscale".to_owned()
    };
    profiles.push(json!({
        "id": id, "kind": "tailscale", "name": "Tailscale",
        "format": config::TAILSCALE_PROFILE_FORMAT, "nodes": 1, "rawConfig": "",
        "selectedNode": TAILSCALE_NODE, "updated": now,
    }));
    (id, true)
}

fn rule_profiles(settings: &Value) -> Vec<Value> {
    settings["ruleProfiles"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// Create or replace a custom rule profile.
pub fn save_rule_profile(
    settings: &mut Value,
    id: &str,
    name: &str,
    description: &str,
    rules: &Value,
) -> Result<(), Error> {
    if !config::valid_rule_profile_id(id) {
        return Err("规则方案 ID 仅支持英文、数字、- 和 _，且不可与内置冲突".into());
    }
    let mut list = rule_profiles(settings);
    let entry = json!({"id": id, "name": name, "description": description, "rules": rules});
    match list.iter_mut().find(|item| item["id"] == id) {
        Some(existing) => *existing = entry,
        None => list.push(entry),
    }
    let list = Value::Array(list);
    config::validate_rule_profiles(&list)?;
    settings["ruleProfiles"] = list;
    Ok(())
}

/// Default for subscriptions without a binding. Empty or `global` resets it.
pub fn set_default_rule_profile(settings: &mut Value, id: &str) -> Result<(), Error> {
    if !config::rule_profile_exists(settings, id) {
        return Err(format!("unknown rule profile: {id}").into());
    }
    set_binding(settings, "defaultRuleProfile", id, id == "global");
    Ok(())
}

/// Bind one subscription to a rule profile. Empty follows the default again.
pub fn bind_rule_profile(settings: &Value, profile: &mut Value, id: &str) -> Result<(), Error> {
    if !config::rule_profile_exists(settings, id) {
        return Err(format!("unknown rule profile: {id}").into());
    }
    set_binding(profile, "ruleProfileId", id, false);
    Ok(())
}

fn set_binding(target: &mut Value, key: &str, id: &str, reset: bool) {
    if !id.is_empty() && !reset {
        target[key] = json!(id);
    } else if let Some(map) = target.as_object_mut() {
        map.remove(key);
    }
}

/// Delete a custom rule profile unless a subscription still uses it.
pub fn delete_rule_profile(
    settings: &mut Value,
    profiles: &[Value],
    id: &str,
) -> Result<(), Error> {
    if !config::valid_rule_profile_id(id) {
        return Err("内置或全局规则方案不可删除".into());
    }
    if profiles.iter().any(|p| p["ruleProfileId"] == id) {
        return Err(Error::Conflict(
            "有订阅正在使用该规则方案，请先切换订阅的规则方案".into(),
        ));
    }
    let mut list = rule_profiles(settings);
    let before = list.len();
    list.retain(|item| item["id"] != id);
    if list.len() == before {
        return Err(Error::Missing("rule profile not found".into()));
    }
    settings["ruleProfiles"] = Value::Array(list);
    if settings["defaultRuleProfile"] == id {
        set_binding(settings, "defaultRuleProfile", "", true);
    }
    Ok(())
}

/// Whether any rule list, active or not, refers to this rule set.
pub fn rule_set_in_use(settings: &Value, name: &str) -> bool {
    let uses = |rules: &Value| {
        rules.as_array().into_iter().flatten().any(|rule| {
            rule["type"]
                .as_str()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("RULE-SET"))
                && rule["payload"] == name
        })
    };
    uses(&settings["rules"])
        || settings["ruleProfiles"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|p| uses(&p["rules"]))
}

/// Built-in, global and custom rule profiles with their current users.
pub fn rule_profiles_summary(settings: &Value, profiles: &[Value]) -> Vec<Value> {
    let default_id = settings["defaultRuleProfile"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("global");
    let annotate = |mut entry: Value| {
        let id = entry["id"].as_str().unwrap_or("").to_owned();
        let used: Vec<_> = profiles
            .iter()
            .filter(|p| match p["ruleProfileId"].as_str().unwrap_or("") {
                "" => id == default_id,
                bound => bound == id,
            })
            .map(|p| json!({"id": p["id"], "name": p["name"]}))
            .collect();
        entry["isDefault"] = json!(default_id == id);
        entry["usedBy"] = json!(used);
        entry
    };
    let global_rules = match settings.get("rules") {
        Some(v) if v.is_array() => v.clone(),
        _ => json!([]),
    };
    let global = json!({
        "id": "global", "name": "全局自定义规则", "builtin": false, "editable": true,
        "deletable": false, "description": "默认全局分流规则列表", "rules": global_rules,
    });
    let custom = rule_profiles(settings).into_iter().map(|mut entry| {
        entry["builtin"] = json!(false);
        entry["editable"] = json!(true);
        entry["deletable"] = json!(true);
        entry
    });
    rill::router::builtin_rule_profiles()
        .into_iter()
        .chain([global])
        .chain(custom)
        .map(annotate)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &str = "proxies:
  - {name: A, type: hy2, server: a.invalid, port: 443, password: test}
  - {name: B, type: ss, server: b.invalid, port: 443, cipher: aes-256-gcm, password: test}";

    fn source(node: &str) -> Source<'_> {
        Source {
            payload: RAW,
            node,
            name: None,
            url: None,
            stats: json!({}),
            usage: UserInfo::default(),
            skipped: 0,
        }
    }

    fn state() -> (Value, Vec<Value>) {
        let mut profiles = Vec::new();
        for node in ["A", "B"] {
            let p = subscription_profile(&profiles, source(node), 7).unwrap();
            profiles.push(p);
        }
        (
            json!({"activeProfileId": "subscription-7", "mode": "rule"}),
            profiles,
        )
    }

    #[test]
    fn imports_get_distinct_ids_and_safe_urls() {
        let (settings, profiles) = state();
        assert_eq!(profiles[1]["id"], "subscription-8");
        assert_eq!(profiles[0]["name"], "A");
        assert_eq!(selected_protocol(&settings, &profiles), "Hysteria2");
        for bad in ["http://a.invalid/", "https://u:p@a.invalid/", "nope"] {
            let mut src = source("A");
            src.url = Some(bad);
            assert!(subscription_profile(&[], src, 1).is_err(), "{bad}");
        }
        assert!(subscription_profile(&[], source("missing"), 1).is_err());
    }

    #[test]
    fn protocol_labels_match_the_live_pool() {
        let (_, profiles) = state();
        let parsed = subscription::nodes(RAW).unwrap();
        for (summary, (node, _)) in nodes(&profiles[0]).unwrap().iter().zip(parsed) {
            assert_eq!(summary.protocol, rill::pool::protocol_info(&node.args).0);
            assert!(rill::router::ROUTABLE_PROTOCOLS.contains(&summary.protocol));
        }
    }

    #[test]
    fn switching_revokes_failover_and_protects_node_routes() {
        let (mut settings, mut profiles) = state();
        settings["autoSwitch"] = json!(true);
        settings["backupNode"] = json!("B");
        // Same profile: permissions stay.
        assert_eq!(
            activate(&mut settings, &profiles, "subscription-7").unwrap(),
            Helper::Keep
        );
        assert_eq!(settings["autoSwitch"], true);
        select_node(&mut settings, &mut profiles, "B").unwrap();
        assert_eq!(settings["autoSwitch"], false);
        assert_eq!(profiles[0]["selectedNode"], "B");
        assert!(select_node(&mut settings, &mut profiles, "C").is_err());

        settings["directFallback"] = json!(true);
        activate(&mut settings, &profiles, "subscription-8").unwrap();
        assert_eq!(settings["directFallback"], false);
        assert!(matches!(
            activate(&mut settings, &profiles, "gone"),
            Err(Error::Missing(_))
        ));
        assert_eq!(settings["activeProfileId"], "subscription-8");
    }

    #[test]
    fn tailscale_card_is_unique_and_drives_the_helper() {
        let (mut settings, mut profiles) = state();
        let (id, created) = ensure_tailscale(&mut profiles, 1);
        assert!(created);
        assert_eq!(ensure_tailscale(&mut profiles, 2), (id.clone(), false));
        assert_eq!(
            activate(&mut settings, &profiles, &id).unwrap(),
            Helper::Start
        );
        assert_eq!(
            activate(&mut settings, &profiles, "subscription-7").unwrap(),
            Helper::Stop
        );
        activate(&mut settings, &profiles, &id).unwrap();
        assert_eq!(
            remove(&mut settings, &mut profiles, &id).unwrap(),
            Helper::Stop
        );
        assert_eq!(settings["activeProfileId"], "");
        assert_eq!(profiles.len(), 2);
        assert_eq!(
            remove(&mut settings, &mut profiles, "subscription-8").unwrap(),
            Helper::Keep
        );
    }

    #[test]
    fn refresh_keeps_the_active_node_and_user_preferences() {
        let (_, mut profiles) = state();
        profiles[0]["ruleProfileId"] = json!("office");
        profiles[0]["used"] = json!(5);
        let names = ["C".to_owned()];
        let update = || Update {
            payload: RAW,
            names: &names,
            stats: json!({}),
            usage: UserInfo::default(),
            skipped: 1,
        };
        assert!(refreshed(&profiles[0], true, update(), 9).is_err());
        let next = refreshed(&profiles[0], false, update(), 9).unwrap();
        assert_eq!(next["selectedNode"], "C");
        assert_eq!(next["ruleProfileId"], "office");
        assert_eq!(next["name"], profiles[0]["name"]);
        assert_eq!(next["updated"], 9);
        assert!(next.get("used").is_none());
    }

    #[test]
    fn rule_profiles_cannot_be_deleted_while_bound() {
        let (mut settings, mut profiles) = state();
        let rules = json!([{"type":"RULE-SET","payload":"work","target":"DIRECT"}]);
        save_rule_profile(&mut settings, "office", "工作", "", &rules).unwrap();
        assert!(save_rule_profile(&mut settings, "global", "x", "", &rules).is_err());
        assert!(rule_set_in_use(&settings, "work"));
        assert!(!rule_set_in_use(&settings, "other"));
        bind_rule_profile(&settings, &mut profiles[0], "office").unwrap();
        assert!(bind_rule_profile(&settings, &mut profiles[0], "gone").is_err());
        assert!(matches!(
            delete_rule_profile(&mut settings, &profiles, "office"),
            Err(Error::Conflict(_))
        ));
        bind_rule_profile(&settings, &mut profiles[0], "").unwrap();
        assert!(profiles[0].get("ruleProfileId").is_none());
        set_default_rule_profile(&mut settings, "office").unwrap();
        delete_rule_profile(&mut settings, &profiles, "office").unwrap();
        assert!(settings.get("defaultRuleProfile").is_none());
        assert!(matches!(
            delete_rule_profile(&mut settings, &profiles, "office"),
            Err(Error::Missing(_))
        ));
    }
}
