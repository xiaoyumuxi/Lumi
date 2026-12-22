//! Platform-independent persistence and live routing configuration.
use rill::router::{RoutingMode, RulePlan, compile_routing_value, protocol_routing};
use serde_json::{Value, json};
use std::{io::Write, path::Path};

/// Keep existing desktop and mobile file layouts while using the same durable
/// replacement operation. Never truncate the last known good configuration.
pub fn save_json(path: &Path, value: &Value, limit: usize) -> Result<(), String> {
    let data = serde_json::to_vec(value).map_err(|_| "invalid configuration")?;
    if data.len() > limit {
        return Err("configuration too large".into());
    }
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().ok_or("invalid directory")?)
        .map_err(|_| "cannot create temporary file")?;
    temp.write_all(&data).map_err(|_| "write failed")?;
    temp.as_file().sync_all().map_err(|_| "sync failed")?;
    temp.persist(path)
        .map_err(|_| "atomic replacement failed")?;
    Ok(())
}

/// Patch one protocol; never overwrite another setting from a stale UI snapshot.
pub fn set_protocol(settings: &mut Value, change: &Value) -> Result<(), String> {
    let name = change["protocol"].as_str().ok_or("missing protocol")?;
    let enabled = change["enabled"].as_bool().ok_or("expected boolean")?;
    if !rill::router::ROUTABLE_PROTOCOLS.contains(&name) {
        return Err("unsupported routing protocol".into());
    }
    let mut switches = protocol_routing(settings)?;
    if enabled {
        switches.remove(name);
    } else {
        switches.insert(name.to_owned(), false);
    }
    settings["protocolRouting"] = json!(switches);
    Ok(())
}

/// One validated patch format for desktop HTTP and Android JNI. Callers
/// prepare a candidate before committing it to storage and publishing it.
pub fn patch_routing(settings: &mut Value, patch: &Value) -> Result<(), String> {
    let mut candidate = settings.clone();
    if let Some(mode) = patch.get("mode").filter(|v| !v.is_null()) {
        candidate["mode"] =
            json!(RoutingMode::parse(mode.as_str().ok_or("invalid mode")?)?.as_str());
    }
    if let Some(rules) = patch.get("rules") {
        rill::router::parse_rules_value(rules)?;
        candidate["rules"] = rules.clone();
    }
    if let Some(change) = patch.get("protocolRouting") {
        set_protocol(&mut candidate, change)?;
    }
    *settings = candidate;
    Ok(())
}

pub fn compile(document: &Value) -> Result<RulePlan, String> {
    compile_routing_value(document, RoutingMode::Global, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persist_and_reload_switches() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("settings.json");
        let mut v = json!({"mode":"rule","rules":[]});
        for protocol in ["WireGuard", "VMess"] {
            set_protocol(&mut v, &json!({"protocol":protocol,"enabled":false})).unwrap();
        }
        set_protocol(&mut v, &json!({"protocol":"VMess","enabled":true})).unwrap();
        save_json(&file, &v, 4096).unwrap();
        assert!(save_json(&file, &json!({}), 1).is_err());
        let loaded: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert_eq!(loaded["protocolRouting"], json!({"WireGuard":false}));
        assert!(compile(&loaded).is_ok());
        assert!(set_protocol(&mut v, &json!({"protocol":"unknown","enabled":false})).is_err());
    }
}
