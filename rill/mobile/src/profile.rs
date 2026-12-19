#[path = "../../lumi/src/subscription.rs"]
pub(crate) mod subscription;
use super::store;
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use std::path::Path;

pub fn report(input: &str) -> Result<Value, String> {
    let mut report = subscription::preview(input)?;
    // The shared parser accepts names (e.g. containing '/') that the live
    // selector rejects. Keep the preview and the saved list identical.
    let names = report["names"].as_array().ok_or(subscription::INVALID)?;
    let keep = |name: &Value| name.as_str().is_some_and(rill::pool::valid_node_name);
    if names.iter().all(keep) {
        return Ok(report);
    }
    let mut payload: Value = serde_json::from_str(store::text(&report, "payload")?)
        .map_err(|_| subscription::INVALID)?;
    let (list, key) = if payload["outbounds"].is_array() {
        ("outbounds", "tag")
    } else {
        ("proxies", "name")
    };
    payload[list]
        .as_array_mut()
        .ok_or(subscription::INVALID)?
        .retain(|item| keep(&item[key]));
    let skipped = names.iter().filter(|n| !keep(n)).count();
    if skipped == names.len() {
        return Err(subscription::INVALID.into());
    }
    report["names"].as_array_mut().unwrap().retain(keep);
    report["skipped"]
        .as_array_mut()
        .ok_or(subscription::INVALID)?
        .extend((0..skipped).map(|_| serde_json::json!({"reason":"节点名不适用于移动选择器"})));
    report["payload"] = Value::String(payload.to_string());
    Ok(report)
}

pub fn preview(input: &str) -> Result<String, String> {
    report(input).map(|v| v.to_string())
}

pub fn import(dir: &Path, preview: &str, name: &str) -> Result<(), String> {
    let report: Value = serde_json::from_str(preview).map_err(|_| subscription::INVALID)?;
    let mut db = store::read(dir)?;
    store::insert(&mut db, &report, name, None)?;
    store::save(dir, &mut db)
}

#[cfg(test)]
mod test_support {
    use super::*;
    pub const FILE: &str = "rill-mobile-v2.json";
    pub fn select(dir: &Path, payload: &str, name: &str) -> Result<(), String> {
        import(dir, &json!({"payload":payload}).to_string(), name)
    }
    pub fn load(dir: &Path) -> Result<(String, ()), String> {
        Ok((store::pool(&store::read(dir)?, None)?.active_name(), ()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use reqwest::Url;
    use std::fs;
    use subscription::{LIMIT, allowed, bounded};
    use test_support::*;

    const CLASH: &str = "proxies:
  - {name: A, type: hy2, server: a.example, port: 443, password: synthetic-auth}
  - name: B
    type: vless
    server: b.example
    port: 443
    uuid: 11111111-2222-4333-8444-555555555555
    tls: true
    network: ws
    ws-opts: {path: '/private', headers: {Host: b.example}}";

    #[tokio::test]
    async fn selection_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let legacy = dir.join("profiles.json");
        fs::write(&legacy, "legacy").unwrap();
        let result: Value = serde_json::from_str(&preview(CLASH).unwrap()).unwrap();
        assert_eq!(result["names"], json!(["A", "B"]));
        let payload = result["payload"].as_str().unwrap();
        select(dir, payload, "B").unwrap();
        let stored = dir.join(FILE);
        assert!(fs::read_to_string(&stored).unwrap().contains("a.example"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(stored).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
        assert!(select(dir, payload, "missing").is_err());
        assert_eq!(load(dir).unwrap().0, "B");
        select(dir, payload, "A").unwrap();
        assert_eq!(load(dir).unwrap().0, "A");
        assert_eq!(fs::read_to_string(legacy).unwrap(), "legacy");
        fs::write(dir.join(FILE), CLASH).unwrap();
        assert!(load(dir).is_err());
    }

    #[test]
    fn rejects_ambiguous_or_unsupported_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let dup = CLASH.replace("name: B", "name: A");
        let dup_preview: Value = serde_json::from_str(&preview(&dup).unwrap()).unwrap();
        assert_eq!(dup_preview["names"], json!(["A"]));
        assert_eq!(dup_preview["skipped"].as_array().unwrap().len(), 1);
        assert!(select(dir.path(), &dup, "A").is_err());

        for (raw, kept, dropped) in [
            (CLASH.replace("type: hy2", "type: direct"), "B", "A"),
            (CLASH.replace("network: ws", "network: grpc"), "A", "B"),
            (CLASH.replace("tls: true", "tls: false"), "A", "B"),
        ] {
            let result: Value = serde_json::from_str(&preview(&raw).unwrap()).unwrap();
            assert_eq!(result["names"], json!([kept]));
            assert_eq!(result["skipped"].as_array().unwrap().len(), 1);
            assert!(select(dir.path(), &raw, dropped).is_err());
        }

        let insecure = CLASH.replace("tls: true", "tls: true\n    skip-cert-verify: true");
        let insecure_preview: Value = serde_json::from_str(&preview(&insecure).unwrap()).unwrap();
        assert_eq!(insecure_preview["names"], json!(["A", "B"]));
        assert!(!insecure_preview["warnings"].as_array().unwrap().is_empty());

        let with_rules = format!("{CLASH}\nrules: []");
        assert!(preview(&with_rules).is_ok());
        assert!(select(dir.path(), &with_rules, "A").is_err());
        assert!(!dir.path().join(FILE).exists());
    }

    #[tokio::test]
    async fn sing_box_requires_one_unambiguous_outbound() {
        let dir = tempfile::tempdir().unwrap();
        let raw = r#"{"outbounds":[{"tag":"TLS","type":"vless","server":"edge.example",
            "server_port":443,"uuid":"11111111-2222-4333-8444-555555555555",
            "tls":{"enabled":true}}]}"#;
        select(dir.path(), raw, "TLS").unwrap();
        assert_eq!(load(dir.path()).unwrap().0, "TLS");
        assert!(preview(&raw.replace("\"tag\":", "\"tag\":\"X\",\"tag\":")).is_err());
        let direct = r#"{"outbounds":[{"tag":"X","type":"direct"}]}"#;
        fs::write(dir.path().join(FILE), direct).unwrap();
        assert!(load(dir.path()).is_err());
    }

    #[test]
    fn subscription_limits() {
        assert!(!allowed(&Url::parse("http://example.org").unwrap()));
        assert!(!allowed(&Url::parse("https://user@example.org").unwrap()));
        assert!(bounded(&vec![b'x'; LIMIT][..]).is_ok());
        assert!(bounded(&vec![b'x'; LIMIT + 1][..]).is_err());
        assert_eq!(preview(&STANDARD.encode(CLASH)), preview(CLASH));
    }
}
