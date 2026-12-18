#[path = "../../lumi/src/subscription.rs"]
mod subscription;
#[cfg(test)]
use base64::{Engine, engine::general_purpose::STANDARD};
use pico_args::Arguments;
#[cfg(test)]
use reqwest::Url;
use rill::builtin::{Outbound, Registry};
#[cfg(test)]
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
    time::Duration,
};
#[cfg(test)]
use subscription::allowed;
use subscription::{INVALID, LIMIT, bounded, nodes};
use tempfile::NamedTempFile;

const FILE: &str = "rill-mobile-node.json";
const SAVE: &str = "Rill: cannot save mobile node";

pub fn preview(input: &str) -> Result<String, String> {
    subscription::preview(input).map(|value| value.to_string())
}

pub fn select(dir: &Path, payload: &str, name: &str) -> Result<(), String> {
    // The UI is not a trust boundary. Revalidate the whole list without fetching.
    let (_, selected) = nodes(payload)?
        .into_iter()
        .find(|(node, _)| node.name == name)
        .ok_or(INVALID)?;
    let data = selected.to_string();
    if data.len() > LIMIT {
        return Err(INVALID.into());
    }
    // Same-directory, owner-only temporary file; never open the Go store.
    let mut temp = NamedTempFile::new_in(dir).map_err(|_| SAVE)?;
    temp.write_all(data.as_bytes()).map_err(|_| SAVE)?;
    temp.as_file().sync_all().map_err(|_| SAVE)?;
    temp.persist(dir.join(FILE)).map_err(|_| SAVE)?;
    Ok(())
}

pub fn load(dir: &Path) -> Result<(String, Outbound), String> {
    tokio::runtime::Handle::try_current().map_err(|_| "Rill: missing Tokio runtime")?;
    let path = dir.join(FILE);
    if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
        return Err(INVALID.into());
    }
    let raw = bounded(File::open(path).map_err(|_| INVALID)?)?;
    let [(node, _)]: [_; 1] = nodes(&raw)?.try_into().map_err(|_| INVALID)?;
    let mut args = node.args.into_iter();
    let mode = args.next().ok_or(INVALID)?;
    if !matches!(mode.as_str(), "vless" | "hy2") {
        return Err(INVALID.into());
    }
    let outbound = Registry::builtins()
        .build_with_credentials(
            &mode,
            Duration::from_secs(10),
            Arguments::from_vec(args.map(Into::into).collect()),
            node.env.into_iter().collect(),
        )
        .map_err(|_| INVALID)?;
    Ok((node.name, outbound))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!fs::read_to_string(&stored).unwrap().contains("a.example"));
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
