use crate::config::{self, Node};
use base64::{Engine, engine::general_purpose::STANDARD};
use pico_args::Arguments;
use reqwest::{Url, blocking::Client, redirect::Policy};
use rill::builtin::{Outbound, Registry};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    time::Duration,
};
use tempfile::NamedTempFile;

const LIMIT: usize = 1 << 20;
const FILE: &str = "rill-mobile-node.json";
const INVALID: &str = "Rill: invalid or unsupported mobile profile";
const FETCH: &str = "Rill: cannot download HTTPS subscription";
const SAVE: &str = "Rill: cannot save mobile node";

fn allowed(url: &Url) -> bool {
    url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}

fn bounded(reader: impl Read) -> Result<String, String> {
    let mut text = String::new();
    reader
        .take((LIMIT + 1) as u64)
        .read_to_string(&mut text)
        .map_err(|_| INVALID)?;
    if text.len() > LIMIT {
        return Err(INVALID.into());
    }
    Ok(text)
}

// Called on SetupActivity's blocking import worker, never on the VPN runtime.
fn download(link: &str) -> Result<String, String> {
    let url = Url::parse(link).map_err(|_| FETCH)?;
    if !allowed(&url) {
        return Err(FETCH.into());
    }
    let response = Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .no_proxy()
        .referer(false)
        .timeout(Duration::from_secs(15))
        .redirect(Policy::custom(|attempt| {
            if attempt.previous().len() > 5 || !allowed(attempt.url()) {
                attempt.error(FETCH)
            } else {
                attempt.follow()
            }
        }))
        .build()
        .and_then(|client| client.get(url).send())
        .map_err(|_| FETCH)?;
    if !response.status().is_success()
        || response.content_length().is_some_and(|n| n > LIMIT as u64)
    {
        return Err(FETCH.into());
    }
    bounded(response)
}

fn nodes(payload: &str) -> Result<Vec<(Node, Value)>, String> {
    if payload.len() > LIMIT {
        return Err(INVALID.into());
    }
    config::subscription(payload.trim().trim_start_matches('\u{feff}'))
}

pub fn preview(input: &str) -> Result<String, String> {
    if input.len() > LIMIT {
        return Err(INVALID.into());
    }
    let text = input.trim();
    let mut payload = if text
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        download(text)?
    } else {
        text.to_owned()
    };
    // Accept a single base64 envelope around the same strict configuration.
    if !payload.contains(':') {
        let compact: Vec<_> = payload
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        payload = String::from_utf8(STANDARD.decode(compact).map_err(|_| INVALID)?)
            .map_err(|_| INVALID)?;
    }
    let names: Vec<_> = nodes(&payload)?.into_iter().map(|(n, _)| n.name).collect();
    Ok(json!({"names": names, "payload": payload}).to_string())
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
        for raw in [
            CLASH.replace("name: B", "name: A"),
            CLASH.replace("type: hy2", "type: direct"),
            CLASH.replace("network: ws", "network: grpc"),
            CLASH.replace("tls: true", "tls: false"),
            CLASH.replace("tls: true", "tls: true\n    skip-cert-verify: true"),
            format!("{CLASH}\nrules: []"),
        ] {
            assert!(preview(&raw).is_err());
            assert!(select(dir.path(), &raw, "A").is_err());
        }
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
