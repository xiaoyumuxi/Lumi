use crate::config::{self, Node};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{Url, blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use std::{io::Read, time::Duration};
pub const LIMIT: usize = 1 << 20;
pub const INVALID: &str = "无法识别这份配置，请检查内容是否完整";
const FETCH: &str = "Rill: cannot download HTTPS subscription";
const USERINFO: &str = "subscription-userinfo";
// Many subscription providers gate requests by client User-Agent and answer
// the default library UA with an error page; present a Clash-compatible one.
pub const USER_AGENT: &str = "clash-verge/v2.0.3";
// Called only after config validation (including YAML alias rejection), before
// Rill strips provider routing policy from the executable node document.
pub fn stats(raw: &str) -> Value {
    let text = raw.trim().trim_start_matches('\u{feff}');
    let root: Value = if text.starts_with('{') {
        serde_json::from_str(text).unwrap_or_default()
    } else {
        serde_yaml_ng::from_str(text).unwrap_or_default()
    };
    let count = |v: &Value| v.as_array().map_or(0, Vec::len);
    let (groups, sets, rules) = if let Some(items) = root["outbounds"].as_array() {
        let groups = items
            .iter()
            .filter(|v| matches!(v["type"].as_str(), Some("selector" | "urltest")))
            .count();
        (
            groups,
            count(&root["route"]["rule_set"]),
            count(&root["route"]["rules"]),
        )
    } else {
        (
            count(&root["proxy-groups"]),
            root["rule-providers"].as_object().map_or(0, |v| v.len()),
            count(&root["rules"]),
        )
    };
    json!({"groups":groups, "ruleSets":sets, "rules":rules})
}

pub fn allowed(url: &Url) -> bool {
    url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct UserInfo {
    pub used: Option<u64>,
    pub total: Option<u64>,
    /// Unix timestamp in milliseconds (values below 1e12 are treated as seconds).
    pub expire: Option<u64>,
}

impl UserInfo {
    /// Read the counters a preview report carries.
    pub fn from_report(report: &Value) -> Self {
        Self {
            used: report["used"].as_u64(),
            total: report["total"].as_u64(),
            expire: report["expire"].as_u64(),
        }
    }
}

/// Parse a `Subscription-Userinfo` response header. Unknown keys and malformed
/// values are ignored; `used`/`total` are only exposed together.
pub fn parse_userinfo(value: &str) -> UserInfo {
    let (mut upload, mut download, mut total, mut expire) = (None, None, None, None);
    for part in value.split(';') {
        let Some((key, raw)) = part.split_once('=') else {
            continue;
        };
        let raw = raw.trim();
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(n) = raw.parse::<u64>() else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => upload = Some(n),
            "download" => download = Some(n),
            "total" => total = Some(n),
            "expire" => {
                expire = Some(if n < 1_000_000_000_000 {
                    n.saturating_mul(1000)
                } else {
                    n
                })
            }
            _ => {}
        }
    }
    let mut info = UserInfo::default();
    if let Some(total) = total.filter(|t| *t > 0)
        && (upload.is_some() || download.is_some())
    {
        info.used = Some(upload.unwrap_or(0).saturating_add(download.unwrap_or(0)));
        info.total = Some(total);
    }
    info.expire = expire;
    info
}

pub fn bounded(reader: impl Read) -> Result<String, String> {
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

fn download_request(
    link: &str,
    ua: &str,
    seconds: u64,
) -> Result<reqwest::blocking::RequestBuilder, String> {
    if !(1..=120).contains(&seconds) {
        return Err("invalid timeoutSeconds".into());
    }
    let url = Url::parse(link).map_err(|_| FETCH)?;
    if !allowed(&url) {
        return Err(FETCH.into());
    }
    let client = Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .no_proxy()
        .referer(false)
        .redirect(Policy::custom(|attempt| {
            if attempt.previous().len() > 5 || !allowed(attempt.url()) {
                attempt.error(FETCH)
            } else {
                attempt.follow()
            }
        }))
        .build()
        .map_err(|_| FETCH)?;
    Ok(client
        .get(url)
        .timeout(Duration::from_secs(seconds))
        .header(reqwest::header::USER_AGENT, ua))
}

#[test]
fn subscription_offline_agent_and_stats() {
    let request = download_request("https://example.invalid/", "Desktop/1.2", 89)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        request.headers()[reqwest::header::USER_AGENT],
        "Desktop/1.2"
    );
    assert_eq!(request.timeout(), Some(&Duration::from_secs(89)));
    let doc = json!({"outbounds":[{"type":"selector"},{"type":"urltest"},{"type":"direct"}],
        "route":{"rule_set":[{}],"rules":[{},{},{}]}});
    assert_eq!(
        stats(&doc.to_string()),
        json!({"groups":2,"ruleSets":1,"rules":3})
    );
}

/// Blocking: call on an import worker, never on a Tokio runtime thread.
pub fn fetch_remote(link: &str, ua: &str) -> Result<(String, UserInfo), String> {
    fetch_remote_with_timeout(link, ua, DEFAULT_TIMEOUT_SECONDS)
}

pub fn fetch_remote_with_timeout(
    link: &str,
    ua: &str,
    seconds: u64,
) -> Result<(String, UserInfo), String> {
    let response = download_request(link, ua, seconds)?
        .send()
        .map_err(|_| FETCH)?;
    if !response.status().is_success()
        || response.content_length().is_some_and(|n| n > LIMIT as u64)
    {
        return Err(FETCH.into());
    }
    let info = response
        .headers()
        .get(USERINFO)
        .and_then(|v| v.to_str().ok())
        .map(parse_userinfo)
        .unwrap_or_default();
    let payload = bounded(response)?;
    Ok((payload, info))
}

pub fn decode_payload(payload: &str) -> Result<String, String> {
    // Accept a single base64 envelope around the same strict configuration.
    if payload.contains(':') {
        return Ok(payload.to_owned());
    }
    let compact: Vec<_> = payload
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    String::from_utf8(STANDARD.decode(compact).map_err(|_| INVALID)?).map_err(|_| INVALID.into())
}

pub fn nodes(payload: &str) -> Result<Vec<(Node, Value)>, String> {
    if payload.len() > LIMIT {
        return Err(INVALID.into());
    }
    config::subscription(payload.trim().trim_start_matches('\u{feff}'))
}

/// Preview for adapters using the live Rill selector. Filter before serializing
/// so the accepted names and the persisted payload always agree.
pub fn preview_for_pool(input: &str) -> Result<Value, String> {
    preview_for_pool_with_timeout(input, DEFAULT_TIMEOUT_SECONDS)
}

pub const DEFAULT_TIMEOUT_SECONDS: u64 = 15;

pub fn interval_minutes(p: &Value) -> u64 {
    match p.get("intervalMinutes") {
        Some(v) => v.as_u64().filter(|n| *n <= 525600).unwrap_or(0),
        None => {
            p["intervalHours"]
                .as_u64()
                .filter(|n| matches!(n, 6 | 12 | 24))
                .unwrap_or(12)
                * 60
        }
    }
}

pub fn refresh_due(p: &Value, now_ms: u64) -> bool {
    let minutes = interval_minutes(p);
    p["kind"] == "remote"
        && p["autoUpdate"] == true
        && minutes > 0
        && p["url"].as_str().is_some_and(|s| !s.is_empty())
        && p["updated"]
            .as_u64()
            .is_some_and(|t| now_ms.saturating_sub(t) >= minutes * 60_000)
}

pub fn apply_metadata(p: &mut Value, body: &Value) -> Result<(), &'static str> {
    if let Some(d) = body.get("description") {
        let s = d
            .as_str()
            .filter(|s| s.len() <= 512 && !s.chars().any(char::is_control))
            .ok_or("invalid description")?;
        p["description"] = json!(s.trim());
    }
    if body.get("timeoutSeconds").is_some() || body.get("intervalMinutes").is_some() {
        if p["kind"] != "remote" {
            return Err("remote subscription required");
        }
        if body.get("timeoutSeconds").is_some() {
            p["timeoutSeconds"] = json!(timeout_seconds(body)?);
        }
        if let Some(v) = body.get("intervalMinutes") {
            let n = v
                .as_u64()
                .filter(|n| *n <= 525600)
                .ok_or("invalid intervalMinutes")?;
            p["intervalMinutes"] = json!(n);
            p["autoUpdate"] = json!(n > 0 && body["autoUpdate"] != false);
        }
    }
    Ok(())
}

#[test]
fn minute_schedule_is_exact_and_backward_compatible() {
    let mut p = json!({"kind":"remote","url":"https://example.invalid","updated":42,"intervalHours":6,"autoUpdate":true});
    assert_eq!(interval_minutes(&p), 360);
    apply_metadata(
        &mut p,
        &json!({"intervalMinutes":7,"timeoutSeconds":47,"description":"测试"}),
    )
    .unwrap();
    assert_eq!(timeout_seconds(&p).unwrap(), 47);
    assert!(!refresh_due(&p, 420041));
    assert!(refresh_due(&p, 420042));
    for bad in [
        json!({"intervalMinutes":-1}),
        json!({"intervalMinutes":525601}),
        json!({"timeoutSeconds":0}),
        json!({"timeoutSeconds":121}),
    ] {
        assert!(apply_metadata(&mut p, &bad).is_err());
    }
    apply_metadata(&mut p, &json!({"intervalMinutes":0})).unwrap();
    assert!(!refresh_due(&p, u64::MAX));
}

pub fn timeout_seconds(profile: &Value) -> Result<u64, &'static str> {
    match profile.get("timeoutSeconds") {
        None => Ok(DEFAULT_TIMEOUT_SECONDS),
        Some(value) => value
            .as_u64()
            .filter(|n| (1..=120).contains(n))
            .ok_or("invalid timeoutSeconds"),
    }
}

pub fn preview_for_pool_with_timeout(input: &str, seconds: u64) -> Result<Value, String> {
    preview_inner(input, true, USER_AGENT, seconds)
}

/// The same preview for refreshing a stored profile with its own User-Agent.
pub fn refresh_for_pool(profile: &Value) -> Result<Value, String> {
    let url = profile["url"].as_str().filter(|s| !s.is_empty());
    preview_inner(
        url.ok_or(INVALID)?,
        true,
        agent(profile)?,
        timeout_seconds(profile)?,
    )
}

pub fn agent(profile: &Value) -> Result<&str, &'static str> {
    let ua = match profile.get("userAgent") {
        None => USER_AGENT,
        Some(v) => v.as_str().ok_or("invalid User-Agent")?,
    };
    if ua.len() > 256 || !ua.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Err("invalid User-Agent");
    }
    Ok(match ua.trim() {
        "" => USER_AGENT,
        ua => ua,
    })
}

pub fn preview(input: &str) -> Result<Value, String> {
    preview_inner(input, false, USER_AGENT, DEFAULT_TIMEOUT_SECONDS)
}

pub fn preview_with_options(input: &str, ua: &str, seconds: u64) -> Result<Value, String> {
    preview_inner(input, false, ua, seconds)
}

fn preview_inner(input: &str, live_pool: bool, ua: &str, seconds: u64) -> Result<Value, String> {
    if !(1..=120).contains(&seconds) {
        return Err("invalid timeoutSeconds".into());
    }
    if input.len() > LIMIT {
        return Err(INVALID.into());
    }
    let text = input.trim();
    let mut source = None;
    let mut info = UserInfo::default();
    let raw = if text
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        let (payload, parsed) = fetch_remote_with_timeout(text, ua, seconds)?;
        source = Url::parse(text).ok().map(|url| url.to_string());
        info = parsed;
        payload
    } else {
        text.to_owned()
    };
    let payload = decode_payload(&raw)?;
    let report = config::inspect_for_selector(&payload, live_pool)?;
    if report.accepted.is_empty() {
        let mut reasons: Vec<String> = Vec::new();
        for skipped in report.skipped.iter().take(3) {
            if !reasons.contains(&skipped.reason) {
                reasons.push(skipped.reason.clone());
            }
        }
        return Err(if reasons.is_empty() {
            INVALID.into()
        } else {
            format!("{INVALID}: {}", reasons.join("; "))
        });
    }
    let names: Vec<_> = report.accepted.iter().map(|n| n.name.clone()).collect();
    let skipped: Vec<_> = report
        .skipped
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "protocol": s.protocol,
                "reason": s.reason,
            })
        })
        .collect();
    let mut result = json!({
        "names": names,
        "sourceStats": stats(&payload),
        "payload": report.sanitized_payload,
        "skipped": skipped,
        "warnings": report.warnings,
    });
    if let Some(url) = source {
        result["sourceUrl"] = json!(url);
    }
    if let Some(used) = info.used {
        result["used"] = json!(used);
    }
    if let Some(total) = info.total {
        result["total"] = json!(total);
    }
    if let Some(expire) = info.expire {
        result["expire"] = json!(expire);
    }
    Ok(result)
}
