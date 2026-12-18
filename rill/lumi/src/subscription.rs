use crate::config::{self, Node};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{Url, blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use std::{io::Read, time::Duration};
pub(crate) const LIMIT: usize = 1 << 20;
pub(crate) const INVALID: &str = "Rill: invalid or unsupported subscription";
const FETCH: &str = "Rill: cannot download HTTPS subscription";
pub(crate) fn allowed(url: &Url) -> bool {
    url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}

pub(crate) fn bounded(reader: impl Read) -> Result<String, String> {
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

// Blocking: call on an import worker, never on a Tokio runtime thread.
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

pub(crate) fn nodes(payload: &str) -> Result<Vec<(Node, Value)>, String> {
    if payload.len() > LIMIT {
        return Err(INVALID.into());
    }
    config::subscription(payload.trim().trim_start_matches('\u{feff}'))
}

pub fn preview(input: &str) -> Result<Value, String> {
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
    Ok(json!({"names": names, "payload": payload}))
}
