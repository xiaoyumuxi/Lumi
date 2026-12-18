use reqwest::{Url, blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, SemaphorePermit};

/// Built-in HTTPS connectivity targets, aligned with the desktop target list.
pub const TARGETS: &[(&str, &str, &str)] = &[
    ("youtube", "YouTube", "https://www.youtube.com/"),
    ("cloudflare", "Cloudflare", "https://www.cloudflare.com/"),
    ("telegram", "Telegram", "https://web.telegram.org/"),
    ("bilibili", "Bilibili", "https://www.bilibili.com/"),
    ("bahamut", "巴哈姆特", "https://www.gamer.com.tw/"),
    ("chatgpt", "ChatGPT", "https://chatgpt.com/"),
    ("claude", "Claude", "https://claude.ai/"),
    ("disneyplus", "Disney+", "https://www.disneyplus.com/"),
    ("gemini", "Gemini", "https://gemini.google.com/"),
    ("netflix", "Netflix", "https://www.netflix.com/"),
    ("primevideo", "Prime Video", "https://www.primevideo.com/"),
    ("spotify", "Spotify", "https://www.spotify.com/"),
    ("tiktok", "TikTok", "https://www.tiktok.com/"),
    (
        "youtube-premium",
        "YouTube Premium",
        "https://www.youtube.com/premium",
    ),
    ("github", "GitHub", "https://github.com/"),
    ("google", "Google", "https://www.google.com/"),
];

static PROBES: Semaphore = Semaphore::const_new(4);

pub async fn probe_permit() -> SemaphorePermit<'static> {
    PROBES
        .acquire()
        .await
        .expect("connectivity semaphore is never closed")
}

pub fn targets() -> Value {
    json!({
        "targets": TARGETS
            .iter()
            .map(|(id, name, url)| json!({"id": id, "name": name, "url": url}))
            .collect::<Vec<_>>()
    })
}

pub fn target(id: &str) -> Option<(&'static str, &'static str, &'static str)> {
    TARGETS.iter().copied().find(|(tid, _, _)| *tid == id)
}

fn blocked_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || o[0] == 0
        || o[0] == 127
        || o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
}

fn blocked_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return blocked_v4(v4);
    }
    let segments = ip.segments();
    (segments[0] & 0xfe00) == 0xfc00 || (segments[0] & 0xffc0) == 0xfe80
}

/// Strict custom target validation: HTTPS only, no credentials, bounded
/// length, and no loopback/private/link-local/unspecified hosts.
pub fn safe_url(raw: &str) -> Result<Url, String> {
    if raw.len() > 512 {
        return Err("URL 过长".into());
    }
    let url = Url::parse(raw).map_err(|_| "无效的 URL".to_string())?;
    if url.scheme() != "https" {
        return Err("仅支持 HTTPS 地址".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URL 不能包含凭据".into());
    }
    let host = url.host_str().ok_or_else(|| "URL 缺少主机".to_string())?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        let blocked = match ip {
            IpAddr::V4(v4) => blocked_v4(v4),
            IpAddr::V6(v6) => blocked_v6(v6),
        };
        if blocked {
            return Err("不允许访问内网或回环地址".into());
        }
    } else {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") {
            return Err("不允许访问本机地址".into());
        }
    }
    Ok(url)
}

fn build_client(proxy_port: u16, timeout: Duration) -> Result<Client, ()> {
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{proxy_port}")).map_err(|_| ())?;
    Client::builder()
        .use_rustls_tls()
        .proxy(proxy)
        .https_only(true)
        .timeout(timeout)
        .redirect(Policy::limited(3))
        .build()
        .map_err(|_| ())
}

pub struct ProbeResult {
    pub status: &'static str,
    pub http_status: u16,
    pub latency_ms: u64,
    pub detail: String,
}

pub fn probe_blocking(url: &str, proxy_port: u16, timeout: Duration) -> ProbeResult {
    let started = Instant::now();
    let client = match build_client(proxy_port, timeout) {
        Ok(client) => client,
        Err(_) => {
            return ProbeResult {
                status: "failed",
                http_status: 0,
                latency_ms: 0,
                detail: "连接失败".into(),
            };
        }
    };
    match client.get(url).send() {
        Ok(response) => {
            let code = response.status().as_u16();
            let elapsed = started.elapsed().as_millis() as u64;
            // Do not download or buffer the body; the status is all we need.
            drop(response);
            ProbeResult {
                status: if code >= 400 { "http_error" } else { "ok" },
                http_status: code,
                latency_ms: elapsed,
                detail: format!("HTTP {code}"),
            }
        }
        Err(error) => {
            let elapsed = started.elapsed().as_millis() as u64;
            if error.is_timeout() {
                ProbeResult {
                    status: "timeout",
                    http_status: 0,
                    latency_ms: elapsed,
                    detail: "请求超时".into(),
                }
            } else {
                ProbeResult {
                    status: "failed",
                    http_status: 0,
                    latency_ms: elapsed,
                    detail: "连接失败".into(),
                }
            }
        }
    }
}

#[allow(dead_code)]
pub struct DelayResult {
    pub ok: bool,
    pub delay_ms: u64,
    pub http_status: u16,
    pub error: String,
}

#[allow(dead_code)]
pub fn delay_blocking(url: &str, proxy_port: u16, timeout_ms: u64) -> DelayResult {
    let started = Instant::now();
    let client = match build_client(proxy_port, Duration::from_millis(timeout_ms)) {
        Ok(client) => client,
        Err(_) => {
            return DelayResult {
                ok: false,
                delay_ms: 0,
                http_status: 0,
                error: "请求失败".into(),
            };
        }
    };
    match client.get(url).send() {
        Ok(response) => {
            let code = response.status().as_u16();
            let elapsed = started.elapsed().as_millis() as u64;
            drop(response);
            let ok = (200..400).contains(&code);
            DelayResult {
                ok,
                delay_ms: elapsed,
                http_status: code,
                error: if ok {
                    String::new()
                } else {
                    format!("HTTP {code}")
                },
            }
        }
        Err(error) => {
            let elapsed = started.elapsed().as_millis() as u64;
            let message = if error.is_timeout() {
                "请求超时"
            } else {
                "连接失败"
            };
            DelayResult {
                ok: false,
                delay_ms: elapsed,
                http_status: 0,
                error: message.into(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_targets_match_contract() {
        let value = targets();
        let list = value["targets"].as_array().unwrap();
        assert_eq!(list.len(), 16);
        let ids: Vec<_> = list.iter().map(|t| t["id"].as_str().unwrap()).collect();
        for expected in [
            "youtube",
            "cloudflare",
            "telegram",
            "bilibili",
            "bahamut",
            "chatgpt",
            "claude",
            "disneyplus",
            "gemini",
            "netflix",
            "primevideo",
            "spotify",
            "tiktok",
            "youtube-premium",
            "github",
            "google",
        ] {
            assert!(ids.contains(&expected), "{expected}");
            let (_, _, url) = target(expected).unwrap();
            assert!(url.starts_with("https://"));
        }
        assert!(target("missing").is_none());
    }

    #[test]
    fn custom_url_validation_blocks_local_and_private_targets() {
        for ok in [
            "https://example.com/",
            "https://www.google.com/generate_204",
            "https://8.8.8.8/",
            "https://[2606:4700:4700::1111]/",
        ] {
            assert!(safe_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://example.com/",
            "ftp://example.com/",
            "https://user@example.com/",
            "https://user%3Avalue@example.com/",
            "https://localhost/",
            "https://LOCALHOST./path",
            "https://app.localhost/",
            "https://127.0.0.1/",
            "https://127.9.9.9/",
            "https://10.0.0.1/",
            "https://172.16.0.1/",
            "https://172.31.255.255/",
            "https://192.168.1.1/",
            "https://169.254.1.1/",
            "https://0.0.0.0/",
            "https://0.1.2.3/",
            "https://[::1]/",
            "https://[::]/",
            "https://[fc00::1]/",
            "https://[fd12::1]/",
            "https://[fe80::1]/",
            "https://[::ffff:127.0.0.1]/",
            "not a url",
            "",
        ] {
            assert!(safe_url(bad).is_err(), "{bad}");
        }
        let long = format!("https://example.com/{}", "a".repeat(520));
        assert!(safe_url(&long).is_err());
    }
}
