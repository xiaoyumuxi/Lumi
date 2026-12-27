use reqwest::{blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, SemaphorePermit};

pub use lumi_shared::CONNECTIVITY_TARGETS as TARGETS;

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

pub use lumi_shared::connectivity::safe_url;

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

pub fn egress_info(port: u16) -> Result<Value, &'static str> {
    use lumi_shared::egress;
    use std::io::Read;
    let err = "当前代理无法获取出口信息";
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).map_err(|_| err)?;
    let client = Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .proxy(proxy)
        .https_only(true)
        .timeout(Duration::from_secs(10))
        .redirect(Policy::none())
        .build()
        .map_err(|_| err)?;
    let resp = client
        .get(egress::URL)
        .header("Accept", "application/json")
        .header("User-Agent", "Lumi")
        .send()
        .map_err(|_| err)?;
    if !resp.status().is_success() {
        return Err(err);
    }
    let mut bytes = Vec::new();
    resp.take((egress::LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| err)?;
    egress::parse(&bytes)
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
