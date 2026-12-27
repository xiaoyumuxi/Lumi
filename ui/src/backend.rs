//! Loopback adapter to the local Lumi daemon.
use serde_json::Value;

#[cfg(not(target_arch = "wasm32"))]
use std::{sync::OnceLock, time::Duration};

fn endpoint(path: &str) -> Result<String, String> {
    if !path.starts_with("/api/v1/")
        || path.contains("..")
        || path.contains(['\\', '#'])
        || path.chars().any(char::is_control)
    {
        return Err("无效接口".into());
    }
    let mut parts = path.split('?');
    let _ = parts.next();
    match (parts.next(), parts.next()) {
        (None, None) => {}
        (Some(query), None)
            if !query.is_empty()
                && query.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'=' | b'&' | b'%')
                }) => {}
        _ => return Err("无效接口".into()),
    }
    // A browser has no environment, so the web build keeps the value it was
    // built with. Otherwise a preview would control the daemon on port 9091.
    let bind = std::env::var("NEXA_LISTEN")
        .ok()
        .or_else(|| option_env!("NEXA_LISTEN").map(str::to_owned))
        .unwrap_or_else(|| "127.0.0.1:9091".into());
    let port = bind
        .strip_prefix("127.0.0.1:")
        .or_else(|| bind.strip_prefix("localhost:"))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or("后台地址必须是本机回环地址")?;
    Ok(format!("http://127.0.0.1:{port}{path}"))
}

/// Endpoints that may block on a native macOS admin password / Touch ID
/// prompt for a long time; they get a much longer timeout than normal calls.
#[cfg(not(target_arch = "wasm32"))]
fn is_long_running(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/tun/service/install" | "/api/v1/tun/service/uninstall" | "/api/v1/subscription/preview"
    ) || (path.starts_with("/api/v1/profiles/") && path.ends_with("/update"))
}

#[cfg(not(target_arch = "wasm32"))]
fn agent(cell: &'static OnceLock<ureq::Agent>, timeout_secs: u64) -> &'static ureq::Agent {
    cell.get_or_init(|| {
        ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(timeout_secs)))
            .build()
            .into()
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn request(method: &str, path: &str, body: Value) -> Result<Value, String> {
    static CLIENT: OnceLock<ureq::Agent> = OnceLock::new();
    static LONG_CLIENT: OnceLock<ureq::Agent> = OnceLock::new();
    let client = if is_long_running(path) {
        agent(&LONG_CLIENT, 135)
    } else {
        agent(&CLIENT, 25)
    };
    let url = endpoint(path)?;
    let mut res = match method {
        "GET" => client.get(&url).call(),
        "DELETE" => client.delete(&url).call(),
        "PATCH" => client
            .patch(&url)
            .header("Content-Type", "application/json")
            .send(body.to_string()),
        _ => client
            .post(&url)
            .header("Content-Type", "application/json")
            .send(body.to_string()),
    }
    .map_err(|_| "无法连接 Lumi 本地服务")?;
    let ok = res.status().is_success();
    let bytes = res
        .body_mut()
        .with_config()
        .limit(8 * 1024 * 1024)
        .read_to_vec()
        .map_err(|_| "后台响应异常")?;
    let result: Value = serde_json::from_slice(&bytes).map_err(|_| "后台响应异常")?;
    if !ok {
        return Err(error_message(res.status().as_u16(), &result));
    }
    Ok(result)
}

fn status_error(status: u16) -> &'static str {
    match status {
        429 => "操作过于频繁，请稍后重试",
        501 => "当前平台暂不支持此操作",
        _ => "操作失败，请检查配置和服务状态",
    }
}

/// Prefer the backend's own `error` text over the generic HTTP fallback so
/// failures such as a missing active profile are not swallowed.
fn error_message(status: u16, body: &Value) -> String {
    body["error"]
        .as_str()
        .map(str::trim)
        .filter(|message| !message.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| status_error(status).to_owned())
}

#[cfg(not(target_arch = "wasm32"))]
async fn send(method: &'static str, path: String, body: Value) -> Result<Value, String> {
    super::blocking(move || request(method, &path, body))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
}

// WebAssembly has no blocking threads: use the engine's browser fetch instead.
#[cfg(target_arch = "wasm32")]
async fn send(method: &'static str, path: String, body: Value) -> Result<Value, String> {
    use nsh_core::prelude::{HttpRequest, fetch};
    let mut req = HttpRequest::new(method, endpoint(&path)?);
    if !body.is_null() {
        req = req
            .header("Content-Type", "application/json")
            .body(body.to_string());
    }
    let res = fetch(req).await.map_err(|_| "无法连接 Lumi 本地服务")?;
    let status = res.status();
    let result: Value = serde_json::from_slice(&res.body).map_err(|_| "后台响应异常")?;
    if !res.ok() {
        return Err(error_message(status, &result));
    }
    Ok(result)
}

pub async fn get(path: &str) -> Result<Value, String> {
    send("GET", path.to_owned(), Value::Null).await
}
pub async fn post(path: &str, body: Value) -> Result<Value, String> {
    send("POST", path.to_owned(), body).await
}
pub async fn patch(path: &str, body: Value) -> Result<Value, String> {
    send("PATCH", path.to_owned(), body).await
}
pub async fn delete(path: &str) -> Result<Value, String> {
    send("DELETE", path.to_owned(), Value::Null).await
}

#[test]
fn only_local_api_paths() {
    for path in [
        "https://example.org/",
        "//example.org",
        "/api/v1/../escape",
        "/api/v1/status\r\n",
        "/api/v1/logs?after=1?b=2",
        "/api/v1/logs?after=<script>",
        "/api/v1/logs?",
        "/api/v1/logs?after=1#frag",
        "/api/v1/logs?after=1\\2",
    ] {
        assert!(endpoint(path).is_err(), "{path:?} should be rejected");
    }
    assert!(endpoint("/api/v1/logs?after=123&limit=50").is_ok());
    assert!(endpoint("/api/v1/logs?after=2024-01-01T00%3A00%3A00Z").is_ok());
    assert!(endpoint("/api/v1/status").is_ok());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn admin_prompt_endpoints_use_long_timeout() {
    assert!(is_long_running("/api/v1/tun/service/install"));
    assert!(is_long_running("/api/v1/tun/service/uninstall"));
    assert!(!is_long_running("/api/v1/status"));
    assert!(!is_long_running("/api/v1/settings"));
}
