//! Blocking loopback adapter. Only call off the NSH UI thread.
use serde_json::Value;
use std::{sync::OnceLock, time::Duration};

fn endpoint(path: &str) -> Result<String, String> {
    if !path.starts_with("/api/v1/")
        || path.contains("..")
        || path.contains(['\\', '#', '?'])
        || path.chars().any(char::is_control)
    {
        return Err("无效接口".into());
    }
    let bind = std::env::var("NEXA_LISTEN").unwrap_or_else(|_| "127.0.0.1:9091".into());
    let port = bind
        .strip_prefix("127.0.0.1:")
        .or_else(|| bind.strip_prefix("localhost:"))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or("后台地址必须是本机回环地址")?;
    Ok(format!("http://127.0.0.1:{port}{path}"))
}

fn request(method: &str, path: &str, body: Value) -> Result<Value, String> {
    static CLIENT: OnceLock<ureq::Agent> = OnceLock::new();
    let client = CLIENT.get_or_init(|| {
        ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(25)))
            .build()
            .into()
    });
    let url = endpoint(path)?;
    let mut res = match method {
        "GET" => client.get(&url).call(),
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
        return Err(match res.status().as_u16() {
            429 => "操作过于频繁，请稍后重试",
            501 => "当前平台暂不支持此操作",
            _ => "操作失败，请检查配置和服务状态",
        }
        .into());
    }
    Ok(result)
}
pub fn get(path: &str) -> Result<Value, String> {
    request("GET", path, Value::Null)
}
pub fn post(path: &str, body: Value) -> Result<Value, String> {
    request("POST", path, body)
}
pub fn patch(path: &str, body: Value) -> Result<Value, String> {
    request("PATCH", path, body)
}

#[test]
fn only_local_api_paths() {
    for path in [
        "https://example.org/",
        "//example.org",
        "/api/v1/../escape",
        "/api/v1/status\r\n",
    ] {
        assert!(endpoint(path).is_err());
    }
}
