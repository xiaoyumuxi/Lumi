//! Only explicit user-entered public HTTPS connectivity checks use this parser.
use reqwest::Url;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
