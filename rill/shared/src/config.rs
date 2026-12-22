//! Configuration shared by the desktop daemon and Android: reading it,
//! validating it and turning it into what Rill runs.
use rill::{
    builtin::wireguard::Options as WireGuardOptions,
    model::{NodeConfig, Reality, Secret, Server, SsCipher, Tls, Transport},
    pool::Failover,
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    env, fs, io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

mod dns;
mod import;
mod node;
mod plan;
mod routing;
mod settings;
#[cfg(test)]
mod tests;

pub use dns::*;
pub use import::*;
use node::*;
pub use plan::*;
pub use rill::pool::Node;
pub use routing::*;
pub use settings::*;

const PROFILE: &str = "没有读到可用的节点，请检查订阅链接或配置内容";
const NODE: &str = "Rill: invalid or unsupported node";

// Value keeps the last duplicate key. Compare the number of object members
// before and after decoding, counting only JSON colons outside strings.
fn strict_json(raw: &str) -> Option<Value> {
    fn members(v: &Value) -> usize {
        match v {
            Value::Object(m) => m.len() + m.values().map(members).sum::<usize>(),
            Value::Array(a) => a.iter().map(members).sum(),
            _ => 0,
        }
    }
    let value = serde_json::from_str(raw).ok()?;
    let mut quoted = false;
    let mut count = 0;
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'\\' if quoted => {
                bytes.next();
            }
            b'"' => quoted = !quoted,
            b':' if !quoted => count += 1,
            _ => {}
        }
    }
    (count == members(&value)).then_some(value)
}

fn read(path: &Path) -> Result<Option<Value>, String> {
    read_json(path, usize::MAX)
}

/// Reject non-regular files, oversized documents and ambiguous JSON on both platforms.
pub fn read_json(path: &Path, limit: usize) -> Result<Option<Value>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(m) if m.is_file() && m.len() <= limit as u64 => {}
        _ => return Err("Rill: expected a readable configuration file".into()),
    }
    let raw = fs::read_to_string(path).map_err(|_| "Rill: cannot read configuration")?;
    strict_json(&raw)
        .map(Some)
        .ok_or_else(|| "Rill: invalid configuration JSON".into())
}

pub fn load(dir: &Path) -> Result<(Value, Vec<Value>), String> {
    let settings = read(&dir.join("settings.json"))?.unwrap_or_else(|| {
        json!({
            "engine":"rill", "mode":"global", "mixedPort":7890, "apiPort":9090,
            "systemProxy":false, "tunMode":false, "allowLan":false, "fakeIp":false,
            "dns":{"override":false}, "activeProfileId":""
        })
    });
    let profiles = match read(&dir.join("profiles.json"))? {
        None => Vec::new(),
        Some(Value::Array(items)) if items.iter().all(Value::is_object) => items,
        _ => return Err("Rill: invalid profiles.json".into()),
    };
    if !settings.is_object() {
        return Err("Rill: invalid settings.json".into());
    }
    Ok((settings, profiles))
}

fn only(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.keys().all(|k| keys.contains(&k.as_str())))
}

fn port(v: &Value) -> Option<u16> {
    u16::try_from(v.as_u64()?).ok().filter(|p| *p != 0)
}

fn text(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control)
}

fn valid_name(s: &str) -> bool {
    text(s)
        && s.len() <= 128
        && s.chars().count() <= 64
        && s.chars().all(|c| {
            !matches!(
                c,
                '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{feff}'
            )
        })
        && !matches!(
            s.to_ascii_lowercase().as_str(),
            "global"
                | "direct"
                | "reject"
                | "reject-drop"
                | "pass"
                | "compatible"
                | "__proto__"
                | "prototype"
                | "constructor"
                | "tostring"
                | "valueof"
                | "hasownproperty"
        )
}

fn host(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
        || (s.len() <= 253
            && s.bytes().any(|b| !b.is_ascii_digit() && b != b'.')
            && s.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
}

fn ws_path(path: &str) -> bool {
    let mut bytes = path.bytes();
    if bytes.next() != Some(b'/') {
        return false;
    }
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !(0..2).all(|_| bytes.next().is_some_and(|h| h.is_ascii_hexdigit())) {
                return false;
            }
        } else if !b.is_ascii_alphanumeric() && !b"._~!$&'()*+,;=:@/?-".contains(&b) {
            return false;
        }
    }
    true
}
