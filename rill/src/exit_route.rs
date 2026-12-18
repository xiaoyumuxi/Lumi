//! Destination matching only. Never resolve a name on the host for classification.
use crate::{Host, Target};
use serde_json::Value;
use std::net::IpAddr;
const INVALID: &str = "invalid exit route";
#[derive(Clone, Debug)]
pub struct Rules {
    pub port: u16,
    route: Route,
}

// Compatibility for callers that only accept the original port object.
impl Rules {
    pub fn parse(value: &Value) -> Result<Self, &'static str> {
        let route = Route::parse(value)?;
        Ok(Self {
            port: route.port.ok_or(INVALID)?,
            route,
        })
    }

    pub fn matches(&self, target: &Target) -> bool {
        self.route.matches(target)
    }
}

pub fn parse_routes(value: &Value) -> Result<Vec<Route>, &'static str> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::Object(_) => Ok(vec![Rules::parse(value)?.route]),
        Value::Array(entries) if (1..=16).contains(&entries.len()) => {
            entries.iter().map(Route::parse).collect()
        }
        _ => Err(INVALID),
    }
}

/// Select an opaque destination before attempting any I/O.
pub fn first_match<'a, T>(table: &'a [(Route, T)], target: &Target) -> Option<&'a T> {
    table
        .iter()
        .find(|(route, _)| route.matches(target))
        .map(|(_, dest)| dest)
}

#[derive(Clone, Debug)]
pub struct Route {
    pub node: Option<String>,
    pub port: Option<u16>,
    domains: Vec<String>,
    networks: Vec<(IpAddr, u32)>,
}
fn masked(ip: IpAddr, bits: u32) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(a) if bits <= 32 => Some(IpAddr::V4(
            (a.to_bits() & u32::MAX.checked_shl(32 - bits).unwrap_or(0)).into(),
        )),
        IpAddr::V6(a) if bits <= 128 => Some(IpAddr::V6(
            (a.to_bits() & u128::MAX.checked_shl(128 - bits).unwrap_or(0)).into(),
        )),
        _ => None,
    }
}
// Keep in sync with cli::lumi::valid_node.
fn valid_node(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.trim() == name
        && name.chars().any(char::is_alphanumeric)
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '/' | '\\'
                        | '%'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        && !matches!(
            name.to_ascii_lowercase().as_str(),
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

impl Route {
    fn parse(value: &Value) -> Result<Self, &'static str> {
        let (port, node) = match (value.get("port"), value.get("node")) {
            (Some(port), None) => {
                let port = port
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|p| *p >= 1024)
                    .ok_or(INVALID)?;
                (Some(port), None)
            }
            (None, Some(Value::String(name))) if valid_node(name) => (None, Some(name.clone())),
            _ => return Err(INVALID),
        };
        let entries = value["rules"].as_array().ok_or(INVALID)?;
        if value.as_object().map(|m| m.len()) != Some(2)
            || !(1..=128).contains(&entries.len())
            || value.to_string().len() > 8192
        {
            return Err(INVALID);
        }
        let mut out = Self {
            port,
            node,
            domains: vec![],
            networks: vec![],
        };
        for entry in entries {
            let s = entry.as_str().ok_or(INVALID)?;
            if let Some((ip, bits)) = s.split_once('/') {
                let ip = ip.parse::<IpAddr>().map_err(|_| INVALID)?;
                let bits = bits.parse::<u32>().map_err(|_| INVALID)?;
                if masked(ip, bits) != Some(ip) {
                    return Err(INVALID);
                }
                out.networks.push((ip, bits));
            } else if let Ok(ip) = s.parse::<IpAddr>() {
                out.networks.push((ip, if ip.is_ipv4() { 32 } else { 128 }));
            } else {
                let name = s.strip_suffix('.').unwrap_or(s);
                if name.len() > 253
                    || !name.contains('.')
                    || !name.bytes().any(|b| b.is_ascii_alphabetic())
                    || name.split('.').any(|label| {
                        label.is_empty()
                            || label.len() > 63
                            || label.starts_with('-')
                            || label.ends_with('-')
                            || !label
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    })
                {
                    return Err(INVALID);
                }
                out.domains.push(name.to_ascii_lowercase());
            }
        }
        Ok(out)
    }
    pub fn matches(&self, target: &Target) -> bool {
        let ip = match &target.host {
            Host::Ip(ip) => *ip,
            Host::Domain(name) => {
                let name = name.trim_end_matches('.');
                if let Ok(ip) = name.parse::<IpAddr>() {
                    ip
                } else {
                    return self.domains.iter().any(|s| {
                        name.eq_ignore_ascii_case(s)
                            || name
                                .get(name.len().saturating_sub(s.len() + 1)..)
                                .is_some_and(|tail| {
                                    tail.strip_prefix('.')
                                        .is_some_and(|v| v.eq_ignore_ascii_case(s))
                                })
                    });
                }
            }
        };
        self.networks.iter().any(|(net, bits)| {
            masked(ip, *bits) == Some(*net) || masked(ip.to_canonical(), *bits) == Some(*net)
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn ordered_table_and_strict_shapes() {
        let port = json!({"port":1055,"rules":["example.org"]});
        let node = json!({"node":"B","rules":["a.example.org","192.0.2.0/24"]});
        assert!(parse_routes(&Value::Null).unwrap().is_empty());
        assert_eq!(parse_routes(&port).unwrap()[0].port, Some(1055));
        let routes = parse_routes(&json!([port, node])).unwrap();
        assert_eq!(routes[1].node.as_deref(), Some("B"));
        assert_eq!(routes[1].port, None);
        let table: Vec<_> = routes.into_iter().zip([1, 2]).collect();
        let select = |addr| first_match(&table, &Target::from_address(addr).unwrap()).copied();
        assert_eq!(select("a.example.org:443"), Some(1));
        assert_eq!(select("192.0.2.9:80"), Some(2));
        assert_eq!(select("example.net:80"), None);
        assert_eq!(
            parse_routes(&Value::Array(vec![port.clone(); 16]))
                .unwrap()
                .len(),
            16
        );
        for invalid in [
            Value::Array(vec![port; 17]),
            node,
            json!([]),
            json!([null]),
            json!([{"node":"B","port":1055,"rules":["example.org"]}]),
            json!([{"node":"B","extra":null,"rules":["example.org"]}]),
            json!([{"node":"DIRECT","rules":["example.org"]}]),
            json!([{"node":" B","rules":["example.org"]}]),
            json!([{"node":"B","rules":[]}]),
            json!([{"port":1023,"rules":["example.org"]}]),
            json!([{"rules":["example.org"]}]),
        ] {
            assert!(parse_routes(&invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn labels_and_ip_ranges() {
        let r = Rules::parse(
            &json!({"port":1055,"rules":["Example.org","192.0.2.0/24","2001:db8::/32"]}),
        )
        .unwrap();
        for (s, ok) in [
            ("example.org", true),
            ("A.Example.ORG.", true),
            ("notexample.org", false),
            ("example.org.attacker.test", false),
            ("192.0.2.255", true),
            ("192.0.3.0", false),
            ("::ffff:192.0.2.1", true),
            ("2001:db8::42", true),
        ] {
            assert_eq!(
                r.matches(&Target {
                    host: Host::Domain(s.into()),
                    port: 443
                }),
                ok,
                "{s}"
            );
        }
        for s in [
            "",
            "*",
            "https://example.org",
            "10.0.0.1/8",
            "0.0.0.0/33",
            "::/129",
            ".example.org",
        ] {
            assert!(Rules::parse(&json!({"port":1055,"rules":[s]})).is_err());
        }
    }
}
