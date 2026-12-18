//! Destination matching only. Never resolve a name on the host for classification.
use crate::{Host, Target};
use serde_json::Value;
use std::net::IpAddr;
const INVALID: &str = "invalid exit route";
#[derive(Clone, Debug)]
pub struct Rules {
    pub port: u16,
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
impl Rules {
    pub fn parse(value: &Value) -> Result<Self, &'static str> {
        let port = value["port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|p| *p >= 1024)
            .ok_or(INVALID)?;
        let entries = value["rules"].as_array().ok_or(INVALID)?;
        if value.as_object().map(|m| m.len()) != Some(2)
            || !(1..=128).contains(&entries.len())
            || value.to_string().len() > 8192
        {
            return Err(INVALID);
        }
        let mut out = Self {
            port,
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
