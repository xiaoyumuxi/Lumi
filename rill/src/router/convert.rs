//! One-shot converters from external rule-set formats (Clash / sing-box) to
//! the compact `.rrs` binary format. Never used on the forwarding hot path.
#![forbid(unsafe_code)]

use super::rrs::{
    Cidr, RrsBuilder, RuleSet, normalize_domain, normalize_keyword, parse_cidr, parse_port_number,
    parse_port_range,
};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConvertReport {
    pub accepted: usize,
    pub skipped: usize,
    pub exact_domains: usize,
    pub domain_suffixes: usize,
    pub domain_keywords: usize,
    pub ipv4_ranges: usize,
    pub ipv6_ranges: usize,
    pub port_ranges: usize,
    pub bytes: usize,
}

impl ConvertReport {
    #[allow(non_snake_case)]
    pub fn exactDomains(&self) -> usize {
        self.exact_domains
    }
    #[allow(non_snake_case)]
    pub fn domainSuffixes(&self) -> usize {
        self.domain_suffixes
    }
    #[allow(non_snake_case)]
    pub fn domainKeywords(&self) -> usize {
        self.domain_keywords
    }
    #[allow(non_snake_case)]
    pub fn ipv4Ranges(&self) -> usize {
        self.ipv4_ranges
    }
    #[allow(non_snake_case)]
    pub fn ipv6Ranges(&self) -> usize {
        self.ipv6_ranges
    }
    #[allow(non_snake_case)]
    pub fn portRanges(&self) -> usize {
        self.port_ranges
    }

    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "accepted": self.accepted,
            "skipped": self.skipped,
            "exactDomains": self.exact_domains,
            "domainSuffixes": self.domain_suffixes,
            "domainKeywords": self.domain_keywords,
            "ipv4Ranges": self.ipv4_ranges,
            "ipv6Ranges": self.ipv6_ranges,
            "portRanges": self.port_ranges,
            "bytes": self.bytes,
        })
    }
}

/// Convert raw bytes (already-compiled `.rrs`, sing-box JSON, or Clash / Surge /
/// Quantumult X / v2fly / AdGuard / hosts text/YAML) into `.rrs` bytes.
pub fn convert_bytes_to_rrs(raw: &[u8]) -> Result<(Vec<u8>, ConvertReport), String> {
    if raw.len() > super::rrs::MAX_RRS_BYTES * 2 {
        return Err("rule set source too large".to_string());
    }
    if raw.starts_with(super::rrs::RRS_MAGIC) || raw.starts_with(super::rrs::RRS_ZSTD_MAGIC) {
        let set = RuleSet::from_bytes(raw).map_err(|error| format!("invalid .rrs: {error}"))?;
        // Always emit the current format (upgrades legacy v1 files).
        let bytes = set.to_bytes().map_err(str::to_string)?;
        let stats = set.stats();
        let total = stats.exact_domains
            + stats.domain_suffixes
            + stats.domain_keywords
            + stats.ipv4_ranges
            + stats.ipv6_ranges
            + stats.port_ranges;
        let size = bytes.len();
        return Ok((
            bytes,
            ConvertReport {
                accepted: total,
                skipped: 0,
                exact_domains: stats.exact_domains,
                domain_suffixes: stats.domain_suffixes,
                domain_keywords: stats.domain_keywords,
                ipv4_ranges: stats.ipv4_ranges,
                ipv6_ranges: stats.ipv6_ranges,
                port_ranges: stats.port_ranges,
                bytes: size,
            },
        ));
    }
    let text =
        std::str::from_utf8(raw).map_err(|_| "rule set must be UTF-8 text or .rrs binary")?;
    convert_to_rrs(text)
}

/// Convert an external rule set (sing-box JSON v1-v3, Clash YAML/text, Surge,
/// Quantumult X, v2fly geosite, AdGuard, or hosts) to `.rrs` bytes.
pub fn convert_to_rrs(raw: &str) -> Result<(Vec<u8>, ConvertReport), String> {
    if raw.len() > super::rrs::MAX_RRS_BYTES * 2 {
        return Err("rule set source too large".to_string());
    }
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
    let mut builder = RrsBuilder::new();
    let mut accepted = 0usize;
    let mut skipped = 0usize;
    if trimmed.starts_with('{') {
        let value: Value =
            serde_json::from_str(trimmed).map_err(|error| format!("invalid JSON: {error}"))?;
        convert_json(&value, &mut builder, &mut accepted, &mut skipped)?;
    } else {
        convert_text(raw, &mut builder, &mut accepted, &mut skipped);
    }
    let bytes = builder.compile().map_err(|error| error.to_string())?;
    let stats = RuleSet::from_bytes(&bytes)
        .map_err(|error| error.to_string())?
        .stats();
    Ok((
        bytes,
        ConvertReport {
            accepted,
            skipped,
            exact_domains: stats.exact_domains,
            domain_suffixes: stats.domain_suffixes,
            domain_keywords: stats.domain_keywords,
            ipv4_ranges: stats.ipv4_ranges,
            ipv6_ranges: stats.ipv6_ranges,
            port_ranges: stats.port_ranges,
            bytes: stats.total_bytes,
        },
    ))
}

fn convert_json(
    value: &Value,
    builder: &mut RrsBuilder,
    accepted: &mut usize,
    skipped: &mut usize,
) -> Result<(), String> {
    let object = value
        .as_object()
        .ok_or_else(|| "invalid rule set JSON".to_string())?;
    let version = object
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing rule set version".to_string())?;
    if !matches!(version, 1..=3) {
        return Err(format!("unsupported rule set version: {version}"));
    }
    let rules = object
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing rule set rules".to_string())?;
    if rules.len() > 1_000_000 {
        return Err("rule set too large".to_string());
    }
    convert_json_rules(rules, builder, accepted, skipped, 0)
}

fn json_string_items<'a>(value: &'a Value, field: &str) -> Result<Vec<&'a Value>, String> {
    match value {
        Value::Array(list) => Ok(list.iter().collect()),
        Value::String(_) => Ok(vec![value]),
        _ => Err(format!("invalid {field} field")),
    }
}

fn convert_json_rules(
    rules: &[Value],
    builder: &mut RrsBuilder,
    accepted: &mut usize,
    skipped: &mut usize,
    depth: usize,
) -> Result<(), String> {
    if depth > 8 {
        return Err("rule set nesting too deep".to_string());
    }
    for rule in rules {
        let Some(rule) = rule.as_object() else {
            *skipped += 1;
            continue;
        };
        if let Some(nested) = rule.get("rules").and_then(Value::as_array) {
            convert_json_rules(nested, builder, accepted, skipped, depth + 1)?;
        }
        if let Some(domains) = rule.get("domain") {
            for entry in json_string_items(domains, "domain")? {
                let Some(text) = entry.as_str() else {
                    *skipped += 1;
                    continue;
                };
                match builder.add_domain(text) {
                    Ok(()) => *accepted += 1,
                    Err(_) => *skipped += 1,
                }
            }
        }
        if let Some(suffixes) = rule.get("domain_suffix") {
            for entry in json_string_items(suffixes, "domain_suffix")? {
                let Some(text) = entry.as_str() else {
                    *skipped += 1;
                    continue;
                };
                let text = strip_suffix_marker(text);
                match builder.add_domain_suffix(text) {
                    Ok(()) => *accepted += 1,
                    Err(_) => *skipped += 1,
                }
            }
        }
        if let Some(keywords) = rule.get("domain_keyword") {
            for entry in json_string_items(keywords, "domain_keyword")? {
                let Some(text) = entry.as_str() else {
                    *skipped += 1;
                    continue;
                };
                match builder.add_domain_keyword(text) {
                    Ok(()) => *accepted += 1,
                    Err(_) => *skipped += 1,
                }
            }
        }
        if let Some(cidrs) = rule.get("ip_cidr") {
            for entry in json_string_items(cidrs, "ip_cidr")? {
                let Some(text) = entry.as_str() else {
                    *skipped += 1;
                    continue;
                };
                match builder.add_ip_cidr(text) {
                    Ok(()) => *accepted += 1,
                    Err(_) => *skipped += 1,
                }
            }
        }
        if let Some(ports) = rule.get("port") {
            let list = match ports {
                Value::Array(list) => list.iter().collect::<Vec<_>>(),
                Value::Number(_) => vec![ports],
                _ => return Err("invalid port field".to_string()),
            };
            for entry in list {
                let parsed = match entry {
                    Value::Number(number) => number
                        .as_u64()
                        .and_then(|n| u16::try_from(n).ok())
                        .map(|p| (p, p)),
                    Value::String(text) => parse_port_number(text).ok().map(|p| (p, p)),
                    _ => None,
                };
                let Some((start, end)) = parsed else {
                    *skipped += 1;
                    continue;
                };
                match builder.add_port_range(start, end) {
                    Ok(()) => *accepted += 1,
                    Err(_) => *skipped += 1,
                }
            }
        }
        if let Some(ranges) = rule.get("port_range") {
            for entry in json_string_items(ranges, "port_range")? {
                let parsed = entry.as_str().and_then(parse_range_entry);
                let Some((start, end)) = parsed else {
                    *skipped += 1;
                    continue;
                };
                match builder.add_port_range(start, end) {
                    Ok(()) => *accepted += 1,
                    Err(_) => *skipped += 1,
                }
            }
        }
    }
    Ok(())
}

fn parse_range_entry(text: &str) -> Option<(u16, u16)> {
    if let Some((a, b)) = text.split_once(':').or_else(|| text.split_once('-')) {
        let start = parse_port_number(a.trim()).ok()?;
        let end = parse_port_number(b.trim()).ok()?;
        (start <= end).then_some((start, end))
    } else {
        parse_port_number(text.trim()).ok().map(|p| (p, p))
    }
}

fn strip_suffix_marker(text: &str) -> &str {
    for marker in ["+.", "*."] {
        if let Some(rest) = text.strip_prefix(marker) {
            return rest;
        }
    }
    text.strip_prefix('.').unwrap_or(text)
}

fn convert_text(raw: &str, builder: &mut RrsBuilder, accepted: &mut usize, skipped: &mut usize) {
    for line in raw.lines() {
        let Some(line) = clean_line(line) else {
            continue;
        };
        match convert_line(&line, builder) {
            Ok(()) => *accepted += 1,
            Err(_) => *skipped += 1,
        }
    }
}

fn clean_line(line: &str) -> Option<String> {
    let mut s = line.trim();
    if s.is_empty()
        || s.starts_with('#')
        || s.starts_with(';')
        || s.starts_with("//")
        || s.starts_with('!')
    {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "payload:" | "rules:" | "rule-set:" | "---" | "..."
    ) {
        return None;
    }
    if let Some(rest) = s.strip_prefix("- ") {
        s = rest.trim_start();
    } else if s == "-" {
        return None;
    } else if let Some(rest) = s.strip_prefix('-') {
        // YAML list item with a tab or compact form.
        if rest.starts_with('\t') {
            s = rest.trim_start();
        }
    }
    if s.starts_with('#') || s.starts_with(';') || s.starts_with("//") {
        return None;
    }
    for comment_marker in [" #", "\t#", " //", " ;"] {
        if let Some(index) = s.find(comment_marker) {
            s = s[..index].trim_end();
        }
    }
    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')))
    {
        s = &s[1..s.len() - 1];
    }
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

fn convert_line(line: &str, builder: &mut RrsBuilder) -> Result<(), &'static str> {
    if let Some((first, rest)) = line.split_once(',') {
        let kind = first.trim().to_ascii_uppercase();
        if matches!(
            kind.as_str(),
            "DOMAIN"
                | "HOST"
                | "DOMAIN-SUFFIX"
                | "HOST-SUFFIX"
                | "DOMAIN-KEYWORD"
                | "HOST-KEYWORD"
                | "IP-CIDR"
                | "IP-CIDR6"
                | "IP6-CIDR"
                | "DST-PORT"
                | "DEST-PORT"
                | "PORT"
        ) {
            let mut parts = rest.split(',');
            let payload = parts.next().unwrap_or("").trim();
            // Accept optional trailing policy target and/or flags (e.g. `,DIRECT`,
            // `,PROXY,no-resolve`, `,force-remote-dns`) used by Clash, Surge, and
            // Quantumult X rule lists.
            for extra in parts {
                let token = extra.trim();
                if token.is_empty() {
                    continue;
                }
                if token.len() > 128 || token.chars().any(char::is_control) {
                    return Err("unsupported option");
                }
            }
            return match kind.as_str() {
                "DOMAIN" | "HOST" => builder.add_domain(payload),
                "DOMAIN-SUFFIX" | "HOST-SUFFIX" => {
                    builder.add_domain_suffix(strip_suffix_marker(payload))
                }
                "DOMAIN-KEYWORD" | "HOST-KEYWORD" => builder.add_domain_keyword(payload),
                "IP-CIDR" => match parse_cidr(payload)? {
                    Cidr::V4(start, end) => builder.add_ipv4_range(start, end),
                    Cidr::V6(start, end) => builder.add_ipv6_range(start, end),
                },
                "IP-CIDR6" | "IP6-CIDR" => match parse_cidr(payload)? {
                    Cidr::V6(start, end) => builder.add_ipv6_range(start, end),
                    Cidr::V4(..) => Err("invalid IPv6 CIDR"),
                },
                "DST-PORT" | "DEST-PORT" | "PORT" => {
                    let (start, end) = parse_port_range(payload)?;
                    builder.add_port_range(start, end)
                }
                _ => Err("unsupported rule type"),
            };
        }
        // Unknown classical rules (for example RULE-SET, MATCH, PROCESS-NAME) are skipped.
        return Err("unsupported rule type");
    }

    // AdGuard / EasyList pure domain rule: `||example.com^`
    if let Some(rest) = line.strip_prefix("||") {
        let candidate = rest.strip_suffix('^').unwrap_or(rest);
        if !candidate.contains(['/', '$', '*', '^']) {
            return builder.add_domain_suffix(strip_suffix_marker(candidate));
        }
        return Err("unsupported adblock rule");
    }

    // v2fly domain-list-community / geosite syntax: `full:a.com`, `domain:b.com`, `keyword:ads`
    // Strip optional trailing `@attr` tags (e.g. `example.com @cn`).
    let without_attr = line
        .split_once(" @")
        .map(|(head, _)| head.trim_end())
        .unwrap_or(line);
    if let Some((prefix, value)) = without_attr.split_once(':') {
        match prefix.trim().to_ascii_lowercase().as_str() {
            "full" => return builder.add_domain(value.trim()),
            "domain" => return builder.add_domain_suffix(strip_suffix_marker(value.trim())),
            "keyword" => return builder.add_domain_keyword(value.trim()),
            "regexp" | "include" => return Err("unsupported geosite directive"),
            _ => {}
        }
    }

    // Hosts file format: `0.0.0.0 ads.example.com` or `127.0.0.1 tracker.example.com`
    if let Some((ip_part, rest)) = without_attr.split_once(char::is_whitespace)
        && ip_part.parse::<std::net::IpAddr>().is_ok()
    {
        let host = rest.split_whitespace().next().unwrap_or("");
        if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
            return builder.add_domain(host);
        }
        return Err("unsupported hosts entry");
    }

    // Bare IP/CIDR (ipcidr behavior).
    if var_looks_like_ip(without_attr) && parse_cidr(without_attr).is_ok() {
        return builder.add_ip_cidr(without_attr);
    }

    // Clash domain behavior: `+.example.com`, `.example.com`, `*.example.com` are suffixes,
    // while a bare domain is an exact match.
    if without_attr.starts_with("+.")
        || without_attr.starts_with('.')
        || without_attr.starts_with("*.")
    {
        let suffix = strip_suffix_marker(without_attr);
        builder.add_domain_suffix(suffix)
    } else {
        builder.add_domain(without_attr)
    }
}

fn var_looks_like_ip(line: &str) -> bool {
    line.contains('.') || line.contains(':')
}

/// Validate a text payload as a rule-set domain helper for tests/tools.
pub fn validate_domain_entry(raw: &str) -> Result<String, &'static str> {
    normalize_domain(raw)
}

/// Validate a keyword entry for tests/tools.
pub fn validate_keyword_entry(raw: &str) -> Result<String, &'static str> {
    normalize_keyword(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks::Host;
    use std::net::IpAddr;

    fn domain(value: &str) -> Host {
        Host::Domain(value.to_string())
    }

    fn ip(value: &str) -> Host {
        Host::Ip(value.parse::<IpAddr>().unwrap())
    }

    #[test]
    fn clash_classical_text_rules() {
        let raw = r#"
# comment
DOMAIN,exact.example.com
DOMAIN-SUFFIX,example.org,no-resolve
DOMAIN-KEYWORD,AdS
IP-CIDR,10.0.0.0/8,no-resolve
IP-CIDR6,2001:db8::/32
DST-PORT,443
DST-PORT,8000-8080
RULE-SET,unsupported-is-skipped
bad line without comma
DOMAIN,invalid domain
"#;
        let (bytes, report) = convert_to_rrs(raw).unwrap();
        assert_eq!(report.accepted, 7);
        assert_eq!(report.skipped, 3);
        assert_eq!(report.exact_domains, 1);
        assert_eq!(report.domain_suffixes, 1);
        assert_eq!(report.domain_keywords, 1);
        assert_eq!(report.ipv4_ranges, 1);
        assert_eq!(report.ipv6_ranges, 1);
        assert_eq!(report.port_ranges, 2);
        assert_eq!(report.bytes, bytes.len());
        assert_eq!(report.exactDomains(), 1);
        assert_eq!(report.to_json()["exactDomains"], 1);

        let set = RuleSet::from_bytes(&bytes).unwrap();
        assert!(set.matches(&domain("exact.example.com"), 80));
        assert!(!set.matches(&domain("sub.exact.example.com"), 80));
        assert!(set.matches(&domain("www.example.org"), 80));
        assert!(!set.matches(&domain("notexample.org"), 80));
        assert!(set.matches(&domain("hasads"), 80));
        assert!(set.matches(&ip("10.1.2.3"), 80));
        assert!(!set.matches(&ip("11.0.0.1"), 80));
        assert!(set.matches(&ip("2001:db8::1"), 80));
        assert!(set.matches(&domain("whatever.test"), 443));
        assert!(set.matches(&domain("whatever.test"), 8000));
        assert!(set.matches(&domain("whatever.test"), 8080));
        assert!(!set.matches(&domain("whatever.test"), 8081));
        assert!(!set.matches(&domain("whatever.test"), 80));
    }

    #[test]
    fn clash_yaml_payload_list_and_behaviors() {
        let raw = r#"
payload:
  - 'DOMAIN,a.example.com'
  - "DOMAIN-SUFFIX,google.com"
  - '+.github.com'
  - '.docker.com'
  - 'bare.example.net'
  - '10.0.0.0/8'
  - 'fc00::/7'
  - '127.0.0.1'
  - 'DST-PORT,53'
  - # yaml comment item
"#;
        let (bytes, report) = convert_to_rrs(raw).unwrap();
        assert_eq!(report.accepted, 9);
        assert_eq!(report.skipped, 0);
        let set = RuleSet::from_bytes(&bytes).unwrap();
        assert!(set.matches(&domain("a.example.com"), 80));
        assert!(!set.matches(&domain("b.a.example.com"), 80));
        assert!(set.matches(&domain("www.google.com"), 80));
        assert!(set.matches(&domain("github.com"), 80));
        assert!(set.matches(&domain("api.github.com"), 80));
        assert!(!set.matches(&domain("notgithub.com"), 80));
        assert!(set.matches(&domain("hub.docker.com"), 80));
        assert!(set.matches(&domain("bare.example.net"), 80));
        assert!(!set.matches(&domain("sub.bare.example.net"), 80));
        assert!(set.matches(&ip("10.1.2.3"), 80));
        assert!(!set.matches(&ip("8.8.8.8"), 80));
        assert!(set.matches(&domain("x"), 53));
        assert!(set.matches(&ip("127.0.0.1"), 80));
        assert!(!set.matches(&ip("127.0.0.2"), 80));
    }

    #[test]
    fn sing_box_json_rule_set_conversion() {
        let raw = r#"{
            "version": 2,
            "rules": [
                {
                    "domain": ["exact.example", "not a domain", 123],
                    "domain_suffix": ["google.com", "+.github.com"],
                    "domain_keyword": ["tracker"],
                    "ip_cidr": ["10.0.0.0/8", "2001:db8::/32", "bad"],
                    "port": [443, "8443", 0, "nope"],
                    "port_range": ["8000:8080", "53-53", "bad", "9-3"]
                }
            ]
        }"#;
        let (bytes, report) = convert_to_rrs(raw).unwrap();
        // Accepted: domain 1, suffix 2, keyword 1, ip 2, port 2, range 2 = 10.
        assert_eq!(report.accepted, 10);
        // Skipped: 2 bad domains, 1 bad ip, 2 bad ports, 2 bad ranges = 7.
        assert_eq!(report.skipped, 7);
        let set = RuleSet::from_bytes(&bytes).unwrap();
        let stats = set.stats();
        assert_eq!(stats.exact_domains, 1);
        assert_eq!(stats.domain_suffixes, 2);
        assert_eq!(stats.domain_keywords, 1);
        assert_eq!(stats.ipv4_ranges, 1);
        assert_eq!(stats.ipv6_ranges, 1);
        assert_eq!(stats.port_ranges, 4); // 53, 443, 8000-8080, 8443
        assert!(set.matches(&domain("exact.example"), 80));
        assert!(set.matches(&domain("a.google.com"), 80));
        assert!(set.matches(&domain("sub.github.com"), 80));
        assert!(set.matches(&domain("tracker.test"), 80));
        assert!(set.matches(&ip("10.1.1.1"), 80));
        assert!(set.matches(&ip("2001:db8::5"), 80));
        assert!(set.matches(&domain("x"), 443));
        assert!(set.matches(&domain("x"), 8000));
        assert!(set.matches(&domain("x"), 53));
        assert!(!set.matches(&domain("x"), 8081));
        assert!(!set.matches(&domain("x"), 8442));

        // Version 1 also accepted.
        let v1 = r#"{"version":1,"rules":[{"domain":["a.test"]}]}"#;
        assert!(convert_to_rrs(v1).is_ok());
    }

    #[test]
    fn invalid_json_and_versions_are_rejected() {
        assert!(convert_to_rrs("{not json").is_err());
        assert!(convert_to_rrs(r#"{"version":4,"rules":[]}"#).is_err());
        assert!(convert_to_rrs(r#"{"version":0,"rules":[]}"#).is_err());
        assert!(convert_to_rrs(r#"{"rules":[]}"#).is_err());
        assert!(convert_to_rrs(r#"{"version":1}"#).is_err());
        assert!(convert_to_rrs(r#"{"version":1,"rules":[{"port":"bad"}]}"#).is_err());
        // Version 3 and nested logical rules are accepted.
        let v3 = r#"{"version":3,"rules":[{"type":"logical","rules":[{"domain":"a.test","domain_suffix":".b.test"}]}]}"#;
        let (bytes, report) = convert_to_rrs(v3).unwrap();
        assert_eq!(report.accepted, 2);
        let set = RuleSet::from_bytes(&bytes).unwrap();
        assert!(set.matches(&domain("a.test"), 443));
        assert!(set.matches(&domain("sub.b.test"), 443));
        // Empty text produces a valid empty rule set.
        let (bytes, report) = convert_to_rrs("\n# only comments\n").unwrap();
        assert_eq!(report.accepted, 0);
        assert!(RuleSet::from_bytes(&bytes).is_ok());
        assert!(validate_domain_entry("Exact.COM").is_ok());
        assert!(validate_keyword_entry("ADS").is_ok());
    }

    #[test]
    fn mainstream_formats_surge_qx_geosite_adguard_hosts_and_rrs() {
        let raw = r#"
; Quantumult X / Surge / Clash with policy targets
HOST,qx-exact.example.com,PROXY
HOST-SUFFIX,qx-suffix.example.org,DIRECT
HOST-KEYWORD,qxkey,REJECT
IP6-CIDR,2001:db8:1::/48,DIRECT,no-resolve
DOMAIN-SUFFIX,surge.example.net,Proxy,force-remote-dns
DEST-PORT,8443,PROXY
# v2fly domain-list-community
full:v2-exact.example.com @cn
domain:v2-suffix.example.com @cn
keyword:v2key
# AdGuard / EasyList
||ad.example.org^
# Hosts
0.0.0.0 tracker.example.net
127.0.0.1 localhost
"#;
        let (bytes, report) = convert_to_rrs(raw).unwrap();
        assert_eq!(report.accepted, 11);
        let set = RuleSet::from_bytes(&bytes).unwrap();
        assert!(set.matches(&domain("qx-exact.example.com"), 443));
        assert!(set.matches(&domain("www.qx-suffix.example.org"), 443));
        assert!(set.matches(&domain("myqxkey.test"), 443));
        assert!(set.matches(&ip("2001:db8:1::42"), 443));
        assert!(set.matches(&domain("api.surge.example.net"), 443));
        assert!(set.matches(&domain("any.test"), 8443));
        assert!(set.matches(&domain("v2-exact.example.com"), 443));
        assert!(set.matches(&domain("sub.v2-suffix.example.com"), 443));
        assert!(set.matches(&domain("hasv2key.test"), 443));
        assert!(set.matches(&domain("sub.ad.example.org"), 443));
        assert!(set.matches(&domain("tracker.example.net"), 443));
        assert!(!set.matches(&domain("localhost"), 443));

        // Raw .rrs passthrough works.
        let (roundtrip, rt_report) = convert_bytes_to_rrs(&bytes).unwrap();
        assert_eq!(roundtrip, bytes);
        assert_eq!(rt_report.bytes, bytes.len());
    }
}
