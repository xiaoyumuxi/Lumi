//! Persistent `.rrs` rule-set storage under `<data_dir>/rulesets/<name>.rrs`
//! plus built-in compiled `.rrs` rule sets and remote URL auto-conversion.
//! Names are strictly validated so callers can never escape the directory.
use reqwest::{Url, blocking::Client, redirect::Policy};
use rill::router::{
    MAX_RRS_BYTES, RuleSet, RuleSpec, builtin_rule_set_bytes, builtin_rule_set_summaries,
    compress_rrs, convert_bytes_to_rrs, convert_to_rrs, decode_base64, encode_base64,
    is_builtin_rule_set,
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs, io,
    io::{Read, Write},
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const REMOTE_LIMIT: usize = 8 * 1024 * 1024;
const FETCH_ERR: &str = "无法下载远程规则集（仅支持 HTTPS 链接）";
const USER_AGENT: &str = "clash-verge/v2.0.3";

/// Rule-set names are dot-files-free, traversal-free ASCII file stems.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn rulesets_dir(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("rulesets")
}

fn rule_set_path(data_dir: &Path, name: &str) -> Result<std::path::PathBuf, String> {
    if !valid_name(name) {
        return Err("invalid rule set name".into());
    }
    Ok(rulesets_dir(data_dir).join(format!("{name}.rrs")))
}

fn meta_path(data_dir: &Path, name: &str) -> std::path::PathBuf {
    rulesets_dir(data_dir).join(format!("{name}.meta.json"))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn read_meta(data_dir: &Path, name: &str) -> Option<Value> {
    let raw = fs::read_to_string(meta_path(data_dir, name)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_meta(data_dir: &Path, name: &str, meta: &Value) -> Result<(), String> {
    let dir = rulesets_dir(data_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create rulesets directory: {e}"))?;
    let path = meta_path(data_dir, name);
    let mut tmp = tempfile::NamedTempFile::new_in(&dir)
        .map_err(|e| format!("cannot create temporary file: {e}"))?;
    tmp.write_all(meta.to_string().as_bytes())
        .map_err(|e| format!("cannot write rule set metadata: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("cannot sync rule set metadata: {e}"))?;
    tmp.persist(&path)
        .map_err(|e| format!("cannot replace rule set metadata: {}", e.error))?;
    Ok(())
}

fn remove_meta(data_dir: &Path, name: &str) {
    let _ = fs::remove_file(meta_path(data_dir, name));
}

fn summary(name: &str, stats: &rill::router::RrsStats, meta: Option<&Value>) -> Value {
    let mut out = json!({
        "name": name,
        "builtin": false,
        "bytes": stats.total_bytes,
        "memoryBytes": stats.memory_bytes,
        "exactDomains": stats.exact_domains,
        "domainSuffixes": stats.domain_suffixes,
        "domainKeywords": stats.domain_keywords,
        "ipv4Ranges": stats.ipv4_ranges,
        "ipv6Ranges": stats.ipv6_ranges,
        "portRanges": stats.port_ranges,
    });
    if let Some(meta) = meta {
        if let Some(url) = meta["sourceUrl"].as_str() {
            out["sourceUrl"] = json!(url);
        }
        if let Some(ts) = meta["updatedAt"].as_u64() {
            out["updatedAt"] = json!(ts);
        }
    }
    out
}

/// Persist a rule set zstd-compressed; returns the on-disk size.
fn atomic_write(data_dir: &Path, name: &str, bytes: &[u8]) -> Result<usize, String> {
    let bytes = compress_rrs(bytes).map_err(str::to_string)?;
    let bytes = bytes.as_slice();
    let dir = rulesets_dir(data_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create rulesets directory: {e}"))?;
    let path = dir.join(format!("{name}.rrs"));
    let mut tmp = tempfile::NamedTempFile::new_in(&dir)
        .map_err(|e| format!("cannot create temporary file: {e}"))?;
    tmp.write_all(bytes)
        .map_err(|e| format!("cannot write rule set: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("cannot sync rule set: {e}"))?;
    tmp.persist(&path)
        .map_err(|e| format!("cannot replace rule set: {}", e.error))?;
    Ok(bytes.len())
}

/// List built-in and persisted `.rrs` files as compact summaries; corrupt files are skipped.
pub fn list(data_dir: &Path) -> Vec<Value> {
    let mut items = builtin_rule_set_summaries();
    let entries = match fs::read_dir(rulesets_dir(data_dir)) {
        Ok(entries) => entries,
        Err(_) => return items,
    };
    let mut user_items = Vec::new();
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path
            .file_name()
            .and_then(|value| value.to_str())
            .and_then(|value| value.strip_suffix(".rrs"))
        else {
            continue;
        };
        if !valid_name(name) || is_builtin_rule_set(name) {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("lumi: warn: cannot read rule set {name}: {error}");
                continue;
            }
        };
        match RuleSet::from_bytes(&bytes) {
            Ok(set) => {
                let meta = read_meta(data_dir, name);
                user_items.push(summary(name, &set.stats(), meta.as_ref()));
            }
            Err(error) => {
                eprintln!("lumi: warn: skipping corrupt rule set {name}: {error}");
            }
        }
    }
    user_items.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    items.extend(user_items);
    items
}

/// Compile an external rule-set document (Clash text/YAML, Surge, Quantumult X,
/// v2fly geosite, AdGuard, hosts, or sing-box JSON) to `.rrs` and persist it atomically.
pub fn save_from_source(data_dir: &Path, name: &str, source: &str) -> Result<Value, String> {
    if !valid_name(name) {
        return Err("invalid rule set name".into());
    }
    if is_builtin_rule_set(name) {
        return Err("内置规则集名称不可覆盖".into());
    }
    let (bytes, report) = convert_to_rrs(source)?;
    if bytes.len() > MAX_RRS_BYTES {
        return Err("rule set too large".into());
    }
    let size = atomic_write(data_dir, name, &bytes)?;
    remove_meta(data_dir, name);
    let mut out = report.to_json();
    out["bytes"] = json!(size);
    out["name"] = json!(name);
    out["builtin"] = json!(false);
    Ok(out)
}

fn allowed_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}

/// Download a remote HTTPS rule set (Clash YAML, sing-box JSON, Surge/QX/v2fly/AdGuard,
/// or precompiled `.rrs`), auto-convert to `.rrs`, and persist atomically with source metadata.
/// Blocking: call on a blocking worker thread, never directly on a Tokio async task.
pub fn fetch_and_save_from_url(data_dir: &Path, name: &str, link: &str) -> Result<Value, String> {
    if !valid_name(name) {
        return Err("invalid rule set name".into());
    }
    if is_builtin_rule_set(name) {
        return Err("内置规则集名称不可覆盖".into());
    }
    let url = Url::parse(link.trim()).map_err(|_| FETCH_ERR.to_string())?;
    if !allowed_url(&url) {
        return Err(FETCH_ERR.into());
    }
    let canonical_url = url.to_string();
    let client = Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .no_proxy()
        .referer(false)
        .timeout(Duration::from_secs(25))
        .redirect(Policy::custom(|attempt| {
            if attempt.previous().len() > 5 || !allowed_url(attempt.url()) {
                attempt.error(FETCH_ERR)
            } else {
                attempt.follow()
            }
        }))
        .build()
        .map_err(|_| FETCH_ERR.to_string())?;
    let response = client
        .get(url)
        .header(reqwest::header::USER_AGENT, USER_AGENT)
        .send()
        .map_err(|_| FETCH_ERR.to_string())?;
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|n| n > REMOTE_LIMIT as u64)
    {
        return Err(FETCH_ERR.into());
    }
    let mut raw = Vec::new();
    response
        .take((REMOTE_LIMIT + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| FETCH_ERR.to_string())?;
    if raw.len() > REMOTE_LIMIT {
        return Err("远程规则集体积超过 8 MiB 限制".into());
    }
    let (bytes, report) = convert_bytes_to_rrs(&raw)?;
    if bytes.len() > MAX_RRS_BYTES {
        return Err("rule set too large".into());
    }
    let size = atomic_write(data_dir, name, &bytes)?;
    let updated_at = now_ms();
    write_meta(
        data_dir,
        name,
        &json!({
            "sourceUrl": canonical_url,
            "updatedAt": updated_at,
        }),
    )?;
    let mut out = report.to_json();
    out["name"] = json!(name);
    out["builtin"] = json!(false);
    out["bytes"] = json!(size);
    out["sourceUrl"] = json!(canonical_url);
    out["updatedAt"] = json!(updated_at);
    Ok(out)
}

/// Read the saved remote source URL for a persisted rule set, if any.
pub fn source_url(data_dir: &Path, name: &str) -> Result<Option<String>, String> {
    if !valid_name(name) {
        return Err("invalid rule set name".into());
    }
    if is_builtin_rule_set(name) {
        return Err("内置规则集无需远程更新".into());
    }
    Ok(read_meta(data_dir, name).and_then(|m| m["sourceUrl"].as_str().map(str::to_owned)))
}

/// Validate raw `.rrs` bytes supplied as base64 and persist them atomically.
pub fn save_from_base64(data_dir: &Path, name: &str, b64: &str) -> Result<Value, String> {
    if !valid_name(name) {
        return Err("invalid rule set name".into());
    }
    if is_builtin_rule_set(name) {
        return Err("内置规则集名称不可覆盖".into());
    }
    if b64.len() > MAX_RRS_BYTES * 2 {
        return Err("rule set too large".into());
    }
    let bytes = decode_base64(b64).map_err(str::to_string)?;
    if bytes.len() > MAX_RRS_BYTES {
        return Err("rule set too large".into());
    }
    let set = RuleSet::from_bytes(&bytes).map_err(|error| format!("invalid rule set: {error}"))?;
    // Persist in the current format so legacy v1 uploads get the compact encoding.
    let bytes = set.to_bytes().map_err(str::to_string)?;
    let size = atomic_write(data_dir, name, &bytes)?;
    remove_meta(data_dir, name);
    let mut stats = set.stats();
    stats.total_bytes = size;
    Ok(summary(name, &stats, None))
}

/// Delete one persisted rule set.
pub fn delete(data_dir: &Path, name: &str) -> Result<(), String> {
    if is_builtin_rule_set(name) {
        return Err("内置规则集不可删除".into());
    }
    let path = rule_set_path(data_dir, name)?;
    match fs::remove_file(&path) {
        Ok(()) => {
            remove_meta(data_dir, name);
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err("rule set not found".into()),
        Err(_) => Err("cannot delete rule set".into()),
    }
}

/// Load only the rule sets referenced by `RULE-SET` rules (resolving built-in
/// sets first and persisted `.rrs` files second). Returns both the in-memory
/// compiled sets for `RulePlan::compile` and the compact base64 document sent
/// to the worker.
pub fn load_referenced(
    data_dir: &Path,
    rules: &[RuleSpec],
) -> Result<(HashMap<String, Arc<RuleSet>>, Value), String> {
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    for spec in rules {
        if !spec.kind.eq_ignore_ascii_case("RULE-SET") {
            continue;
        }
        if !valid_name(&spec.payload) {
            return Err(format!("invalid rule set name: {}", spec.payload));
        }
        if seen.insert(spec.payload.clone()) {
            names.push(spec.payload.clone());
        }
    }
    let mut sets = HashMap::with_capacity(names.len());
    let mut encoded = serde_json::Map::with_capacity(names.len());
    for name in names {
        if let Some(bytes) = builtin_rule_set_bytes(&name) {
            let set = RuleSet::from_bytes(bytes)
                .map_err(|error| format!("invalid rule set {name}: {error}"))?;
            encoded.insert(name.clone(), Value::String(encode_base64(bytes)));
            sets.insert(name, Arc::new(set));
            continue;
        }
        let path = rulesets_dir(data_dir).join(format!("{name}.rrs"));
        let bytes = fs::read(&path).map_err(|_| format!("missing rule set: {name}"))?;
        if bytes.len() > MAX_RRS_BYTES {
            return Err(format!("rule set too large: {name}"));
        }
        let set = RuleSet::from_bytes(&bytes)
            .map_err(|error| format!("invalid rule set {name}: {error}"))?;
        encoded.insert(name.clone(), Value::String(encode_base64(&bytes)));
        sets.insert(name, Arc::new(set));
    }
    Ok((sets, Value::Object(encoded)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rill::router::RrsBuilder;

    const SOURCE: &str = "\
# sample rule set
DOMAIN-SUFFIX,blocked.invalid
DOMAIN,exact.invalid
DOMAIN-KEYWORD,ads
IP-CIDR,192.0.2.0/24,no-resolve
IP-CIDR6,2001:db8::/32
DST-PORT,443-445
";

    #[test]
    fn validates_names_against_traversal() {
        for good in ["a", "cn", "a-b_c.d", "A1", &"a".repeat(128)] {
            assert!(valid_name(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "../escape",
            "a/b",
            "a\\b",
            "a..b",
            "a b",
            "规则",
            &"a".repeat(129),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
        let dir = tempfile::tempdir().unwrap();
        for bad in ["../escape", "a/b", ".hidden", ".."] {
            assert!(save_from_source(dir.path(), bad, SOURCE).is_err());
            assert!(save_from_base64(dir.path(), bad, "AAAA").is_err());
            assert!(delete(dir.path(), bad).is_err());
        }
        // Built-in rule set is always listed and protected from overwrite/delete.
        let listed = list(dir.path());
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["name"], rill::router::BUILTIN_CN_DIRECT_SET);
        assert_eq!(listed[0]["builtin"], true);
        assert!(save_from_source(dir.path(), rill::router::BUILTIN_CN_DIRECT_SET, SOURCE).is_err());
        assert!(delete(dir.path(), rill::router::BUILTIN_CN_DIRECT_SET).is_err());
    }

    #[test]
    fn source_compile_list_reference_and_delete_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let saved = save_from_source(dir.path(), "blocked", SOURCE).unwrap();
        assert_eq!(saved["name"], "blocked");
        assert_eq!(saved["accepted"], 6);
        assert_eq!(saved["skipped"], 0);
        assert!(saved["bytes"].as_u64().unwrap() > 0);
        assert!(dir.path().join("rulesets/blocked.rrs").is_file());

        let listed = list(dir.path());
        assert_eq!(listed.len(), 2);
        let blocked = listed.iter().find(|v| v["name"] == "blocked").unwrap();
        assert_eq!(blocked["exactDomains"], 1);
        assert_eq!(blocked["domainSuffixes"], 1);
        assert_eq!(blocked["domainKeywords"], 1);
        assert_eq!(blocked["ipv4Ranges"], 1);
        assert_eq!(blocked["ipv6Ranges"], 1);
        assert_eq!(blocked["portRanges"], 1);
        assert_eq!(blocked["bytes"], saved["bytes"]);

        let rules = vec![
            RuleSpec::new("RULE-SET", "blocked", "REJECT"),
            RuleSpec::new("DOMAIN", "unused.invalid", "DIRECT"),
        ];
        let (sets, encoded) = load_referenced(dir.path(), &rules).unwrap();
        assert_eq!(sets.len(), 1);
        assert!(sets.contains_key("blocked"));
        let b64 = encoded["blocked"].as_str().unwrap();
        assert_eq!(
            RuleSet::from_bytes(&decode_base64(b64).unwrap())
                .unwrap()
                .stats(),
            RuleSet::from_bytes(&fs::read(dir.path().join("rulesets/blocked.rrs")).unwrap())
                .unwrap()
                .stats()
        );

        // Unreferenced sets are never loaded or sent to the worker.
        save_from_source(dir.path(), "other", "DOMAIN-SUFFIX,other.invalid\n").unwrap();
        let (sets, encoded) = load_referenced(dir.path(), &rules).unwrap();
        assert_eq!(sets.len(), 1);
        assert!(encoded.get("other").is_none());
        assert_eq!(list(dir.path()).len(), 3);

        // Built-in rule set resolves without any file on disk.
        let cn_rules = vec![RuleSpec::new(
            "RULE-SET",
            rill::router::BUILTIN_CN_DIRECT_SET,
            "DIRECT",
        )];
        let (cn_sets, cn_encoded) = load_referenced(dir.path(), &cn_rules).unwrap();
        assert!(cn_sets.contains_key(rill::router::BUILTIN_CN_DIRECT_SET));
        assert!(cn_encoded[rill::router::BUILTIN_CN_DIRECT_SET].is_string());

        delete(dir.path(), "blocked").unwrap();
        assert!(!dir.path().join("rulesets/blocked.rrs").exists());
        assert!(load_referenced(dir.path(), &rules).is_err());
        assert_eq!(
            delete(dir.path(), "blocked").unwrap_err(),
            "rule set not found"
        );
    }

    #[test]
    fn base64_validation_rejects_corrupt_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let mut builder = RrsBuilder::new();
        builder.add_domain_suffix("set.invalid").unwrap();
        let bytes = builder.compile().unwrap();
        let saved = save_from_base64(dir.path(), "good", &encode_base64(&bytes)).unwrap();
        assert_eq!(saved["name"], "good");
        assert_eq!(saved["domainSuffixes"], 1);

        assert!(save_from_base64(dir.path(), "bad", "!!!!").is_err());
        assert!(save_from_base64(dir.path(), "bad", &encode_base64(b"not rrs")).is_err());
        // Corrupted but checksum-shaped file is rejected without writing.
        assert!(!dir.path().join("rulesets/bad.rrs").exists());
        assert_eq!(list(dir.path()).len(), 2);
    }

    #[test]
    fn list_skips_corrupt_files_and_missing_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(list(dir.path()).len(), 1);
        save_from_source(dir.path(), "ok", "DOMAIN-SUFFIX,ok.invalid\n").unwrap();
        fs::write(dir.path().join("rulesets/broken.rrs"), b"garbage").unwrap();
        fs::write(dir.path().join("rulesets/ignored.txt"), b"garbage").unwrap();
        fs::write(dir.path().join("rulesets/..hidden.rrs"), b"garbage").unwrap();
        let listed = list(dir.path());
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().any(|v| v["name"] == "ok"));
    }

    #[test]
    fn load_referenced_reports_missing_sets() {
        let dir = tempfile::tempdir().unwrap();
        let rules = vec![RuleSpec::new("RULE-SET", "missing", "REJECT")];
        assert_eq!(
            load_referenced(dir.path(), &rules).unwrap_err(),
            "missing rule set: missing"
        );
        let rules = vec![RuleSpec::new("RULE-SET", "../bad", "REJECT")];
        assert!(load_referenced(dir.path(), &rules).is_err());
        assert!(load_referenced(dir.path(), &[]).unwrap().0.is_empty());
    }
}
