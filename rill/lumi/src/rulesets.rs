//! Persistent `.rrs` rule-set storage under `<data_dir>/rulesets/<name>.rrs`.
//! Names are strictly validated so callers can never escape the directory.
use rill::router::{
    MAX_RRS_BYTES, RuleSet, RuleSpec, convert_to_rrs, decode_base64, encode_base64,
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs, io,
    io::Write,
    path::Path,
    sync::Arc,
};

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

fn summary(name: &str, stats: &rill::router::RrsStats) -> Value {
    json!({
        "name": name,
        "bytes": stats.total_bytes,
        "exactDomains": stats.exact_domains,
        "domainSuffixes": stats.domain_suffixes,
        "domainKeywords": stats.domain_keywords,
        "ipv4Ranges": stats.ipv4_ranges,
        "ipv6Ranges": stats.ipv6_ranges,
        "portRanges": stats.port_ranges,
    })
}

fn atomic_write(data_dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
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
    Ok(())
}

/// List valid `.rrs` files as compact summaries; corrupt files are skipped.
pub fn list(data_dir: &Path) -> Vec<Value> {
    let entries = match fs::read_dir(rulesets_dir(data_dir)) {
        Ok(entries) => entries,
        Err(_) => return Vec::new(),
    };
    let mut items = Vec::new();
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
        if !valid_name(name) {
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
            Ok(set) => items.push(summary(name, &set.stats())),
            Err(error) => {
                eprintln!("lumi: warn: skipping corrupt rule set {name}: {error}");
            }
        }
    }
    items.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    items
}

/// Compile an external rule-set document (Clash text/YAML or sing-box JSON)
/// to `.rrs` and persist it atomically.
pub fn save_from_source(data_dir: &Path, name: &str, source: &str) -> Result<Value, String> {
    if !valid_name(name) {
        return Err("invalid rule set name".into());
    }
    let (bytes, report) = convert_to_rrs(source)?;
    if bytes.len() > MAX_RRS_BYTES {
        return Err("rule set too large".into());
    }
    atomic_write(data_dir, name, &bytes)?;
    let mut out = report.to_json();
    out["name"] = json!(name);
    Ok(out)
}

/// Validate raw `.rrs` bytes supplied as base64 and persist them atomically.
pub fn save_from_base64(data_dir: &Path, name: &str, b64: &str) -> Result<Value, String> {
    if !valid_name(name) {
        return Err("invalid rule set name".into());
    }
    if b64.len() > MAX_RRS_BYTES * 2 {
        return Err("rule set too large".into());
    }
    let bytes = decode_base64(b64).map_err(str::to_string)?;
    if bytes.len() > MAX_RRS_BYTES {
        return Err("rule set too large".into());
    }
    let set = RuleSet::from_bytes(&bytes).map_err(|error| format!("invalid rule set: {error}"))?;
    atomic_write(data_dir, name, &bytes)?;
    Ok(summary(name, &set.stats()))
}

/// Delete one persisted rule set.
pub fn delete(data_dir: &Path, name: &str) -> Result<(), String> {
    let path = rule_set_path(data_dir, name)?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err("rule set not found".into()),
        Err(_) => Err("cannot delete rule set".into()),
    }
}

/// Load only the rule sets referenced by `RULE-SET` rules. Returns both the
/// in-memory compiled sets for `RulePlan::compile` and the compact base64
/// document sent to the worker.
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
        assert!(list(dir.path()).is_empty());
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
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["name"], "blocked");
        assert_eq!(listed[0]["exactDomains"], 1);
        assert_eq!(listed[0]["domainSuffixes"], 1);
        assert_eq!(listed[0]["domainKeywords"], 1);
        assert_eq!(listed[0]["ipv4Ranges"], 1);
        assert_eq!(listed[0]["ipv6Ranges"], 1);
        assert_eq!(listed[0]["portRanges"], 1);
        assert_eq!(listed[0]["bytes"], saved["bytes"]);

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
        assert_eq!(list(dir.path()).len(), 2);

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
        assert_eq!(list(dir.path()).len(), 1);
    }

    #[test]
    fn list_skips_corrupt_files_and_missing_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(list(dir.path()).is_empty());
        save_from_source(dir.path(), "ok", "DOMAIN-SUFFIX,ok.invalid\n").unwrap();
        fs::write(dir.path().join("rulesets/broken.rrs"), b"garbage").unwrap();
        fs::write(dir.path().join("rulesets/ignored.txt"), b"garbage").unwrap();
        fs::write(dir.path().join("rulesets/..hidden.rrs"), b"garbage").unwrap();
        let listed = list(dir.path());
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["name"], "ok");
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
