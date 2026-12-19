//! Mobile builds support built-in compiled `.rrs` rule sets (such as `cn-direct`);
//! user-persisted `.rrs` files remain desktop-only for now.
use rill::router::{RuleSet, RuleSpec, builtin_rule_set_bytes, encode_base64};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::Arc,
};

pub fn load_referenced(
    _data_dir: &Path,
    rules: &[RuleSpec],
) -> Result<(HashMap<String, Arc<RuleSet>>, Value), String> {
    let mut seen = HashSet::new();
    let mut sets = HashMap::new();
    let mut encoded = serde_json::Map::new();
    for spec in rules {
        if !spec.kind.eq_ignore_ascii_case("RULE-SET") {
            continue;
        }
        if !seen.insert(spec.payload.clone()) {
            continue;
        }
        let Some(bytes) = builtin_rule_set_bytes(&spec.payload) else {
            return Err(format!(
                "rule set {} is not supported on mobile",
                spec.payload
            ));
        };
        let set = RuleSet::from_bytes(bytes)
            .map_err(|error| format!("invalid rule set {}: {error}", spec.payload))?;
        encoded.insert(spec.payload.clone(), Value::String(encode_base64(bytes)));
        sets.insert(spec.payload.clone(), Arc::new(set));
    }
    Ok((sets, Value::Object(encoded)))
}
