//! Mobile builds do not persist `.rrs` rule sets; config parsing shares the
//! desktop config module and only needs this boundary to compile.
use rill::router::{RuleSet, RuleSpec};
use serde_json::{Value, json};
use std::{collections::HashMap, path::Path, sync::Arc};

pub fn load_referenced(
    _data_dir: &Path,
    rules: &[RuleSpec],
) -> Result<(HashMap<String, Arc<RuleSet>>, Value), String> {
    if rules
        .iter()
        .any(|spec| spec.kind.eq_ignore_ascii_case("RULE-SET"))
    {
        return Err("rule sets are not supported on mobile".to_string());
    }
    Ok((HashMap::new(), json!({})))
}
