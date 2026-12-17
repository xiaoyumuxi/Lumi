//! Local composition only: a preset selects capabilities, never code or secrets.
use pico_args::Arguments;
use serde::Deserialize;
use std::{fs::File, io::Read};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preset {
    name: String,
    modules: Vec<String>,
}

fn valid_id(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn resolve(mut args: Arguments) -> Result<(String, Arguments), &'static str> {
    let inbound: Option<String> = args
        .opt_value_from_str("--inbound")
        .map_err(|_| "invalid inbound")?;
    let path: Option<String> = args
        .opt_value_from_str("--preset")
        .map_err(|_| "invalid preset path")?;
    let Some(path) = path else {
        let name = inbound.unwrap_or_else(|| "socks5".into());
        if !valid_id(&name) {
            return Err("invalid inbound");
        }
        return Ok((format!("inbound.{name}"), args));
    };
    if inbound.is_some() {
        return Err("preset already selects an inbound");
    }
    let bad = "invalid preset: expected one inbound and one outbound";
    let file = File::open(&path).map_err(|_| "cannot read preset")?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(bad);
    }
    let mut data = Vec::new();
    file.take(65537).read_to_end(&mut data).map_err(|_| bad)?;
    if data.len() > 65536 {
        return Err(bad);
    }
    let preset: Preset = serde_json::from_slice(&data).map_err(|_| bad)?;
    if preset.name.trim().is_empty() || preset.modules.len() != 2 {
        return Err(bad);
    }
    let find = |prefix: &str| {
        preset
            .modules
            .iter()
            .find_map(|s| s.strip_prefix(prefix))
            .filter(|s| valid_id(s))
            .ok_or(bad)
    };
    let input = find("inbound.")?;
    let output = find("outbound.")?;
    let mut options = args.finish();
    options.insert(0, output.into());
    Ok((format!("inbound.{input}"), Arguments::from_vec(options)))
}

#[cfg(test)]
#[test]
fn mixed_flag_and_preset_select_the_same_route() {
    let preset = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        preset.path(),
        r#"{"name":"local","modules":["outbound.direct","inbound.mixed"]}"#,
    )
    .unwrap();
    for options in [
        vec!["--inbound".into(), "mixed".into(), "direct".into()],
        vec!["--preset".into(), preset.path().into()],
    ] {
        let (root, mut args) = resolve(Arguments::from_vec(options)).unwrap();
        assert_eq!(root, "inbound.mixed");
        assert_eq!(args.subcommand().unwrap().as_deref(), Some("direct"));
        assert!(args.finish().is_empty());
    }
}
