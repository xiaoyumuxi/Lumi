use serde::de::{value::MapAccessDeserializer, DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::{HashMap, HashSet};
use std::{fmt, marker::PhantomData};

const MAX_FILES: usize = 20_000;
const MAX_FILE_SIZE: u64 = 512 << 20;
const MAX_TOTAL: u64 = 2 << 30;

// Serde also accepts positional arrays for structs. The wire format requires
// objects, including for nested files and packages. Keep duplicate-field checks.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(ObjectVisitor(PhantomData))
    }
}

pub fn parse_object<T: DeserializeOwned>(raw: &[u8]) -> Option<T> {
    Some(serde_json::from_slice::<Object<T>>(raw).ok()?.0)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    path: String,
    mode: u32,
    size: u64,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    name: String,
    size: u64,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delta {
    from: String,
    name: String,
    size: u64,
    sha256: String,
    bases: Option<HashMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    schema: u32,
    app: String,
    version: String,
    platform: String,
    root: String,
    files: Vec<Object<File>>,
    full: Object<Package>,
    delta: Option<Object<Delta>>,
}

fn version(s: &str) -> Option<[u64; 3]> {
    let mut parts = s.split('.');
    let mut result = [0; 3];
    for n in &mut result {
        let part = parts.next()?;
        *n = part.parse().ok()?;
        if *n >= 1 << 53 || n.to_string() != part {
            return None;
        }
    }
    parts.next().is_none().then_some(result)
}

fn valid_sum(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_path(path: &str) -> bool {
    path.len() <= 1024
        && !path.contains(['\\', ':', '\0'])
        && path
            .split('/')
            .all(|s| !s.is_empty() && !s.ends_with(['.', ' ']))
}

// Match Go's simple Unicode lowercase mapping (no contextual final sigma).
fn path_key(path: &str) -> String {
    path.chars()
        .map(|c| c.to_lowercase().next().unwrap())
        .collect()
}

fn valid_package(name: &str, expected: &str, size: u64, sum: &str) -> bool {
    name == expected && (1..=MAX_TOTAL).contains(&size) && valid_sum(sum)
}

impl Manifest {
    pub fn valid(&self) -> bool {
        let root = match self.platform.as_str() {
            "macOS-arm64" => "Lumi.app",
            "Windows-x64" => "Lumi",
            _ => return false,
        };
        if self.schema != 1
            || self.app != "io.github.xiaoyumuxi.lumi"
            || self.root != root
            || !(1..=MAX_FILES).contains(&self.files.len())
        {
            return false;
        }
        let Some(current) = version(&self.version) else {
            return false;
        };
        let mut seen = HashSet::with_capacity(self.files.len());
        let mut total = 0;
        for Object(file) in &self.files {
            if !valid_path(&file.path)
                || !seen.insert(path_key(&file.path))
                || !matches!(file.mode, 0o644 | 0o755)
                || file.size > MAX_FILE_SIZE
                || !valid_sum(&file.sha256)
            {
                return false;
            }
            total += file.size;
            if total > MAX_TOTAL {
                return false;
            }
        }
        for path in &seen {
            if path
                .match_indices('/')
                .any(|(i, _)| seen.contains(&path[..i]))
            {
                return false;
            }
        }
        let prefix = format!("Lumi-{}-{}", self.version, self.platform);
        let Object(full) = &self.full;
        if !valid_package(
            &full.name,
            &format!("{prefix}.update.zip"),
            full.size,
            &full.sha256,
        ) {
            return false;
        }
        if let Some(Object(delta)) = &self.delta {
            let Some(from) = version(&delta.from) else {
                return false;
            };
            if from >= current
                || !valid_package(
                    &delta.name,
                    &format!("{prefix}.from-{}.update.zip", delta.from),
                    delta.size,
                    &delta.sha256,
                )
            {
                return false;
            }
            if let Some(bases) = &delta.bases {
                for (path, sum) in bases {
                    if !valid_path(path) || !seen.contains(&path_key(path)) || !valid_sum(sum) {
                        return false;
                    }
                }
            }
        }
        true
    }
}
