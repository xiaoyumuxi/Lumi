mod manifest;

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use manifest::Manifest;
use serde::{Deserialize, Serialize};
use std::{env, fs, io::Read, process::ExitCode};
use zeroize::Zeroizing;

const PUBLIC_KEY: &str = "mCLj0VCuR6SJMQNjZllRwJnPYmohi+AzLrTCKVl1B/k=";
const DOMAIN: &[u8] = b"lumi-update-manifest-v1\n";
const MAX_ENVELOPE: usize = 4 << 20;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    manifest: String,
    signature: String,
}

fn message(raw: &[u8]) -> Vec<u8> {
    [DOMAIN, raw].concat()
}

fn sign(raw: &[u8], key: &SigningKey) -> Vec<u8> {
    let envelope = Envelope {
        manifest: STANDARD.encode(raw),
        signature: STANDARD.encode(key.sign(&message(raw)).to_bytes()),
    };
    serde_json::to_vec(&envelope).expect("string fields are JSON serializable")
}

fn verify_with(bytes: &[u8], key: &VerifyingKey) -> Option<Manifest> {
    if bytes.len() > MAX_ENVELOPE {
        return None;
    }
    let envelope: Envelope = manifest::parse_object(bytes)?;
    let raw = STANDARD.decode(envelope.manifest).ok()?;
    let signature = Signature::from_slice(&STANDARD.decode(envelope.signature).ok()?).ok()?;
    key.verify_strict(&message(&raw), &signature).ok()?;
    let manifest: Manifest = manifest::parse_object(&raw)?;
    manifest.valid().then_some(manifest)
}

fn release_key() -> Option<VerifyingKey> {
    let bytes = STANDARD.decode(PUBLIC_KEY).ok()?;
    VerifyingKey::try_from(bytes.as_slice()).ok()
}

fn signing_key(encoded: &str) -> Result<SigningKey, &'static str> {
    let mut seed = Zeroizing::new([0u8; 32]);
    let mut text = Zeroizing::new(encoded.trim().to_owned());
    text.retain(|c| !matches!(c, '\r' | '\n'));
    let len = STANDARD
        .decode_slice(text.as_bytes(), &mut *seed)
        .map_err(|_| "invalid LUMI_UPDATE_KEY")?;
    if len != seed.len() {
        return Err("invalid LUMI_UPDATE_KEY");
    }
    Ok(SigningKey::from_bytes(&seed))
}

fn run() -> Result<(), &'static str> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [input, output] = args.as_slice() else {
        return Err("usage: lumi-updatesign manifest.json envelope.json");
    };
    let encoded =
        Zeroizing::new(env::var("LUMI_UPDATE_KEY").map_err(|_| "invalid LUMI_UPDATE_KEY")?);
    let key = signing_key(&encoded)?;
    let mut raw = Vec::new();
    fs::File::open(input)
        .map_err(|_| "cannot open manifest")?
        .take(MAX_ENVELOPE as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "cannot read manifest")?;
    if raw.len() > MAX_ENVELOPE {
        return Err("manifest too large");
    }
    let envelope = sign(&raw, &key);
    let public = release_key().ok_or("invalid compiled public key")?;
    verify_with(&envelope, &public)
        .ok_or("signed manifest does not verify with the app's public key")?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    use std::io::Write;
    options
        .open(output)
        .and_then(|mut file| file.write_all(&envelope))
        .map_err(|_| "cannot write envelope")
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("lumi-updatesign: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
