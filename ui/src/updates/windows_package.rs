//! Shared by the packaged UI and the Windows launcher. An update request is
//! valid only for this launch, and must be verified again by the installer.
use nsh_updater::{Available, Config, Download};
use std::{
    fs,
    io::{self, Read, Write},
    os::windows::fs::MetadataExt,
    path::Path,
};

pub const SESSION: &str = "LUMI_UPDATE_SESSION";
pub const LIMIT: u64 = 512 << 20;
// NSH hashes the entire directory and swaps every entry. Only these files
// belong to the Windows payload. Inno and user files are not part of it.
pub const FILES: &[&str] = &[
    "Lumi.exe",
    "Lumi-ui.exe",
    "lumi-core.exe",
    "rill.exe",
    "lumi-tailscale.exe",
    "lumi-tun-helper.exe",
    "dxcompiler.dll",
    "dxcompiler.LICENSE-LLVM.txt",
    "dxcompiler.LICENSE-MIT.txt",
    "dxcompiler.LICENSE-MS.txt",
    "nsh/icon.ico",
    "nsh/app.json",
    "nsh/assets/nsh-updater.json",
    "wintun/LICENSE.txt",
    "wintun/amd64/wintun.dll",
];

pub fn check_layout(root: &Path) -> io::Result<()> {
    for (dir, is_dir) in ["", "nsh", "nsh/assets", "wintun", "wintun/amd64"]
        .into_iter()
        .map(|p| (p, true))
        .chain(FILES.iter().map(|p| (*p, false)))
    {
        let meta = fs::symlink_metadata(root.join(dir))?;
        if meta.file_attributes() & 0x400 != 0
            || meta.is_dir() != is_dir
            || (!is_dir && (!meta.is_file() || meta.len() == 0))
        {
            return Err(io::Error::other(format!("Invalid package entry: {dir}")));
        }
    }
    Ok(())
}

pub fn pinned(config: &Config) -> bool {
    let project: serde_json::Value =
        serde_json::from_str(include_str!("../../../nsh.json")).unwrap();
    config.id == project["id"]
        && config.version == project["version"]
        && config.github.is_some()
        && config.github.as_deref() == project["updater"]["github"].as_str()
        && config.public_key.is_some()
        && config.public_key.as_deref() == project["updater"]["publicKey"].as_str()
}

pub fn verify(config: &Config, json: &[u8], sig: &[u8]) -> io::Result<Option<Available>> {
    if config.public_key.is_none() || json.len() > 1 << 20 || sig.len() > 4096 {
        return Err(io::Error::other("Invalid update metadata"));
    }
    let offer = config
        .check(json, Some(sig), &nsh_updater::platform())
        .map_err(io::Error::other)?;
    let manifest: serde_json::Value = serde_json::from_slice(json)?;
    if manifest["id"] != config.id
        || offer.as_ref().is_some_and(|a| {
            !matches!(a.size, Some(1..=LIMIT)) || a.sha256.as_ref().is_none_or(|h| h.len() != 64)
        })
    {
        return Err(io::Error::other("Invalid signed Windows release"));
    }
    Ok(offer)
}

pub fn checked_copy(
    mut src: impl Read,
    mut dest: impl Write,
    hash: &str,
    size: Option<u64>,
) -> io::Result<()> {
    let mut check = Download::new(hash, size);
    let mut chunk = [0; 65536];
    loop {
        let n = src.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if check.update(&chunk[..n]).map_err(io::Error::other)? > LIMIT {
            return Err(io::Error::other("Update exceeds size limit"));
        }
        dest.write_all(&chunk[..n])?;
    }
    check.finish().map_err(io::Error::other)?;
    dest.flush()
}
