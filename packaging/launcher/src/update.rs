//! The supervisor is the last process standing. NSH's stock Windows swap
//! removes *all* non-Inno entries, so use it in a private directory and
//! commit only the known payload files, leaving user data in place.
use crate::package;
use nsh_updater::{Config, install::Installation};
use std::{
    fs::{self, File},
    io::{self, Read},
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    path::Path,
    process::Command,
};
use windows_sys::Win32::System::Threading::CREATE_BREAKAWAY_FROM_JOB;

#[cfg(test)]
mod tests;

const OLD_LAUNCHER: &str = ".lumi-update-previous.exe";
const OLD_RECEIPT: &str = ".lumi-update-previous.sha256";

pub fn cleanup(bin: &Path) {
    // A mapped image may survive until the next launch. Never remove an
    // unrelated file merely because its name looks like an update leftover.
    let old = bin.join(OLD_LAUNCHER);
    let receipt = bin.join(OLD_RECEIPT);
    if !bin.join("Lumi.exe").is_file() {
        return;
    }
    if let Ok(bytes) = read(&receipt, 64)
        && let Ok(hash) = std::str::from_utf8(&bytes)
        && let Ok(image) = File::open(&old)
        && package::checked_copy(image, io::sink(), hash, None).is_ok()
        && fs::remove_file(old).is_ok()
    {
        let _ = fs::remove_file(receipt);
    }
}

fn launch_command(bin: &Path) -> Command {
    let mut command = Command::new(bin.join("Lumi.exe"));
    command
        .current_dir(bin)
        .creation_flags(CREATE_BREAKAWAY_FROM_JOB);
    command
}

pub fn relaunch(bin: &Path) -> io::Result<()> {
    launch_command(bin)
        .spawn()
        .map(drop)
        .map_err(|e| io::Error::other(format!("更新已安装，请手动打开 Lumi：{e}")))
}

fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("Oversized metadata"));
    }
    Ok(bytes)
}

fn config(bin: &Path) -> io::Result<Config> {
    let raw = read(&bin.join("nsh/assets/nsh-updater.json"), 1 << 20)?;
    let config = Config::parse(&raw).map_err(io::Error::other)?;
    let app: serde_json::Value =
        serde_json::from_slice(&read(&bin.join("nsh/app.json"), 1 << 20)?)?;
    if app["id"] != config.id || app["version"] != config.version || app["name"] != "Lumi" {
        return Err(io::Error::other("Package metadata mismatch"));
    }
    Ok(config)
}

pub fn install(bin: &Path, session: &Path) -> io::Result<bool> {
    let ready = session.join("ready");
    if !ready.try_exists()? {
        return Ok(false);
    }
    package::check_layout(bin)?;
    let current = config(bin)?;
    if !package::pinned(&current) || std::env::current_exe()? != bin.join("Lumi.exe") {
        return Err(io::Error::other("Not the expected Lumi installation"));
    }
    apply(bin, &ready, &current)
}

fn apply(bin: &Path, ready: &Path, current: &Config) -> io::Result<bool> {
    let json = read(&ready.join("latest.json"), 1 << 20)?;
    let sig = read(&ready.join("latest.json.sig"), 4096)?;
    let offer = package::verify(current, &json, &sig)?
        .ok_or_else(|| io::Error::other("Not a newer Windows release"))?;
    let (file, hash, size) = if ready.join("delta.tar").try_exists()? {
        let patch = offer
            .delta
            .as_ref()
            .ok_or_else(|| io::Error::other("Wrong patch version"))?;
        ("delta.tar", patch.result.as_str(), None)
    } else {
        (
            "full.zip",
            offer
                .sha256
                .as_deref()
                .ok_or_else(|| io::Error::other("Missing digest"))?,
            offer.size,
        )
    };
    // Copy to private staging while rechecking the digest. The installer
    // never reopens an archive in the UI's writable handoff directory.
    let work = tempfile::Builder::new()
        .prefix(".lumi-update-")
        .tempdir_in(bin)?;
    let archive = work.path().join(file);
    let source = File::options()
        .read(true)
        .share_mode(1)
        .open(ready.join(file))?;
    package::checked_copy(source, File::create_new(&archive)?, hash, size)?;
    let new = work.path().join("payload");
    fs::create_dir(&new)?;
    let exe = new.join("Lumi.exe");
    let staged = Installation::directory(&new, &exe)
        .unwrap()
        .stage(&archive)
        .map_err(io::Error::other)?;
    if staged.finish().map_err(io::Error::other)? != exe {
        return Err(io::Error::other("Wrong launcher"));
    }
    package::check_layout(&new)?;
    let next = config(&new)?;
    if next.id != current.id
        || next.version != offer.version
        || next.github != current.github
        || next.public_key != current.public_key
        || next.build < current.build
    {
        return Err(io::Error::other(
            "Unexpected target application, version or update source",
        ));
    }
    reject_unknown(&new, &new)?;
    let restart = ready.join("restart").try_exists()?;
    commit(bin, work)?;
    Ok(restart)
}

// A future release adding sidecars needs a compatible updater or a manual
// install. Never silently install an incomplete package.
fn reject_unknown(root: &Path, dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let rel = path.strip_prefix(root).unwrap();
        if package::FILES.iter().any(|f| rel == Path::new(f)) {
            continue;
        }
        if !package::FILES.iter().any(|f| Path::new(f).starts_with(rel)) {
            return Err(io::Error::other(
                "New package layout; use the full installer",
            ));
        }
        reject_unknown(root, &path)?;
    }
    Ok(())
}

fn commit(bin: &Path, work: tempfile::TempDir) -> io::Result<()> {
    let new = work.path().join("payload");
    let old = work.path().join("backup");
    // Replace the running launcher last. Never overwrite an existing backup.
    if bin.join(OLD_LAUNCHER).try_exists()? || bin.join(OLD_RECEIPT).try_exists()? {
        return Err(io::Error::other("Previous launcher still in use"));
    }
    let receipt = bin.join(OLD_RECEIPT);
    let hash = nsh_updater::sha256(&read(&bin.join("Lumi.exe"), package::LIMIT)?);
    let mut moved = Vec::new();
    let result = (|| -> io::Result<()> {
        // Publish the receipt only with the last rename pair so the next
        // process can identify our old executable after Windows unlocks it.
        fs::write(work.path().join("receipt"), hash)?;
        for &file in package::FILES.iter().rev() {
            let live = bin.join(file);
            let backup = if file == "Lumi.exe" {
                let staged_receipt = work.path().join("receipt");
                fs::rename(&staged_receipt, &receipt)?;
                moved.push((staged_receipt, receipt.clone()));
                bin.join(OLD_LAUNCHER)
            } else {
                old.join(file)
            };
            fs::create_dir_all(backup.parent().unwrap())?;
            fs::rename(&live, &backup)?;
            moved.push((live.clone(), backup));
            fs::rename(new.join(file), live)?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        let mut failed = false;
        for (live, backup) in moved.iter().rev() {
            if fs::rename(backup, live).is_err() {
                failed = true;
            }
        }
        if failed {
            return Err(io::Error::other(format!(
                "回滚未完成，备份保留在 {}：{error}",
                work.keep().display()
            )));
        }
        return Err(error);
    }
    cleanup(bin);
    Ok(())
}
