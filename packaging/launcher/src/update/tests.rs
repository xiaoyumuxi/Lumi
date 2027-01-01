use super::*;
use serde_json::json;
use std::io::{Cursor, Write};

fn fixture(bin: &Path, version: &str) -> io::Result<()> {
    let config = json!({"name":"Lumi", "id":"test", "version":version,"github":"owner/repo",
        "publicKey":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="});
    for &file in package::FILES {
        let path = bin.join(file);
        fs::create_dir_all(path.parent().unwrap())?;
        if file.ends_with(".json") {
            fs::write(path, config.to_string())?;
        } else {
            fs::write(path, version)?;
        }
    }
    Ok(())
}

fn signed_release(new: &Path, dir: &Path, delta: bool) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut tar = Vec::new();
    let result = nsh_updater::delta::tree(new, &mut tar).unwrap();
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for &name in package::FILES {
        zip.start_file(
            format!("Lumi/{name}"),
            zip::write::SimpleFileOptions::default(),
        )?;
        zip.write_all(&fs::read(new.join(name))?)?;
    }
    let zip = zip.finish()?.into_inner();
    let json = json!({"id":"test", "version":"2.0.0", "platforms":{
        (nsh_updater::platform()): {"url":"full.zip", "size":zip.len(),"sha256":nsh_updater::sha256(&zip),
        "deltas":[{"from":"1.0.0", "url":"delta.patch", "base":"0".repeat(64), "sha256":"1".repeat(64),
        "size":100,"result":result}]}
    }}).to_string();
    let sig = nsh_updater::sign(
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        json.as_bytes(),
    )
    .unwrap();
    fs::write(dir.join("latest.json"), json)?;
    fs::write(dir.join("latest.json.sig"), sig)?;
    if delta {
        fs::write(dir.join("delta.tar"), tar)?;
    } else {
        fs::write(dir.join("full.zip"), zip)?;
    }
    Ok(())
}

#[test]
fn signed_upgrade_preserves_unmanaged_files_and_rejects_replay() -> io::Result<()> {
    for delta in [true, false] {
        let tmp = tempfile::tempdir()?;
        let bin = tmp.path().join("old/Lumi");
        let new = tmp.path().join("new/Lumi");
        let ready = tmp.path().join("ready");
        fixture(&bin, "1.0.0")?;
        fixture(&new, "2.0.0")?;
        let extra = ["unins000.dat", "unins000.exe", "nsh/notes", "extra/keep"];
        fs::create_dir(bin.join("extra"))?;
        for f in extra {
            fs::write(bin.join(f), f)?;
        }
        signed_release(&new, &ready, delta)?;
        if delta {
            fs::write(ready.join("restart"), [])?;
        }
        let current = config(&bin)?;
        assert_eq!(apply(&bin, &ready, &current)?, delta);
        for f in package::FILES {
            assert_eq!(fs::read(bin.join(f))?, fs::read(new.join(f))?);
        }
        for f in extra {
            assert_eq!(fs::read_to_string(bin.join(f))?, f);
        }
        assert!(apply(&bin, &ready, &config(&bin)?).is_err());
    }
    Ok(())
}

// Run copies of this test binary as both launchers. No live Lumi instance,
// real user settings, system proxy or service is involved.
#[test]
fn replacement_launcher_survives_supervisor_exit() -> io::Result<()> {
    const NAME: &str = "update::tests::replacement_launcher_survives_supervisor_exit";
    let exe = std::env::current_exe()?;
    let bin = exe.parent().unwrap();
    if exe.file_name().unwrap() == "Lumi.exe" {
        let version = config(bin)?.version;
        if version == "2.0.0" {
            std::thread::sleep(std::time::Duration::from_millis(700));
            return fs::write(bin.join("restarted"), version);
        }
        assert_eq!(version, "1.0.0");
        crate::platform::join_job()?;
        let ready = bin.parent().unwrap().join("ready");
        assert!(apply(bin, &ready, &config(bin)?)?);
        launch_command(bin).args(["--exact", NAME]).spawn()?;
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let bin = tmp.path().join("Lumi");
    let new = tmp.path().join("new/Lumi");
    let ready = tmp.path().join("ready");
    fixture(&bin, "1.0.0")?;
    fixture(&new, "2.0.0")?;
    fs::copy(&exe, bin.join("Lumi.exe"))?;
    fs::copy(&exe, new.join("Lumi.exe"))?;
    signed_release(&new, &ready, true)?;
    fs::write(ready.join("restart"), [])?;
    let old = Command::new(bin.join("Lumi.exe"))
        .current_dir(&bin)
        .args(["--exact", NAME])
        .status()?;
    assert!(old.success());
    for _ in 0..100 {
        if bin.join("restarted").exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(fs::read_to_string(bin.join("restarted"))?, "2.0.0");
    cleanup(&bin);
    assert!(!bin.join(OLD_LAUNCHER).exists());
    Ok(())
}

#[test]
fn cleanup_ignores_unowned_backup_names() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let bin = tmp.path();
    fs::write(bin.join("Lumi.exe"), "live")?;
    fs::write(bin.join(OLD_LAUNCHER), "unrelated")?;
    cleanup(bin);
    assert_eq!(fs::read_to_string(bin.join(OLD_LAUNCHER))?, "unrelated");
    fs::write(bin.join(OLD_RECEIPT), nsh_updater::sha256(b"old"))?;
    cleanup(bin);
    assert!(bin.join(OLD_LAUNCHER).exists());
    fs::write(bin.join(OLD_LAUNCHER), "old")?;
    cleanup(bin);
    assert!(!bin.join(OLD_LAUNCHER).exists() && !bin.join(OLD_RECEIPT).exists());
    Ok(())
}

#[test]
fn tamper_and_mid_swap_lock_leave_old_installation_intact() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let bin = tmp.path().join("old/Lumi");
    let new = tmp.path().join("new/Lumi");
    let ready = tmp.path().join("ready");
    fixture(&bin, "1.0.0")?;
    fixture(&new, "2.0.0")?;
    signed_release(&new, &ready, true)?;
    let current = config(&bin)?;
    let before = nsh_updater::delta::base(&bin, io::sink()).unwrap();
    let locked = File::options()
        .read(true)
        .share_mode(0)
        .open(bin.join("Lumi-ui.exe"))?;
    let err = apply(&bin, &ready, &current).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(32), "{err}");
    drop(locked);
    assert_eq!(before, nsh_updater::delta::base(&bin, io::sink()).unwrap());
    fs::write(ready.join("delta.tar"), b"corrupt")?;
    assert!(apply(&bin, &ready, &current).is_err());
    signed_release(&new, &ready, true)?;
    fs::write(ready.join("latest.json.sig"), b"corrupt")?;
    assert!(apply(&bin, &ready, &current).is_err());
    assert_eq!(before, nsh_updater::delta::base(&bin, io::sink()).unwrap());
    Ok(())
}
