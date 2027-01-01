use super::*;
use serde_json::json;
use std::{cell::RefCell, io::Cursor};

#[test]
fn signed_patch_ignores_unmanaged_files_and_falls_back_safely() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("Lumi");
    for &file in package::FILES {
        let path = bin.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, file).unwrap();
    }
    let mut base = Vec::new();
    let digest = delta::base(&bin, &mut base).unwrap();
    fs::write(bin.join("Lumi.exe"), "new supervisor").unwrap();
    let mut target = Vec::new();
    let result = delta::tree(&bin, &mut target).unwrap();
    fs::write(bin.join("Lumi.exe"), "Lumi.exe").unwrap();
    for extra in ["unins000.dat", "unins000.exe", "nsh/local-note"] {
        fs::write(bin.join(extra), "not in the published package").unwrap();
    }
    let mut patch = Vec::new();
    delta::make(&base, &target, &mut patch).unwrap();
    let manifest = serde_json::to_vec(&json!({"id":"test", "version":"2.0.0", "platforms":{
        (nsh_updater::platform()):{"url":"full.zip", "size":target.len(), "sha256":result,
        "deltas":[{"from":"1.0.0", "base":digest,"url":"delta.patch", "result":result,
        "size":patch.len(), "sha256":nsh_updater::sha256(&patch)}]}
    }}))
    .unwrap();
    let signature = nsh_updater::sign("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", &manifest)
        .unwrap()
        .into_bytes();
    let mut config = Config::default();
    config.id = "test".into();
    config.version = "1.0.0".into();
    config.github = Some("owner/repo".into());
    config.public_key = Some("iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=".into());
    assert!(package::verify(&config, &manifest, b"").is_err());
    let mut modified = manifest.clone();
    modified.push(b' ');
    assert!(package::verify(&config, &modified, &signature).is_err());
    let update = package::verify(&config, &manifest, &signature)
        .unwrap()
        .unwrap();
    config.version = "2.0.0".into();
    assert!(
        package::verify(&config, &manifest, &signature)
            .unwrap()
            .is_none()
    );
    config.version = "3.0.0".into();
    assert!(
        package::verify(&config, &manifest, &signature)
            .unwrap()
            .is_none()
    );
    config.public_key = None;
    assert!(package::verify(&config, &manifest, &signature).is_err());
    for case in ["patch", "bad-patch", "bad-download", "modified-base"] {
        let session = tempfile::tempdir_in(tmp.path()).unwrap();
        if case == "modified-base" {
            fs::write(bin.join("rill.exe"), "modified").unwrap();
        }
        let offer = Offer {
            update: update.clone(),
            manifest: manifest.clone(),
            signature: signature.clone(),
            bin: bin.clone(),
            session: session.path().to_owned(),
        };
        let requests = RefCell::new(Vec::new());
        let status = offer.download(|url| {
            let name = url.rsplit('/').next().unwrap();
            requests.borrow_mut().push(name.to_string());
            Ok(Box::new(Cursor::new(match name {
                "delta.patch" if case == "patch" => patch.clone(),
                "full.zip" if case != "bad-download" => target.clone(),
                _ => vec![0; 8],
            })))
        });
        let ready = offer.session.join("ready");
        if case == "bad-download" {
            assert!(status.is_err() && !ready.exists());
            continue;
        }
        let (expected, file, urls) = match case {
            "patch" => (Status::ReadyDelta, "delta.tar", vec!["delta.patch"]),
            "modified-base" => (Status::ReadyFull, "full.zip", vec!["full.zip"]),
            _ => (
                Status::ReadyFull,
                "full.zip",
                vec!["delta.patch", "full.zip"],
            ),
        };
        assert_eq!(status.unwrap(), expected);
        assert_eq!(requests.into_inner(), urls);
        assert_eq!(fs::read(ready.join(file)).unwrap(), target);
        assert_eq!(fs::read(ready.join("latest.json.sig")).unwrap(), signature);
        assert!(!ready.join("restart").exists());
    }
}
