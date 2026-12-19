use std::{io, path::Path};

pub const UI: &str = "Lumi-ui.exe";

pub fn check_package(bin: &Path) -> io::Result<()> {
    for name in [
        UI,
        "lumi-core.exe",
        "rill.exe",
        "lumi-tailscale.exe",
        "lumi-tun-helper.exe",
        "nsh/app.json",
    ] {
        if !bin.join(name).is_file() {
            return Err(io::Error::other(format!("Missing bundled {name}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, process};

    #[test]
    fn windows_package_requires_ui_and_nsh_at_launcher_root() {
        let bin = env::temp_dir().join(format!("lumi-windows-package-{}", process::id()));
        fs::create_dir(&bin).unwrap();
        fs::create_dir_all(bin.join("nsh/assets")).unwrap();
        for name in [
            "Lumi.exe",
            "Lumi-ui.exe",
            "lumi-core.exe",
            "rill.exe",
            "lumi-tailscale.exe",
            "lumi-tun-helper.exe",
            "nsh/app.json",
            "nsh/assets/nsh-updater.json",
        ] {
            fs::write(bin.join(name), b"").unwrap();
        }
        check_package(&bin).unwrap();

        fs::create_dir(bin.join("ui")).unwrap();
        fs::rename(bin.join("nsh"), bin.join("ui/nsh")).unwrap();
        assert!(check_package(&bin).is_err());
        fs::rename(bin.join("Lumi-ui.exe"), bin.join("ui/Lumi.exe")).unwrap();
        assert!(check_package(&bin).is_err());
        fs::rename(bin.join("ui/nsh"), bin.join("nsh")).unwrap();
        assert!(check_package(&bin).is_err());
        fs::remove_dir_all(bin).unwrap();
    }
}
