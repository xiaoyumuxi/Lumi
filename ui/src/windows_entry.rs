//! The NSH restart command relaunches this same binary, not our supervisor.
//! Only redirect direct launches of the packaged Windows runner.
use std::{path::Path, process::Command, sync::Once};

fn packaged_launcher(exe: &Path) -> Option<std::path::PathBuf> {
    if !exe
        .file_name()?
        .to_str()?
        .eq_ignore_ascii_case("Lumi-ui.exe")
    {
        return None;
    }
    let bin = exe.parent()?;
    ["Lumi.exe", "lumi-core.exe", "rill.exe", "nsh/app.json"]
        .iter()
        .all(|name| bin.join(name).is_file())
        .then(|| bin.join("Lumi.exe"))
}

pub fn redirect_standalone_runner() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        if std::env::var_os("NSH_APP_DIR").is_some()
            || std::env::var("LUMI_SUPERVISED_UI").as_deref() == Ok("1")
        {
            return;
        }
        let Some(launcher) = std::env::current_exe()
            .ok()
            .and_then(|p| packaged_launcher(&p))
        else {
            return;
        };
        // Never forward arbitrary arguments or use PATH. Propagate the guard
        // as well so pairing with a legacy launcher cannot cause recursion.
        if Command::new(&launcher)
            .current_dir(launcher.parent().unwrap())
            .env("LUMI_SUPERVISED_UI", "1")
            .spawn()
            .is_ok()
        {
            nsh_core::element::desktop::quit();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_redirect_the_complete_installed_package() {
        let dir = std::env::temp_dir().join(format!("lumi-entry-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("nsh")).unwrap();
        let ui = dir.join("Lumi-ui.exe");
        for file in ["Lumi.exe", "lumi-core.exe", "rill.exe", "nsh/app.json"] {
            assert_eq!(packaged_launcher(&ui), None);
            std::fs::write(dir.join(file), []).unwrap();
        }
        assert_eq!(packaged_launcher(&ui), Some(dir.join("Lumi.exe")));
        assert_eq!(packaged_launcher(&dir.join("dev.exe")), None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
