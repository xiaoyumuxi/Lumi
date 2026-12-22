//! Interface preferences kept on this device: theme, notifications,
//! shortcuts and the collapsed sidebar.
use super::*;
use std::{fs, io, path::Path};

const FILE: &str = "interface.json";

fn read(dir: &Path) -> Value {
    fs::read(dir.join(FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null)
}

fn write(dir: &Path, prefs: &Value) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let temp = dir.join(format!("{FILE}.tmp"));
    fs::write(&temp, prefs.to_string())?;
    fs::rename(temp, dir.join(FILE))
}

pub(crate) fn apply_theme(name: &str) {
    set_color_scheme(match name {
        "light" => Appearance::Light,
        "dark" => Appearance::Dark,
        _ => Appearance::System,
    });
}

/// Restore the saved preferences, then keep the file in step with them.
pub(crate) fn install(ui: Ui) {
    let Some(dir) = data_dir() else {
        return;
    };
    let saved = read(&dir);
    let text = |key: &str| saved[key].as_str().unwrap_or_default().to_owned();
    ui.theme.set(match text("theme").as_str() {
        name @ ("light" | "dark") => name.to_owned(),
        _ => "system".into(),
    });
    ui.notify_enabled.set(saved["notify"] == true);
    ui.sidebar_collapsed.set(saved["sidebarCollapsed"] == true);
    let (window, core) = (text("showWindow"), text("toggleCore"));
    if is_desktop() && !(window.is_empty() && core.is_empty()) {
        desktop_shell::apply_shortcuts(ui, &window, &core);
        ui.message.set(String::new());
    }
    ui.shortcut_show_window.set(window.clone());
    ui.shortcut_toggle_core.set(core.clone());
    ui.shortcuts.set((window, core));
    effect(move || apply_theme(&ui.theme.get()));
    let last = signal(saved);
    effect(move || {
        let (window, core) = ui.shortcuts.get();
        let prefs = json!({
            "theme": ui.theme.get(),
            "notify": ui.notify_enabled.get(),
            "sidebarCollapsed": ui.sidebar_collapsed.get(),
            "showWindow": window,
            "toggleCore": core,
        });
        if last.get_untracked() == prefs {
            return;
        }
        last.set(prefs.clone());
        if write(&dir, &prefs).is_err() {
            ui.fail("无法保存界面偏好，重启后会恢复原样");
        }
    });
}

#[test]
fn preferences_survive_a_restart_and_a_damaged_file() {
    let dir = std::env::temp_dir().join(format!("lumi-prefs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(read(&dir).is_null());
    let prefs = json!({"theme":"dark","notify":true});
    write(&dir, &prefs).unwrap();
    assert_eq!(read(&dir), prefs);
    fs::write(dir.join(FILE), "{").unwrap();
    assert!(read(&dir).is_null());
    fs::remove_dir_all(&dir).unwrap();
}
