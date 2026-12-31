//! Native desktop shell: system tray, global shortcuts, notifications,
//! launch at login and local profile file import.
//!
//! Every public entry point exists on both native and `wasm32`; the web build
//! gets safe no-ops (or a friendly hint) so the UI still compiles for browsers.

use crate::state::Ui;

type NetworkAlert = nsh_core::element::Signal<(String, bool)>;

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;
    use nsh_core::desktop::{QuitMode, WindowPlacement};
    use nsh_core::element::desktop::{
        MenuItem, current_window, on_reopen, quit, register_global_shortcut, set_quit_mode,
        set_tray, tray, unregister_all_global_shortcuts,
    };
    use nsh_core::element::{effect, signal, spawn};
    use lumi_types::CoreState;
    use nsh_core::notifications::Notification;
    use nsh_core::prelude::{FileFilter, blocking, data_dir, file_dialog, show_notification};
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    const WINDOW_PLACEMENT_FILE: &str = "window-placement.json";
    const MIN_WINDOW_WIDTH: f32 = 380.0;
    const MIN_WINDOW_HEIGHT: f32 = 560.0;

    fn window_placement_path() -> Option<PathBuf> {
        data_dir().map(|d| d.join(WINDOW_PLACEMENT_FILE))
    }

    pub(super) fn valid_placement(p: &WindowPlacement) -> bool {
        let b = p.bounds;
        b.origin.x.0.is_finite()
            && b.origin.y.0.is_finite()
            && b.size.width.0.is_finite()
            && b.size.height.0.is_finite()
            && b.size.width.0 >= MIN_WINDOW_WIDTH
            && b.size.height.0 >= MIN_WINDOW_HEIGHT
    }

    pub(super) fn load_window_placement_from(path: &Path) -> Option<WindowPlacement> {
        let bytes = std::fs::read(path).ok()?;
        let placement: WindowPlacement = serde_json::from_slice(&bytes).ok()?;
        valid_placement(&placement).then_some(placement)
    }

    pub(super) fn save_window_placement_to(path: &Path, placement: &WindowPlacement) {
        if !valid_placement(placement) {
            return;
        }
        let Ok(bytes) = serde_json::to_vec(placement) else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }

    thread_local! {
        /// The main window handle captured while rendering `App`, so shortcut
        /// handlers (which run outside any window context) can show or hide it.
        static MAIN_WINDOW: RefCell<Option<nsh_core::element::desktop::WindowRef>> =
            const { RefCell::new(None) };
        /// The main window's `open` state, set by `App`. A window the user
        /// closed is gone (its handle reaches nothing), so reopening it means
        /// setting this again.
        static MAIN_WINDOW_OPEN: RefCell<Option<nsh_core::element::Signal<bool>>> =
            const { RefCell::new(None) };
    }

    fn show_and_focus(window: &nsh_core::element::desktop::WindowRef) {
        window.show();
        window.focus();
    }

    /// Reopens the main window when the user closed it. Whether it did.
    fn reopen_main_window() -> bool {
        MAIN_WINDOW_OPEN.with(|cell| match cell.borrow().as_ref() {
            Some(open) if !open.get_untracked() => {
                open.set(true);
                true
            }
            _ => false,
        })
    }

    /// Reopens the main window when the user closed it, else shows and
    /// focuses the one still open (hidden or minimized).
    fn show_main_window() {
        if reopen_main_window() {
            return;
        }
        MAIN_WINDOW.with(|cell| {
            if let Some(window) = cell.borrow().as_ref() {
                show_and_focus(window);
            }
        });
    }

    fn toggle_main_window() {
        if reopen_main_window() {
            return;
        }
        MAIN_WINDOW.with(|cell| {
            if let Some(window) = cell.borrow().as_ref() {
                let visible = window.state().is_some_and(|s| s.visible);
                if visible {
                    window.hide();
                } else {
                    show_and_focus(window);
                }
            }
        });
    }

    // NSH 0.11.0 orders its empty engine host front on Dock reopen when no
    // window is visible. WindowRef::hide ignores the app root. Only the host
    // shares the application delegate; declared windows have their own.
    // Never close the host: doing so would terminate the engine.
    #[cfg(target_os = "macos")]
    fn hide_reopened_host() {
        use objc2::{MainThreadMarker, rc::Retained};
        use objc2_app_kit::{NSApplication, NSWindowStyleMask};

        dispatch2::DispatchQueue::main().exec_async(|| {
            let Some(mtm) = MainThreadMarker::new() else { return };
            let app = NSApplication::sharedApplication(mtm);
            let Some(delegate) = app.delegate() else { return };
            let windows = app.windows();
            for i in 0..windows.count() {
                let window = windows.objectAtIndex(i);
                if window.isVisible()
                    && window.styleMask() == NSWindowStyleMask::Borderless
                    && window.delegate().is_some_and(|d| {
                        Retained::as_ptr(&d).cast::<()>() == Retained::as_ptr(&delegate).cast::<()>()
                    })
                {
                    window.orderOut(None);
                    break;
                }
            }
        });
    }

    /// Binds the main window's `open` state and answers the OS asking the
    /// app to show itself (Dock icon click, Finder, a later launch).
    pub(super) fn bind_main_window_impl(open: nsh_core::element::Signal<bool>, alert: NetworkAlert) {
        // App-owned, not window-owned: the window is reclaimed after 10 min.
        // Only read the two local snapshots while no window is polling them.
        let polling = signal(false);
        nsh_core::prelude::set_interval(std::time::Duration::from_secs(10), move || {
            if open.get_untracked() || polling.get_untracked() { return; }
            polling.set(true);
            spawn(async move {
                let snapshot = tray_alert().await;
                polling.set(false);
                if !open.get_untracked() && let Some(msg) = snapshot {
                    let (last, enabled) = alert.get_untracked();
                    if last != msg { alert.set((msg, enabled)); }
                }
            });
        });
        let notified = signal(String::new());
        effect(move || {
            let (message, enabled) = alert.get();
            let next = if enabled { message } else { String::new() };
            if next == notified.get_untracked() { return; }
            if next.is_empty() {
                nsh_core::element::close_notification("lumi-network");
            } else {
                notify_impl("lumi-network", "Lumi 网络提醒", &next);
            }
            notified.set(next);
        });
        MAIN_WINDOW_OPEN.with(|cell| {
            *cell.borrow_mut() = Some(open);
        });
        on_reopen(|| {
            #[cfg(target_os = "macos")]
            hide_reopened_host();
            show_main_window();
        });
        // NSH binds tray callbacks to their owner. Once the window is gone,
        // install the wake-up menu here, under App, never the dead window.
        effect(move || {
            if !open.get() {
                MAIN_WINDOW.with(|w| w.borrow_mut().take());
                let (msg, _) = alert.get();
                let tooltip = if msg.is_empty() { "Lumi".to_owned() } else { format!("Lumi · {msg}") };
                set_tray(Some(tray().tooltip(tooltip).menu([
                    MenuItem::new("显示 Lumi").on_select(show_main_window),
                    MenuItem::separator(),
                    MenuItem::new("退出 Lumi").on_select(quit),
                ]).on_click(|_| show_main_window())));
            }
        });
    }

    pub(super) fn can_reclaim(
        since: &std::cell::Cell<Option<std::time::Instant>>, now: std::time::Instant,
        hidden: bool, protected: bool,
    ) -> bool {
        if !hidden || protected {
            since.set(None);
            return false;
        }
        let start = since.get().unwrap_or(now);
        since.set(Some(start));
        now.saturating_duration_since(start).as_secs() >= 600
    }

    async fn tray_alert() -> Option<String> {
        let status = lumi_types::read::<lumi_types::Status>(crate::backend::get("/api/v1/status").await.ok()?);
        if status.busy { return None; }
        let tail = if status.running() && status.tailscale_exit_node {
            crate::backend::get("/api/v1/tailscale/status").await.ok()?
        } else {
            serde_json::Value::Null
        };
        Some(crate::state::network_alert(&status, &tail))
    }

    pub(super) fn install_impl(ui: Ui, alert: NetworkAlert) {
        // Closing the window keeps the app alive in the tray.
        set_quit_mode(QuitMode::Explicit);
        let main_window = current_window();
        MAIN_WINDOW.with(|cell| {
            *cell.borrow_mut() = Some(main_window.clone());
        });

        // Restore the last remembered window size, position and mode, and
        // persist subsequent user adjustments automatically.
        let last_saved_placement: RefCell<Option<WindowPlacement>> = RefCell::new(None);
        if let Some(path) = window_placement_path()
            && let Some(saved) = load_window_placement_from(&path)
        {
            main_window.set_placement(saved);
            *last_saved_placement.borrow_mut() = Some(saved);
        }
        let hidden_since = std::rc::Rc::new(std::cell::Cell::new(None));
        let visibility = main_window.clone();
        let since = hidden_since.clone();
        // Even a quick show/hide between timer ticks must restart the clock.
        effect(move || {
            let hidden = visibility.state().is_some_and(|w| !w.visible || w.minimized);
            can_reclaim(&since, std::time::Instant::now(), hidden, false);
        });
        let idle_window = main_window.clone();
        nsh_core::prelude::set_interval(std::time::Duration::from_secs(10), move || {
            let hidden = idle_window.state().is_some_and(|w| !w.visible || w.minimized);
            if can_reclaim(&hidden_since, std::time::Instant::now(), hidden, hidden && ui.needs_window())
                && let Some(open) = MAIN_WINDOW_OPEN.with(|s| *s.borrow()) {
                open.set(false);
            }
        });
        let tracked_window = main_window.clone();
        effect(move || {
            let Some(st) = tracked_window.state() else {
                return;
            };
            if st.minimized || !st.visible || !valid_placement(&st.placement) {
                return;
            }
            let changed = {
                let mut last = last_saved_placement.borrow_mut();
                if last.as_ref() == Some(&st.placement) {
                    false
                } else {
                    *last = Some(st.placement);
                    true
                }
            };
            if changed && let Some(path) = window_placement_path() {
                save_window_placement_to(&path, &st.placement);
            }
        });

        // NSH cleans up handlers on effect re-run. Never attach the tray to
        // the high-frequency status effect, even when its body early-returns.
        let tray_state = signal(None);
        effect(move || {
            let next = ui.status.with(|s| (s.running(),s.selected_node.trim().to_owned()));
            if tray_state.with_untracked(|old| old.as_ref() != Some(&next)) {
                tray_state.set(Some(next));
            }
        });
        effect(move || {
            let Some((running,node)) = tray_state.get() else { return; };
            let (msg, _) = alert.get();
            let tooltip = if !msg.is_empty() {
                format!("Lumi · {msg}")
            } else if running {
                if node.is_empty() {
                    "Lumi · 运行中".to_owned()
                } else {
                    format!("Lumi · 运行中 · {node}")
                }
            } else {
                "Lumi · 未运行".to_owned()
            };
            let summary = if running {
                if node.is_empty() {
                    "状态：运行中".to_owned()
                } else {
                    format!("状态：运行中 · {node}")
                }
            } else {
                "状态：未运行".to_owned()
            };
            let items = vec![
                MenuItem::new(summary).disabled(true),
                MenuItem::separator(),
                MenuItem::new("显示 Lumi").on_select(show_main_window),
                MenuItem::new(if running { "断开" } else { "连接" })
                    .on_select(move || ui.toggle_core()),
                MenuItem::separator(),
                MenuItem::new("退出 Lumi").on_select(quit),
            ];
            set_tray(Some(
                tray()
                    .tooltip(tooltip)
                    .menu(items)
                    .on_click(move |_| show_main_window()),
            ));
        });

        effect(move || {
            let status = ui.status.get();
            let enabled = ui.notify_enabled.get();
            let last = alert.get_untracked();
            let msg = if status.loading() || status.busy || status.read_error.is_some() {
                last.0.clone()
            } else {
                ui.tail.with(|t| crate::state::network_alert(&status, t))
            };
            if last.0 != msg || last.1 != enabled { alert.set((msg, enabled)); }
        });
        // Core state transitions can surface a native notification.
        let last_state = signal(None);
        effect(move || {
            let status = ui.status.get();
            if status.loading() {
                return;
            }
            let core_state = match status.core_state {
                CoreState::Unknown => CoreState::Stopped,
                state => state,
            };
            let notify_enabled = ui.notify_enabled.get();
            let previous = last_state.get_untracked();
            if notify_enabled && previous.is_some_and(|previous| previous != core_state) {
                let body = match core_state {
                    CoreState::Running => "内核已启动",
                    _ if previous == Some(CoreState::Running) => "内核已停止",
                    _ => "内核状态已变化",
                };
                notify_impl("lumi-core", "Lumi", body);
            }
            if previous != Some(core_state) {
                last_state.set(Some(core_state));
            }
        });
    }

    pub(super) fn apply_shortcuts_impl(ui: Ui, toggle_window: &str, toggle_core: &str) {
        unregister_all_global_shortcuts();
        let window_key = toggle_window.trim().to_owned();
        let core_key = toggle_core.trim().to_owned();
        let applied = (window_key.clone(), core_key.clone());
        if window_key.is_empty() && core_key.is_empty() {
            ui.shortcuts.set(applied);
            ui.message.set("已清除全局快捷键".into());
            return;
        }
        let window_answer = (!window_key.is_empty())
            .then(|| register_global_shortcut(&window_key, toggle_main_window));
        let core_answer = (!core_key.is_empty())
            .then(|| register_global_shortcut(&core_key, move || ui.toggle_core()));
        ui.owner.run(|| {
            spawn(async move {
                let mut total = 0;
                let mut failed = Vec::new();
                if let Some(answer) = window_answer {
                    total += 1;
                    if !answer.await {
                        failed.push(window_key);
                    }
                }
                if let Some(answer) = core_answer {
                    total += 1;
                    if !answer.await {
                        failed.push(core_key);
                    }
                }
                if failed.is_empty() {
                    ui.shortcuts.set(applied);
                    ui.message.set(format!("已应用 {total} 个全局快捷键"));
                } else {
                    ui.fail(format!(
                        "快捷键注册失败（格式无效或被占用）：{}",
                        failed.join("、")
                    ));
                }
            });
        });
    }

    pub(super) fn notify_impl(id: &str, title: &str, body: &str) {
        let notification = Notification::new(id, title, body);
        spawn(async move { let _ = show_notification(notification).await; });
    }

    pub(super) fn load_launch_at_login_impl(ui: Ui) {
        ui.owner.run(|| {
            spawn(async move {
                let enabled = nsh_core::element::desktop::launch_at_login().await;
                ui.launch_at_login.set(enabled);
            });
        });
    }

    pub(super) fn toggle_launch_at_login_impl(ui: Ui, enabled: bool) {
        ui.owner.run(|| {
            spawn(async move {
                match nsh_core::element::desktop::set_launch_at_login(enabled).await {
                    Ok(()) => {
                        let actual = nsh_core::element::desktop::launch_at_login().await;
                        ui.launch_at_login.set(actual);
                        if enabled && !actual {
                            ui.message
                                .set("已请求开启开机自启，请在系统设置中允许".into());
                        } else if enabled {
                            ui.message.set("已开启开机自启".into());
                        } else {
                            ui.message.set("已关闭开机自启".into());
                        }
                    }
                    Err(_) => {
                        ui.fail("开机自启仅在独立打包的桌面应用中可用");
                    }
                }
            });
        });
    }

    pub(super) fn pick_and_import_profile_impl(ui: Ui) {
        if !nsh_core::prelude::is_desktop() {
            ui.message.set("网页预览请直接粘贴配置内容".into());
            return;
        }
        ui.owner.run(|| {
            spawn(async move {
                let dialog = file_dialog().filter(FileFilter::new(
                    "配置文件",
                    ["yaml", "yml", "json", "txt", "conf"],
                ));
                match dialog.open_file().await {
                    Ok(Some(path)) => {
                        let max_bytes = 2 * 1024 * 1024;
                        let read = nsh_core::prelude::blocking(
                            move || -> Result<(String, Vec<u8>), String> {
                                let meta = std::fs::metadata(&path)
                                    .map_err(|_| "无法读取所选文件".to_owned())?;
                                if meta.len() > max_bytes {
                                    return Err("文件超过 2 MiB，无法导入".to_owned());
                                }
                                let bytes = std::fs::read(&path)
                                    .map_err(|_| "无法读取所选文件".to_owned())?;
                                if bytes.len() as u64 > max_bytes {
                                    return Err("文件超过 2 MiB，无法导入".to_owned());
                                }
                                let name = path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("本地配置")
                                    .to_owned();
                                Ok((name, bytes))
                            },
                        )
                        .await
                        .unwrap_or_else(|e| Err(format!("无法读取所选文件 · {e}")));
                        let (name, bytes) = match read {
                            Ok(read) => read,
                            Err(e) => {
                                ui.fail(e);
                                return;
                            }
                        };
                        let body = serde_json::json!({
                            "name": name,
                            "dataBase64": base64_encode(&bytes),
                            "activate": false,
                        });
                        ui.request("/api/v1/profiles/import-file", body, move |data| {
                            let imported = data["name"].as_str().unwrap_or("").trim();
                            if imported.is_empty() {
                                ui.message.set("已导入本地配置".into());
                            } else {
                                ui.message.set(format!("已导入本地配置 · {imported}"));
                            }
                        });
                    }
                    Ok(None) => {}
                    Err(e) => ui.fail(format!("无法打开文件选择器 · {e}")),
                }
            });
        });
    }

    pub(super) fn export_backup_file_impl(ui: Ui) {
        if !nsh_core::prelude::is_desktop() {
            ui.fail("网页预览暂不支持导出本地备份文件");
            return;
        }
        ui.owner.run(|| {
            spawn(async move {
                let backup = match crate::backend::get("/api/v1/backup/export").await {
                    Ok(v) => v,
                    Err(e) => {
                        ui.fail(format!("导出失败 · {e}"));
                        return;
                    }
                };
                let dialog = file_dialog()
                    .file_name("lumi-backup.json")
                    .filter(FileFilter::new("Lumi 备份", ["json"]));
                let path = match dialog.save_file().await {
                    Ok(Some(path)) => path,
                    Ok(None) => return,
                    Err(e) => {
                        ui.fail(format!("无法打开保存对话框 · {e}"));
                        return;
                    }
                };
                let write = blocking(move || -> Result<(), String> {
                    let text = serde_json::to_string_pretty(&backup)
                        .map_err(|_| "无法序列化备份内容".to_owned())?;
                    std::fs::write(&path, text).map_err(|_| "无法写入备份文件".to_owned())
                })
                .await
                .unwrap_or_else(|e| Err(format!("无法写入备份文件 · {e}")));
                match write {
                    Ok(()) => ui.message.set("已导出备份文件".into()),
                    Err(e) => ui.fail(e),
                }
            });
        });
    }

    pub(super) fn import_backup_file_impl(ui: Ui) {
        if !nsh_core::prelude::is_desktop() {
            ui.fail("网页预览暂不支持导入本地备份文件");
            return;
        }
        ui.owner.run(|| {
            spawn(async move {
                let dialog =
                    file_dialog().filter(FileFilter::new("Lumi 备份", ["json"]));
                match dialog.open_file().await {
                    Ok(Some(path)) => {
                        let max_bytes = 4 * 1024 * 1024;
                        let read = blocking(move || -> Result<serde_json::Value, String> {
                            let meta = std::fs::metadata(&path)
                                .map_err(|_| "无法读取所选文件".to_owned())?;
                            if meta.len() > max_bytes {
                                return Err("备份文件超过 4 MiB，无法导入".to_owned());
                            }
                            let bytes = std::fs::read(&path)
                                .map_err(|_| "无法读取所选文件".to_owned())?;
                            if bytes.len() as u64 > max_bytes {
                                return Err("备份文件超过 4 MiB，无法导入".to_owned());
                            }
                            serde_json::from_slice(&bytes)
                                .map_err(|_| "备份文件不是有效的 JSON".to_owned())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("无法读取所选文件 · {e}")));
                        let parsed = match read {
                            Ok(parsed) => parsed,
                            Err(e) => {
                                ui.fail(e);
                                return;
                            }
                        };
                        ui.request("/api/v1/backup/import", parsed, move |data| {
                            if data["status"].is_object() {
                                ui.set_status(data["status"].clone());
                                ui.reset_settings_draft();
                            }
                            let restored = data["restoredProfiles"].as_u64().unwrap_or(0);
                            ui.message.set(if restored > 0 {
                                format!("已恢复备份配置 · {restored} 个订阅配置")
                            } else {
                                "已恢复备份配置".into()
                            });
                        });
                    }
                    Ok(None) => {}
                    Err(e) => ui.fail(format!("无法打开文件选择器 · {e}")),
                }
            });
        });
    }

    /// Standard Base64 (RFC 4648 alphabet, `=` padding), hand-written to avoid
    /// adding a dependency to the UI crate.
    pub(super) fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((triple >> 6) & 0x3f) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(triple & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn install(ui: Ui, alert: NetworkAlert) {
    native::install_impl(ui, alert);
}

#[cfg(not(target_arch = "wasm32"))]
pub fn bind_main_window(open: nsh_core::element::Signal<bool>, alert: NetworkAlert) {
    native::bind_main_window_impl(open, alert);
}

#[cfg(target_arch = "wasm32")]
pub fn bind_main_window(_open: nsh_core::element::Signal<bool>, _alert: NetworkAlert) {}

#[cfg(not(target_arch = "wasm32"))]
pub fn apply_shortcuts(ui: Ui, toggle_window: &str, toggle_core: &str) {
    native::apply_shortcuts_impl(ui, toggle_window, toggle_core);
}

#[cfg(not(target_arch = "wasm32"))]
pub fn load_launch_at_login(ui: Ui) {
    native::load_launch_at_login_impl(ui);
}

#[cfg(not(target_arch = "wasm32"))]
pub fn toggle_launch_at_login(ui: Ui, enabled: bool) {
    native::toggle_launch_at_login_impl(ui, enabled);
}

#[cfg(not(target_arch = "wasm32"))]
pub fn pick_and_import_profile(ui: Ui) {
    native::pick_and_import_profile_impl(ui);
}

#[cfg(not(target_arch = "wasm32"))]
pub fn export_backup_file(ui: Ui) {
    native::export_backup_file_impl(ui);
}

#[cfg(not(target_arch = "wasm32"))]
pub fn import_backup_file(ui: Ui) {
    native::import_backup_file_impl(ui);
}

#[cfg(target_arch = "wasm32")]
pub fn install(_ui: Ui, _alert: NetworkAlert) {}

#[cfg(target_arch = "wasm32")]
pub fn apply_shortcuts(ui: Ui, toggle_window: &str, toggle_core: &str) {
    if toggle_window.trim().is_empty() && toggle_core.trim().is_empty() {
        ui.message.set("已清除全局快捷键".into());
    } else {
        ui.fail("全局快捷键仅在桌面应用中可用");
    }
}

#[cfg(target_arch = "wasm32")]
pub fn load_launch_at_login(_ui: Ui) {}

#[cfg(target_arch = "wasm32")]
pub fn toggle_launch_at_login(ui: Ui, _enabled: bool) {
    ui.fail("开机自启仅在独立打包的桌面应用中可用");
}

#[cfg(target_arch = "wasm32")]
pub fn pick_and_import_profile(ui: Ui) {
    ui.message.set("网页预览请直接粘贴配置内容".into());
}

#[cfg(target_arch = "wasm32")]
pub fn export_backup_file(ui: Ui) {
    ui.fail("网页预览暂不支持导出本地备份文件");
}

#[cfg(target_arch = "wasm32")]
pub fn import_backup_file(ui: Ui) {
    ui.fail("网页预览暂不支持导入本地备份文件");
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::native::{
        base64_encode, load_window_placement_from, save_window_placement_to, valid_placement,
    };
    use nsh_core::desktop::{WindowMode, WindowPlacement};
    use nsh_core::geometry::{Bounds, Point, Points, Size};

    #[test]
    fn only_reclaim_continuously_hidden_idle_windows() {
        let start = std::time::Instant::now();
        let since = std::cell::Cell::new(None);
        let check = |seconds, hidden, protected| super::native::can_reclaim(
            &since, start + std::time::Duration::from_secs(seconds), hidden, protected);
        assert!(!check(0,true,false));
        assert!(!check(599,true,false));
        assert!(!check(600,false,false));
        assert!(!check(601,true,false));
        assert!(!check(1201,true,true));
        assert!(!check(1802,true,false));
        assert!(!check(2401,true,false));
        assert!(check(2402,true,false));
    }

    #[test]
    fn base64_matches_rfc_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), ["Zm9v", "Yg=="].concat());
        assert_eq!(base64_encode(b"fooba"), ["Zm9v", "YmE="].concat());
        assert_eq!(base64_encode(b"foobar"), ["Zm9v", "YmFy"].concat());
        assert_eq!(base64_encode(&[0x00, 0xff, 0x10]), "AP8Q");
        assert_eq!(base64_encode(&[0xff, 0xfe, 0xfd]), "//79");
    }

    #[test]
    fn window_placement_round_trip_and_rejects_degenerate_bounds() {
        let dir = std::env::temp_dir().join(format!("lumi-win-test-{}", std::process::id()));
        let path = dir.join("window-placement.json");
        let _ = std::fs::remove_dir_all(&dir);

        let good = WindowPlacement::new(
            WindowMode::Normal,
            Bounds::new(
                Point { x: Points(120.0), y: Points(80.0) },
                Size { width: Points(1024.0), height: Points(718.0) },
            ),
        );
        assert!(valid_placement(&good));
        save_window_placement_to(&path, &good);
        assert_eq!(load_window_placement_from(&path), Some(good));

        let tiny = WindowPlacement::new(
            WindowMode::Normal,
            Bounds::new(
                Point { x: Points(0.0), y: Points(0.0) },
                Size { width: Points(100.0), height: Points(100.0) },
            ),
        );
        assert!(!valid_placement(&tiny));
        save_window_placement_to(&path, &tiny);
        // Must not overwrite valid saved placement with degenerate bounds.
        assert_eq!(load_window_placement_from(&path), Some(good));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
