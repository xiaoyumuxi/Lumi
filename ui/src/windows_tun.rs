//! Windows desktop only. A saved preference is not proof of forwarding.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Disable,
    Enable,
    Install,
    Uninstall,
}

pub(super) fn requested(status: &Core) -> bool {
    status.settings().tun_mode == Some(true)
        || status.tun().active == Some(true)
        || status.tun().pending == Some(true)
}

fn toggle_action(status: &Core) -> Result<Action, &'static str> {
    let service = status.tun();
    if status.settings().tun_mode.is_none() {
        return Err("尚未读取到 TUN 设置，请刷新后重试");
    }
    if requested(status) {
        return Ok(Action::Disable);
    }
    if service.platform.as_deref() != Some("windows") || service.supported != Some(true) {
        return Err("Windows TUN 服务状态不可用，请检查设置");
    }
    if service.running == Some(true) {
        Ok(Action::Enable)
    } else if service.running == Some(false) && service.can_one_click_install == Some(true) {
        Ok(Action::Install)
    } else {
        Err("无法一键安装 TUN 服务，请查看设置中的安装提示")
    }
}

pub(super) fn feedback(status: &Core) -> (&'static str, Tone) {
    let service = status.tun();
    if status.tun_service.is_none() {
        ("TUN 未知", Tone::Slate)
    } else if service.error.as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || (service.running != Some(true) && service.installed == Some(true))
    {
        ("TUN 异常", Tone::Red)
    } else if service.pending == Some(true) {
        ("TUN 准备中", Tone::Amber)
    } else if service.active == Some(true) {
        ("TUN 已激活", Tone::Green)
    } else if requested(status) {
        if status.core_state == CoreState::Stopped && service.running == Some(true) {
            ("TUN 待启动", Tone::Amber)
        } else {
            ("TUN 未激活", Tone::Red)
        }
    } else {
        ("TUN", Tone::Slate)
    }
}

pub(super) fn toggle(ui: Ui) {
    if ui.busy.get_untracked() {
        return;
    }
    match ui.status.with_untracked(toggle_action) {
        Ok(Action::Install) => confirm(ui, Action::Install),
        Ok(action) => apply(ui, action),
        Err(message) => ui.fail(message),
    }
}

pub(super) fn uninstall(ui: Ui) {
    if ui.busy.get_untracked() {
        return;
    }
    if ui
        .status
        .with_untracked(|s| s.tun().active == Some(true) || s.tun().pending == Some(true))
    {
        ui.fail("请先关闭 TUN，等隧道停止后再卸载服务。");
        return;
    }
    confirm(ui, Action::Uninstall);
}

// Only the two explicit press handlers above may open an authorization flow.
fn confirm(ui: Ui, action: Action) {
    ui.busy.set(true);
    let dialog = nsh_base::alert_dialog()
        .close_on_escape(true)
        .cancel("cancel", "取消");
    let answer = if action == Action::Install {
        dialog.title("安装 Windows TUN 服务并启用？")
            .description("Windows 将请求管理员授权来安装或启动 Lumi TUN 系统服务和 Wintun 组件。成功后才会启用 TUN 和 FakeIP，仅处理 IPv4 FakeIP 流量。取消不会更改设置。")
            .action("confirm", "安装并启用")
    } else {
        dialog.title("卸载 Windows TUN 服务？")
            .description("Windows 将请求管理员授权。卸载后会关闭 TUN 设置，保留 FakeIP 设置，不删除共享驱动。")
            .destructive("confirm", "卸载服务")
    }.show();
    ui.owner.run(|| {
        spawn(async move {
            let result = answer.await;
            ui.busy.set(false);
            match result {
                Ok(r) if r.action.as_deref() == Some("confirm") => {
                    // A refresh started before the dialog may have finished meanwhile.
                    if action == Action::Install
                        && ui.status.with_untracked(toggle_action) != Ok(action)
                    {
                        ui.fail("TUN 状态已变化，请重新确认");
                    } else {
                        apply(ui, action);
                    }
                }
                Err(e) => ui.fail(format!("无法确认 TUN 操作 · {e}")),
                _ => (),
            }
        });
    });
}

fn apply(ui: Ui, action: Action) {
    let (path, body, notice) = match action {
        Action::Install => (
            "/api/v1/tun/service/install",
            json!({"enableTun":true}),
            "正在请求管理员授权，安装 Windows TUN 服务…",
        ),
        Action::Uninstall => (
            "/api/v1/tun/service/uninstall",
            json!({}),
            "正在请求管理员授权，卸载 Windows TUN 服务…",
        ),
        Action::Enable => (
            "/api/v1/settings",
            json!({"tunMode":true,"fakeIp":true}),
            "正在启用 TUN 和 FakeIP…",
        ),
        Action::Disable => (
            "/api/v1/settings",
            json!({"tunMode":false}),
            "正在关闭 TUN…",
        ),
    };
    ui.request_notice(path, body, notice, move |data| {
        if matches!(action, Action::Enable | Action::Disable) {
            // PATCH returns settings only. The normal refresh supplies health.
            ui.set_settings(data);
            ui.message.set(
                if action == Action::Enable {
                    "已保存 TUN 和 FakeIP 设置，正在检查隧道状态"
                } else {
                    "已关闭 TUN 设置"
                }
                .into(),
            );
            return;
        }
        let status = Core::from(pick::<Status>(&data["status"]));
        if data["ok"] == true
            && status.tun_service.is_some()
            && status.settings().tun_mode == Some(action == Action::Install)
        {
            ui.message.set(if action == Action::Uninstall {
                "已卸载 Windows TUN 服务".into()
            } else {
                format!("服务安装成功 · {}（仅 IPv4 FakeIP）", feedback(&status).0)
            });
            ui.tun_service.set(status.tun_service.clone());
            ui.status.set(status);
        } else {
            ui.fail("未确认 TUN 操作结果，请检查服务状态");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core(status: &Value) -> Core {
        pick::<Status>(status).into()
    }

    #[test]
    fn only_a_missing_installable_service_needs_confirmation() {
        assert!(toggle_action(&Core::default()).is_err());
        let mut status = json!({"settings":{"tunMode":false},"tunService":{
            "platform":"windows","supported":true,"running":false,"canOneClickInstall":false
        }});
        assert!(toggle_action(&core(&status)).is_err());
        status["tunService"]["canOneClickInstall"] = json!(true);
        assert_eq!(toggle_action(&core(&status)), Ok(Action::Install));
        status["tunService"]["running"] = json!(true);
        assert_eq!(toggle_action(&core(&status)), Ok(Action::Enable));
        status["settings"]["tunMode"] = json!(true);
        status["tunService"]["running"] = json!(false);
        assert_eq!(toggle_action(&core(&status)), Ok(Action::Disable));
    }

    #[test]
    fn health_not_preferences_drives_feedback() {
        let mut status = json!({"coreState":"stopped","settings":{"tunMode":true},
            "tunActive":true,"tunService":{"running":true,"active":false}});
        assert_eq!(feedback(&core(&status)).0, "TUN 待启动");
        status["coreState"] = json!("running");
        assert_eq!(feedback(&core(&status)).0, "TUN 未激活");
        status["tunService"]["pending"] = json!(true);
        assert_eq!(feedback(&core(&status)).0, "TUN 准备中");
        assert_eq!(toggle_action(&core(&status)), Ok(Action::Disable));
        status["tunService"]["pending"] = json!(false);
        status["tunService"]["active"] = json!(true);
        assert_eq!(feedback(&core(&status)).0, "TUN 已激活");
        status["tunService"]["error"] = json!("探测失败");
        assert_eq!(feedback(&core(&status)).0, "TUN 异常");
    }
}
