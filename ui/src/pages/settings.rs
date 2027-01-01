//! Settings page.
use super::*;

pub(super) fn settings(ui: Ui) -> View {
    fn group(title: &'static str, sub: impl Into<String>, action: Option<View>) -> View {
        let mut header = row().gap(px(10.)).px(px(18.)).pt(px(14.)).pb(px(10.))
            .child(view().flex_1().min_w(px(120.)).gap(px(2.))
                .child(text(title).text_size(px(13.)).font_weight(FontWeight::SEMIBOLD))
                .child(note(sub).text_size(px(11.5))));
        if let Some(action) = action {
            header = header.child(action);
        }
        card().p(px(0.)).gap(px(0.)).overflow_hidden().child(header)
    }

    fn info(label: &'static str, desc: impl Into<String>) -> View {
        view().min_w(px(0.)).gap(px(2.))
            .child(text(label).text_size(px(13.)).font_weight(FontWeight::MEDIUM)
                .text_color(|| theme().foreground))
            .child(note(desc).text_size(px(11.5)))
    }

    fn line() -> View {
        view().border_t(px(1.)).border_color(|| theme().border)
            .px(px(18.)).py(px(13.)).gap(px(10.))
    }

    fn setting(label: &'static str, desc: impl Into<String>, control: View) -> View {
        let description = info(label, desc);
        if compact() {
            line().child(description).child(control)
        } else {
            line().flex_row().items_center().gap(px(16.))
                .child(description.flex_1()).child(control.flex_shrink_0())
        }
    }

    fn entry(value: Signal<String>, hint: &'static str, width: f32, multi: bool) -> View {
        let wrap = if compact() { view().w_full() } else { view().w(px(width)) };
        wrap.child(field(value, hint, multi).h(px(if multi { 78. } else { 32. }))
            .py(px(5.)).rounded(px(9.)).text_size(px(12.)))
    }

    fn segments(current: &str, options: &[(&'static str, &'static str)],
                select: impl Fn(&'static str) + Copy + 'static) -> View {
        let mut bar = view().flex_row().p(px(3.)).gap(px(1.)).rounded(px(8.))
            .bg(|| token_color("surface"));
        for &(key, label) in options {
            let selected = key == current;
            let mut item = view().h(px(26.)).px(px(10.)).justify_center().rounded(px(6.));
            if selected {
                item = item.bg(|| theme().card).shadow_xs();
            }
            bar = bar.child(item.active(|s| s.opacity(0.7)).on_press(move || select(key))
                .child(text(label).text_size(px(12.)).font_weight(FontWeight::MEDIUM)
                    .text_color(move || if selected { theme().foreground } else { theme().muted_foreground })));
        }
        bar
    }

    fn save_bar(hint: &'static str, reset: impl Fn() + 'static, apply: impl Fn() + 'static) -> View {
        row().gap(px(12.)).px(px(16.)).py(px(11.)).rounded(px(12.))
            .border(px(1.)).border_color(|| theme().border).bg(|| token_color("surface"))
            .child(view().flex_1().min_w(px(120.)).child(note(hint)))
            .child(row().child(button("还原", false, reset)).child(button("保存更改", true, apply)))
    }

    let core_card = move || {
        let status = ui.status.get();
        let (state, tone) = match status.core_state {
            CoreState::Running => ("运行中", Tone::Green),
            CoreState::Stopped => ("已停止", Tone::Slate),
            CoreState::Error => ("异常", Tone::Red),
            _ => ("状态未知", Tone::Slate),
        };
        let mut body = group("连接与出站方式", "决定 Lumi 平时怎么帮你转发网络、掉线时怎么处理",
            Some(badge(state, tone, false)));
        if status.settings.is_none() {
            return body.child(line().child(dashed_note("暂时无法读取内核设置")));
        }
        let mode = status.mode();
        body = body.child(setting("默认分流模式", "规则（推荐：国内直连、国外走代理）、全局（全部走代理）、直连（不代理）",
            segments(mode, &[("rule", "规则"), ("global", "全局"), ("direct", "直连")], move |key| ui.set_mode(key))));
        for warning in &status.warnings {
            body = body.child(line().child(note(warning.to_owned())));
        }
        if let Some(error) = status.read_error.as_deref() {
            body = body.child(line().child(warning_box(error.to_owned())));
        }
        body
    };
    let proxy_card = group("系统代理与局域网共享", "控制哪些软件或设备可以通过 Lumi 上网", None)
        .child(dynamic(move || {
            let status = ui.status.get();
            let s = status.settings();
            let proxy = status.system_proxy_active == Some(true) || s.system_proxy == Some(true);
            let lan = status.allow_lan == Some(true) || s.allow_lan == Some(true);
            view()
                .child(setting("系统代理", "打开后，浏览器等常见软件会自动走 Lumi，无需逐个配置。停止内核时恢复原系统代理。",
                    toggle(proxy, "系统代理", move || {
                        ui.request("/api/v1/settings", json!({"systemProxy": !proxy}), move |settings| {
                            ui.set_settings(settings);
                            ui.message.set(if proxy { "已关闭系统代理" } else { "已开启系统代理" }.into());
                        });
                    })))
                .child(setting("允许局域网设备接入", "同一 Wi-Fi 下的手机或平板也能共用代理。仅允许私网与回环设备，控制面仍限本机。",
                    toggle(lan, "允许局域网设备接入", move || {
                        ui.request("/api/v1/settings", json!({"allowLan": !lan}), move |settings| {
                            ui.set_settings(settings);
                            ui.message.set(if lan { "已关闭局域网共享" } else { "已开启局域网共享" }.into());
                        });
                    })))
        }));
    let (tun_title, tun_description) = if cfg!(windows) {
        ("Windows TUN", "接管 IPv4 FakeIP；新版服务可接管未被其他网卡占用的内置 Tailscale 设备地址（TCP，UDP 需新版组网助手）。不接管默认路由或 IPv6。")
    } else {
        ("TUN 模式", "通过 FakeIP 接管域名流量，启用内置组网分流时另接管 Tailscale IPv4 网段。不替换系统默认路由。")
    };
    let tun_card = group(tun_title, tun_description, None)
                .child(dynamic(move || {
                    let status = ui.status.get();
                    let fetched = ui.tun_service.get();
                    let service = fetched
                        .filter(|_| !cfg!(windows))
                        .unwrap_or_else(|| status.tun().clone());
                    let s = status.settings();
                    let platform = match text_of(&service.platform) {
                        "macos" => "macOS",
                        "windows" => "Windows",
                        "android" => "Android",
                        _ => "当前平台",
                    };
                    let supported = service.supported == Some(true);
                    let installed = service.installed == Some(true);
                    let running = service.running == Some(true);
                    let can_one_click = service.can_one_click_install == Some(true);
                    let (service_label, service_tone) = if !supported {
                        ("当前平台不支持", Tone::Red)
                    } else if running {
                        ("运行中", Tone::Green)
                    } else if installed {
                        ("已安装未运行", Tone::Amber)
                    } else {
                        ("未安装", Tone::Slate)
                    };
                    let tun_on = if cfg!(windows) {
                        windows_tun::requested(&status)
                    } else {
                        status.tun_active == Some(true) || s.tun_mode == Some(true)
                    };
                    let fake_on = status.fake_ip == Some(true) || s.fake_ip == Some(true);
                    let message = text_of(&service.message).to_owned();
                    let install_hint = text_of(&service.install_hint).to_owned();
                    let plan_open = ui.tun_plan_open.get();
                    let plan = service.install_plan.clone().unwrap_or_default();
                    let (install_cmds, uninstall_cmds) = (plan.commands, plan.uninstall_commands);
                    let mut body = line()
                        .gap_2p5()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .flex_wrap()
                                .gap_2()
                                .child(
                                    text(format!("平台 · {platform}"))
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(|| theme().foreground),
                                )
                                .child(badge(service_label, service_tone, false)),

                        );
                    if cfg!(windows) {
                        let (label, tone) = windows_tun::feedback(&status);
                        body = body.child(row().child(badge(if label == "TUN" { "TUN 已关闭" } else { label }, tone, false)));
                        let error = text_of(&service.error);
                        if !error.is_empty() && error != message {
                            body = body.child(note(error.to_owned()));
                        }
                    }
                    if !message.is_empty() {
                        body = body.child(note(message));
                    }
                    let one_click_hint = if cfg!(windows) {
                        "点安装后，在 Windows 管理员授权窗口中允许即可。"
                    } else {
                        "开启 TUN 时会弹出系统授权框，只需授权一次。"
                    };
                    if !install_hint.is_empty() {
                        let hint = if !running && can_one_click {
                            format!("安装提示 · {install_hint} · {one_click_hint}")
                        } else {
                            format!("安装提示 · {install_hint}")
                        };
                        body = body.child(note(hint));
                    } else if !running && can_one_click {
                        body = body.child(note(one_click_hint));
                    }
                    let tun_toggle = toggle(tun_on, "TUN 模式",
                        move || {
                            toggle_tun(ui);
                        },
                    );
                    let fake_ip = setting("FakeIP", if tun_on {
                        "TUN 模式需要它，关闭 TUN 后才能关。"
                    } else {
                        "用临时地址代替真实地址解析域名，能减少 DNS 泄露。不确定就保持关闭。"
                    }, toggle(fake_on, "FakeIP", move || {
                        if tun_on {
                            return ui.fail("TUN 模式需要 FakeIP，请先关闭 TUN");
                        }
                        ui.request("/api/v1/settings", json!({"fakeIp": !fake_on}), move |settings| {
                            ui.set_settings(settings);
                            ui.message.set(if fake_on { "已关闭 FakeIP" } else { "已开启 FakeIP" }.into());
                        });
                    }));
                    let plan_toggle = button(
                        if plan_open {
                            "收起安装命令"
                        } else {
                            "手动安装命令"
                        },
                        false,
                        move || ui.tun_plan_open.update(|v| *v = !*v),
                    );
                    let mut section = view();
                    section = section.child(setting("启用 TUN 模式", if !cfg!(windows) && !running && can_one_click {
                        "只用浏览器上网时，开上面的「系统代理」就够了。首次开启会安装后台服务，需要输入一次电脑密码。"
                    } else {
                        "只用浏览器上网时，开上面的「系统代理」就够了。"
                    }, tun_toggle));
                    let (title, hint) = if cfg!(windows) {
                        ("Windows TUN 服务", "新版服务会在激活前检查 Wintun 转发和 Windows 默认 DNS。若其他 TUN 抢先解析，请先关闭冲突的 TUN 再重试。")
                    } else {
                        ("后台服务", "TUN 由它负责，安装一次后开关 TUN 不用再输密码。")
                    };
                    section = section.child(setting(title, hint, button("检查状态", false, move || ui.refresh())));
                    let mut actions = row();
                    if cfg!(windows) {
                        if supported && !running && can_one_click {
                            actions = actions.child(button(if installed { "授权启动并启用 TUN" } else { "授权安装并启用 TUN" }, true, move || windows_tun::install(ui)));
                        }
                        if installed || running {
                            actions = actions.child(button("卸载 TUN 服务", false, move || windows_tun::uninstall(ui)));
                        }
                    } else if running {
                        actions = actions
                            .child(button("重装服务", false, move || {
                                ui.request_notice(
                                    "/api/v1/tun/service/install",
                                    json!({}),
                                    "正在请求系统管理员授权以重装 TUN 服务...",
                                    move |data| {
                                        apply_tun_service_result(
                                            ui,
                                            data,
                                            "独立提权 TUN 服务已重新安装并启动",
                                        );
                                    },
                                );
                            }))
                            .child(button("卸载提权服务", false, move || {
                                ui.request_notice(
                                    "/api/v1/tun/service/uninstall",
                                    json!({}),
                                    "正在请求系统管理员授权以卸载 TUN 服务...",
                                    move |data| {
                                        apply_tun_service_result(
                                            ui,
                                            data,
                                            "已卸载独立提权 TUN 服务",
                                        );
                                    },
                                );
                            }));
                    }
                    body = body.child(actions.child(plan_toggle));
                    if plan_open {
                        let close = move || ui.tun_plan_open.set(false);
                        let mut content = view();
                        if install_cmds.is_empty() && uninstall_cmds.is_empty() {
                            content = content.child(dashed_note("当前平台没有可用的安装命令"));
                        }
                        if let Some(title) = Some(plan.title.as_str()).filter(|t| !t.is_empty()).filter(|s| !s.is_empty()) {
                            content = content.child(note(title.to_owned()));
                        }
                        for cmd in &install_cmds {
                            content = content.child(command_line(cmd));
                        }
                        if !uninstall_cmds.is_empty() {
                            content = content.child(note("卸载命令"));
                            for cmd in &uninstall_cmds {
                                content = content.child(command_line(cmd));
                            }
                        }
                        let mut footer = row();
                        if !install_cmds.is_empty() {
                            let copy_all = install_cmds.join("\n");
                            footer = footer.child(button("复制安装命令", false, move || {
                                ui.copy_text("安装命令", copy_all.clone());
                            }));
                        }
                        body = body.child(settings_layer("提权服务安装命令", tun_title, true,
                            content, footer.child(button("关闭", true, close)), close));
                    }
                    section.child(fake_ip).child(body)
                }));
    let dns_card = group("域名解析（DNS）设置", "一般不用改",
        Some(button("恢复默认", false, move || {
            ui.dns_fake_range.set(state::DEFAULT_DNS_FAKE_RANGE.into());
            ui.dns_direct.set(state::DEFAULT_DNS_DIRECT.into());
            ui.dns_remote.set(state::DEFAULT_DNS_REMOTE.into());
            ui.dns_hosts.set(String::new());
        })))
        .child(setting("虚拟地址范围（FakeIP）", "给网址临时分配的内部编号。默认 198.18.0.0/15。",
            entry(ui.dns_fake_range, state::DEFAULT_DNS_FAKE_RANGE, 190., false)))
        .child(setting("国内 DNS", "查询国内网站地址时用，填写「IP:端口」，默认阿里 DNS（223.5.5.5:53）",
            entry(ui.dns_direct, state::DEFAULT_DNS_DIRECT, 190., false)))
        .child(setting("海外 DNS", "查询国外网站地址时用，填写「IP:端口」，默认 Cloudflare（1.1.1.1:53）",
            entry(ui.dns_remote, state::DEFAULT_DNS_REMOTE, 190., false)))
        .child(setting("自定义域名指向（Hosts）", "想让某个名字固定连到指定 IP 时填写，每行一条",
            entry(ui.dns_hosts, "local.test=192.0.2.10", 260., true)));
    let dns_save = save_bar("修改后需要保存才会生效", move || ui.reset_dns_draft(), move || {
        let body = dns_params(&ui.dns_fake_range.get(), &ui.dns_direct.get(),
            &ui.dns_remote.get(), &ui.dns_hosts.get());
        ui.request("/api/v1/settings", body, move |settings| {
            ui.set_settings(settings);
            ui.reset_dns_draft();
            ui.message.set("DNS 设置已保存".into());
        });
    });
    let connection = view().child(dynamic(move || {
        let status = ui.status.get();
        let s = status.settings();
        if status.settings.is_none() {
            return core_card();
        }
        let current = status.selected_node.clone();
        let backup = if s.auto_switch == Some(true) { text_of(&s.backup_node) } else { "" };
        let mut items = vec![(String::new(), "不切换".to_owned())];
        for node in ui.nodes.get()["nodes"].as_array().into_iter().flatten() {
            let name = string(node, "name");
            if !name.is_empty() && name != current {
                items.push((name.into(), name.into()));
            }
        }
        if !backup.is_empty() && !items.iter().any(|(name, _)| name == backup) {
            items.push((backup.into(), format!("{backup}（当前订阅中没有）")));
        }
        let backup = setting("节点连不上时换用", "当前节点超时或断线后，自动换到这个节点。不切换则停止转发，不会绕过代理。",
            view().w(px(220.)).child(choice("备用节点", items, backup, move |name| {
                save(ui, json!({"autoSwitch": !name.is_empty(), "backupNode": name}));
            })));
        let direct = s.direct_fallback == Some(true);
        let mut body = setting("代理都连不上时允许直连", "保持上网，但会暴露真实 IP。",
            toggle(direct, "代理都连不上时允许直连", move || {
                if direct {
                    save(ui, json!({"directFallback":false}));
                } else {
                    ui.confirm_direct.set(true);
                }
            }));
        if !direct && ui.confirm_direct.get() {
            let close = move || ui.confirm_direct.set(false);
            body = body.child(settings_layer("允许直连？", "代理都连不上时", false,
                warning_box("网站会看到你的真实 IP 地址。"),
                row().child(button("取消", false, close))
                    .child(button("允许直连", true, move || save(ui, json!({"directFallback":true})))),
                close));
        }
        core_card().child(backup).child(body)
    }));
    let ports_card = group("端口与测速设置", "一般保持默认即可，修改并保存后会自动生效", None)
        .child(setting("本地代理端口", "其他软件想手动填代理地址时用这个端口，平时不用改",
            entry(ui.mixed_port, "7890", 110., false)))
        .child(setting("内部控制端口", "Lumi 界面和后台程序对话用的通道，仅本机可见，建议保持默认",
            entry(ui.api_port, "9090", 110., false)))
        .child(setting("测速用的网址", "用来测试节点快不快、通不通，默认网址响应快且几乎不耗流量",
            entry(ui.delay_url, state::DEFAULT_DELAY_URL, 276., false)))
        .child(setting("测速超时时间", "毫秒，500–30000", entry(ui.delay_timeout, "5000", 110., false)))
        .child(dynamic(move || setting("日志详细程度", "平时用「普通」即可，排查问题时再调高",
            view().w(px(110.)).child(choice("日志详细程度",
                [("error", "仅错误"), ("warn", "警告"), ("info", "普通"), ("debug", "调试 DEBUG"), ("trace", "跟踪 TRACE")]
                    .map(|(id, label)| (id.to_owned(), label.to_owned())).to_vec(),
                &ui.log_level.get(), move |v| ui.log_level.set(v))))));
    let ports_save = save_bar("上面的开关立即生效；端口、测速和日志改完后需要保存", move || ui.reset_settings_draft(), move || {
        match settings_params(&ui.mixed_port.get(), &ui.api_port.get(), &ui.log_level.get(),
            &ui.delay_url.get(), &ui.delay_timeout.get()) {
            Ok(body) => save_params(ui, body),
            Err(msg) => ui.fail(msg),
        }
    });
    let desktop_card = group("桌面体验与外观", "只在电脑客户端上生效", None)
        .child(dynamic(move || setting("界面主题", "",
            segments(&ui.theme.get(), &[("system", "跟随系统"), ("light", "浅色"), ("dark", "深色")], move |key| {
                ui.theme.set(key.into());
            }))))
        .child(dynamic(move || {
            let enabled = ui.launch_at_login.get();
            setting("开机自动启动", "打开电脑登录后，自动运行 Lumi",
                toggle(enabled, "开机自动启动", move || desktop_shell::toggle_launch_at_login(ui, !enabled)))
        }))
        .child(dynamic(move || {
            let enabled = ui.notify_enabled.get();
            setting("连接状态提醒", "内核启停、网络异常或出口中继时发送系统通知。关闭后首页仍会提示。", toggle(enabled, "连接状态提醒", move || {
                if enabled {
                    ui.notify_enabled.set(false);
                    ui.message.set("系统通知已关闭，首页仍会提示网络异常".into());
                    return;
                }
                ui.owner.run(|| spawn(async move {
                    let granted = nsh_core::element::request_notification_permission().await
                        == nsh_core::notifications::NotificationPermission::Granted;
                    ui.notify_enabled.set(granted);
                    ui.message.set(if granted { "连接状态提醒已开启" } else { "系统未允许通知，首页仍会提示网络异常" }.into());
                }));
            }))
        }))
        .child(setting("呼出 / 隐藏窗口快捷键", "随时按组合键快速打开或收起主界面",
            entry(ui.shortcut_show_window, "Alt+Shift+L", 168., false)))
        .child(setting("一键连接 / 断开快捷键", "不用打开窗口，直接启停内核",
            entry(ui.shortcut_toggle_core, "Alt+Shift+P", 168., false)));
    let shortcuts_save = row().justify_between().px(px(16.)).py(px(11.)).rounded(px(12.))
        .border(px(1.)).border_color(|| theme().border).bg(|| token_color("surface"))
        .child(note("快捷键留空表示不注册，其他选项即时生效"))
        .child(row().child(button("清除快捷键", false, move || {
            ui.shortcut_show_window.set(String::new());
            ui.shortcut_toggle_core.set(String::new());
            desktop_shell::apply_shortcuts(ui, "", "");
        })).child(button("保存更改", true, move || {
            desktop_shell::apply_shortcuts(ui, &ui.shortcut_show_window.get(), &ui.shortcut_toggle_core.get());
        })));
    let backup_restore_card = group("备份与恢复", "把订阅、规则和设置打包成一个文件保存在你电脑上，换设备也能轻松恢复", None)
        .child(setting("导出备份文件", "仅保存在本地（lumi-backup.json），不会上传到任何服务器。不包含 WebDAV 密码等凭据。",
            button("导出备份", false, move || desktop_shell::export_backup_file(ui))))
        .child(setting("从备份文件恢复", "选择之前导出的文件，会覆盖当前设置并恢复订阅列表。",
            button("选择文件导入", false, move || desktop_shell::import_backup_file(ui))));

    // Put each settings section into a left-rail category view (desktop) or pill tabs (mobile).
    const CATS: [(usize, &str, Icon); 6] = [
        (0, "内核与模式", Icon::Cpu),
        (1, "网络与 TUN", Icon::Shield),
        (2, "DNS 与 FakeIP", Icon::Globe),
        (3, "桌面体验", Icon::Zap),
        (4, "备份与恢复", Icon::Download),
        (5, "应用更新", Icon::Refresh),
    ];

    let tab = ui.settings_tab.get();
    let wide = is_desktop() && window().width > px(980.);
    let panel = if wide { view().flex_1() } else { view().w_full() }.min_w(px(0.)).gap(px(14.));
    let panel = match tab {
        1 => panel.child(proxy_card).child(tun_card),
        2 => panel.child(dns_card).child(dns_save),
        3 => panel.child(desktop_card).child(shortcuts_save),
        4 => panel.child(backup_restore_card),
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        5 => {
            let status = ui.release_status.get();
            let auto = ui.update_auto_check.get();
            let action = if status == updates::Status::Checking {
                badge("检查中…", Tone::Slate, false)
            } else {
                button("检查更新", true, move || updates::check(ui))
            };
            let preference = if ui.update_pending.get() {
                badge("同步中…", Tone::Slate, false)
            } else {
                toggle(auto, "自动检查更新", move || updates::sync_preference(ui, Some(!auto)))
            };
            #[cfg(windows)]
            let action = match status {
                updates::Status::Downloading => badge("下载中…", Tone::Slate, false),
                updates::Status::ReadyFull | updates::Status::ReadyDelta => button("立即重启", true, move || updates::restart(ui)),
                _ => action,
            };
            #[cfg(windows)]
            let (startup, policy) = ("启动时检查新版本，默认先询问是否安装。", "优先下载增量补丁，不适用时改用完整更新包。安装时会短暂中断连接。");
            #[cfg(not(windows))]
            let (startup, policy) = ("启动时静默检查。若已授权 NSH 自动安装，可在退出时安装。", "由 NSH 验签并优先通过增量补丁更新完整应用，安装结果请重启后核对版本。");
            let mut card = group("应用更新", format!("当前版本 v{} · {}", updates::current(), status.label()), Some(action))
                .child(setting("自动检查更新", startup, preference))
                .child(setting("签名更新", policy, badge("NSH", Tone::Slate, false)))
                .child(setting("手动获取", "GitHub · xiaoyumuxi/Lumi-release", button("查看官方发布页", false, move || updates::open(ui))));
            #[cfg(windows)]
            {
                let automatic = ui.update_auto_install.get();
                let control = if ui.update_pending.get() {
                    badge("同步中…", Tone::Slate, false)
                } else {
                    toggle(automatic, "自动下载并安装", move || updates::auto_install(ui, !automatic))
                };
                card = card.child(setting("自动下载并安装", "开启自动检查后，允许后台下载，在托盘选择「退出 Lumi」时安装。关闭窗口不会安装。", control));
            }
            if updates::is_translocated() {
                card = card.child(dashed_note("当前运行在 macOS 只读隔离路径（AppTranslocation），无法应用内增量更新。请在终端执行 xattr -dr com.apple.quarantine /Applications/Lumi.app 后重启 Lumi。"));
            }
            panel.child(card)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        5 => {
            let mode = ui.update_mode.get();
            let auto = ui.update_auto_check.get();
            let unavailable = "当前客户端尚未接入发布源，无法检查更新";
            let updates = group("应用更新与升级方式", format!("当前版本 v{} · 未检查", env!("CARGO_PKG_VERSION")),
                Some(button("检查更新", true, move || {
                    ui.update_status.set(unavailable.into());
                    ui.message.set(unavailable.into());
                })))
                .child(setting("更新方式", "增量更新只下载变化补丁；全量更新下载完整安装包。当前选项仅在本次会话中保留。",
                    segments(&mode, &[("delta", "增量更新"), ("full", "全量更新"), ("off", "关闭更新")], move |key| {
                        ui.update_mode.set(key.into());
                        if key == "off" {
                            ui.update_auto_check.set(false);
                        }
                    })))
                .child(setting("自动检查更新", "启动 Lumi 时检查新版本，不强制安装。尚未接入自动检查。",
                    toggle(auto && mode != "off", "自动检查更新", move || {
                        if ui.update_mode.get_untracked() == "off" {
                            ui.fail("请先选择增量或全量更新");
                        } else {
                            ui.update_auto_check.set(!auto);
                        }
                    })))
                .child(dynamic(move || {
                    let status = ui.update_status.get();
                    let label = if status == unavailable { unavailable } else { "尚未检查更新" };
                    setting(label, "未连接发布源，无法获取版本、下载补丁或校验 SHA-256。",
                        badge("未接入", Tone::Slate, false))
                }));
            panel.child(updates)
        }
        _ => panel.child(connection).child(ports_card).child(ports_save),
    };
    let mut nav = if wide {
        view().w(px(184.)).flex_shrink_0()
    } else {
        view().flex_row().flex_wrap()
    }.gap(px(2.));
    for (id, label, glyph) in CATS {
        let active = tab == id;
        nav = nav.child(view().flex_row().items_center().gap(px(8.)).rounded(px(8.))
            .px(px(11.)).py(px(8.))
            .bg(move || if active { theme().sidebar_accent } else { theme().background })
            .hover(move |s| if active { s } else { s.bg(|| token_color("surface")) })
            .active(|s| s.opacity(0.7))
            .on_press(move || {
                ui.confirm_direct.set(false);
                ui.settings_tab.set(id);
            })
            .child(icon(glyph, 14., move || if active { theme().foreground } else { theme().muted_foreground }))
            .child(text(label).text_size(px(12.5))
                .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::MEDIUM })
                .text_color(move || if active { theme().foreground } else { theme().muted_foreground })));
    }
    let split = if wide { view().flex_row().items_start() } else { view() };
    split.gap(px(16.)).child(nav).child(panel)
}

pub(super) fn command_line(cmd: &str) -> View {
    let cmd = cmd.to_owned();
    view()
        .rounded(px(10.))
        .border(px(1.))
        .border_color(|| theme().border.opacity(0.7))
        .bg(|| token_color("surface").opacity(0.8))
        .px_3()
        .py_2()
        .child(
            text(cmd)
                .text_size(px(11.))
                .text_color(|| theme().foreground),
        )
}

pub(super) fn dns_params(fake_range: &str, direct: &str, remote: &str, hosts: &str) -> Value {
    let or_default = |value: &str, fallback: &'static str| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            fallback.to_owned()
        } else {
            trimmed.to_owned()
        }
    };
    let hosts: Vec<String> = hosts
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    json!({
        "dns": {
            "override": true,
            "fakeIpRange": or_default(fake_range, state::DEFAULT_DNS_FAKE_RANGE),
            "directServer": or_default(direct, state::DEFAULT_DNS_DIRECT),
            "remoteServer": or_default(remote, state::DEFAULT_DNS_REMOTE),
            "hosts": hosts,
        }
    })
}

pub(super) fn settings_params(
    mixed: &str,
    api: &str,
    log_level: &str,
    delay_url: &str,
    timeout: &str,
) -> Result<Value, &'static str> {
    let mixed_port = mixed
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or("混合端口需为 1-65535 的整数")?;
    let api_port = api
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or("API 端口需为 1-65535 的整数")?;
    if mixed_port == api_port {
        return Err("混合端口与 API 端口不能相同");
    }
    let level = log_level.trim().to_ascii_lowercase();
    if !matches!(level.as_str(), "trace" | "debug" | "info" | "warn" | "error") {
        return Err("日志级别必须是 trace、debug、info、warn 或 error");
    }
    let url = delay_url.trim();
    let url = if url.is_empty() {
        state::DEFAULT_DELAY_URL
    } else {
        url
    };
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("测速 URL 需以 http:// 或 https:// 开头");
    }
    let timeout_ms = timeout
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|ms| (500..=30000).contains(ms))
        .ok_or("测速超时需为 500-30000 毫秒")?;
    Ok(json!({
        "mixedPort": mixed_port,
        "apiPort": api_port,
        "logLevel": level,
        "delayTestUrl": url,
        "delayTestTimeout": timeout_ms,
    }))
}

pub(super) fn save_params(ui: Ui, body: Value) {
    ui.request("/api/v1/settings", body, move |settings| {
        ui.set_settings(settings);
        ui.reset_settings_draft();
        ui.message.set("设置已保存".into());
    });
}

pub(super) fn save(ui: Ui, body: Value) {
    ui.confirm_direct.set(false);
    ui.request("/api/v1/settings", body, move |settings| {
        ui.set_settings(settings);
        ui.message.set("设置已更新".into());
    });
}
