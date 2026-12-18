use super::*;

fn string<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

/// Applies a `{ok, tunService, status}` service install/uninstall response and
/// reports the outcome in the status bar.
fn apply_tun_service_result(ui: Ui, data: Value, ok_message: &'static str) {
    if data["tunService"].is_object() {
        ui.tun_service.set(data["tunService"].clone());
    }
    if data["status"].is_object() {
        ui.status.set(data["status"].clone());
    }
    ui.message.set(ok_message.to_owned());
}

fn headline(s: impl Into<String>) -> Text {
    text(s.into())
        .text_size(px(20.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(|| theme().foreground)
}

fn detail_row(label: impl Into<String>, value: impl Into<String>) -> View {
    view()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            text(label.into())
                .text_size(px(12.))
                .text_color(|| theme().muted_foreground),
        )
        .child(
            text(value.into())
                .text_size(px(12.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(|| theme().foreground),
        )
}

fn dashed_note(label: impl Into<String>) -> View {
    let label = label.into();
    view()
        .items_center()
        .justify_center()
        .rounded(px(14.))
        .border(px(1.))
        .border_color(|| theme().border.opacity(0.8))
        .bg(|| token_color("surface").opacity(0.6))
        .p_4()
        .child(
            text(label)
                .text_size(px(12.))
                .text_color(|| theme().muted_foreground),
        )
}

fn warning_box(msg: impl Into<String>) -> View {
    let msg = msg.into();
    view()
        .rounded(px(12.))
        .border(px(1.))
        .border_color(|| token_color("warn").opacity(0.3))
        .bg(|| token_color("warn").opacity(0.1))
        .px_3()
        .py_2p5()
        .child(
            text(msg)
                .text_size(px(12.))
                .text_color(|| theme().foreground),
        )
}

fn meta_chip(icon_name: Icon, value: impl Into<String>) -> View {
    let value = value.into();
    view()
        .h(px(24.))
        .flex_row()
        .items_center()
        .gap_1p5()
        .rounded(px(999.))
        .border(px(1.))
        .border_color(|| theme().border.opacity(0.7))
        .bg(|| token_color("surface").opacity(0.7))
        .px_2p5()
        .child(icon(icon_name, 11., || theme().muted_foreground))
        .child(
            text(value)
                .text_size(px(11.))
                .text_color(|| theme().muted_foreground),
        )
}

fn mode_label(mode: &str) -> &'static str {
    match mode {
        "rule" => "规则模式",
        "direct" => "直连模式",
        _ => "全局模式",
    }
}

fn status_mode(status: &Value) -> &str {
    let top = string(status, "mode");
    if top.is_empty() {
        string(&status["settings"], "mode")
    } else {
        top
    }
}

/// Zero-downtime mode switch buttons shared by the dashboard and settings.
fn mode_switch_row(ui: Ui, current: &str) -> View {
    let mut buttons = row();
    for (key, label) in [("global", "全局"), ("rule", "规则"), ("direct", "直连")] {
        let active = current == key;
        buttons = buttons.child(button(
            if active {
                format!("{label} · 当前")
            } else {
                label.to_owned()
            },
            active,
            move || ui.set_mode(key),
        ));
    }
    view()
        .gap_1p5()
        .child(
            text("运行模式 · 零中断热切换")
                .text_size(px(11.))
                .text_color(|| theme().muted_foreground),
        )
        .child(buttons)
}

fn protocol_tone(protocol: &str) -> Tone {
    match protocol {
        "Hysteria2" => Tone::Violet,
        "VLESS" => Tone::Blue,
        "Trojan" => Tone::Amber,
        "VMess" => Tone::Sky,
        "Shadowsocks" => Tone::Sky,
        _ => Tone::Slate,
    }
}

fn protocol_badge(protocol: &str) -> View {
    badge(
        if protocol.is_empty() {
            "未知协议"
        } else {
            protocol
        },
        protocol_tone(protocol),
        false,
    )
}

/// Formats a subscription expiry timestamp (unix milliseconds) as a status
/// label with its tone; `0` means the subscription did not report one.
fn expire_status(expire_ms: u64) -> Option<(String, Tone)> {
    if expire_ms == 0 {
        return None;
    }
    let now = nsh_core::time::unix_ms().max(0.) as u64;
    if expire_ms <= now {
        Some(("订阅已过期".into(), Tone::Red))
    } else {
        let days = (expire_ms - now) / 86_400_000;
        if days == 0 {
            Some(("今日到期".into(), Tone::Amber))
        } else if days < 7 {
            Some((format!("有效期剩余 {days} 天"), Tone::Amber))
        } else {
            Some((format!("有效期剩余 {days} 天"), Tone::Green))
        }
    }
}

fn quota_bar(used: u64, total: u64) -> View {
    let pct = ((used as f32 / total as f32) * 100.).clamp(0., 100.);
    view()
        .gap_1p5()
        .rounded(px(12.))
        .border(px(1.))
        .border_color(|| theme().border.opacity(0.7))
        .bg(|| token_color("surface").opacity(0.7))
        .px_3()
        .py_2p5()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text(format!("{} / {}", fmt_bytes(used), fmt_bytes(total)))
                        .text_size(px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(|| theme().foreground),
                )
                .child(
                    text(format!("{pct:.0}%"))
                        .text_size(px(12.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(|| theme().primary),
                ),
        )
        .child(
            view()
                .h(px(6.))
                .w_full()
                .overflow_hidden()
                .rounded(px(999.))
                .bg(|| theme().muted)
                .child(
                    view()
                        .h(px(6.))
                        .w(relative(pct / 100.))
                        .rounded(px(999.))
                        .bg_linear_to_r()
                        .gradient_from(|| theme().primary)
                        .gradient_to(|| theme().chart_5),
                ),
        )
}

/// Quick-pick chips for nodes of the active profile. With `exclude_current`
/// the currently selected primary node is omitted (for backup selection).
fn node_chips(ui: Ui, target: Signal<String>, exclude_current: bool) -> Option<View> {
    let data = ui.nodes.get();
    let list = data["nodes"].as_array()?;
    let current = string(&data, "selectedNode").to_owned();
    let mut chips = view().flex_row().flex_wrap().gap_1p5();
    let mut count = 0;
    for node in list {
        let name = string(node, "name").to_owned();
        if name.is_empty() || (exclude_current && name == current) {
            continue;
        }
        if count == 12 {
            break;
        }
        count += 1;
        let fill = name.clone();
        chips = chips.child(button(name, false, move || target.set(fill.clone())));
    }
    if count == 0 {
        return None;
    }
    Some(
        view()
            .gap_1p5()
            .child(
                text(if exclude_current {
                    "快捷选择备用节点"
                } else {
                    "快捷选择当前配置节点"
                })
                .text_size(px(11.))
                .text_color(|| theme().muted_foreground),
            )
            .child(chips),
    )
}

fn fmt_uptime(running: bool, started: u64) -> String {
    if !running || started == 0 {
        return "未运行".into();
    }
    let start_ms = if started < 1_000_000_000_000 {
        started as f64 * 1000.
    } else {
        started as f64
    };
    let secs = ((nsh_core::time::unix_ms() - start_ms) / 1000.).max(0.) as u64;
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

pub(super) fn page(ui: Ui, tab: usize) -> View {
    if !is_desktop() {
        return mobile(ui, tab);
    }
    match tab {
        0 => view().child(dynamic(move || dashboard(ui))),
        1 => nodes(ui),
        2 => subscription(ui),
        3 => tailnet(ui),
        4 => routes(ui),
        5 => connections(ui),
        6 => logs(ui),
        7 => connectivity(ui),
        _ => settings(ui),
    }
}

fn mobile(ui: Ui, tab: usize) -> View {
    let setup = || {
        button("打开 VPN 配置", true, move || {
            ui.open("lumi://vpn/setup")
        })
    };
    match tab {
        0 => card()
            .child(note("LUMI   /   系统隧道"))
            .child(dynamic(move || {
                let s = ui.status.get();
                let label = if s["supervisor"] == "lumi-android-rust" && s["coreState"] == "running" {
                    format!("隧道运行中 · {}", string(&s, "selectedNode"))
                } else {
                    "系统 VPN".to_owned()
                };
                view().child(headline(label))
            }))
            .child(note(
                "首次连接请先导入订阅并授权。连接状态以系统 VPN 指示为准。",
            ))
            .child(
                row()
                    .child(button("连接", true, move || ui.open("lumi://vpn/start")))
                    .child(button("断开", false, move || ui.open("lumi://vpn/stop"))),
            )
            .child(setup()),
        3 => card()
            .child(section_header(
                Icon::Tailscale,
                Tone::Green,
                "Tailscale",
                "内置小核 (tsnet)",
                None,
            ))
            .child(note(
                "桌面端由内置 lumi-tailscale 用户态小核提供 Tailscale 连接并自动分流共存；移动端请在系统 VPN 设置中连接。",
            ))
            .child(button("打开 Tailscale 设置", true, move || {
                ui.open("lumi://vpn/tailscale")
            })),
        _ => {
            let desc = match tab {
                1 => "在系统配置中选择要连接的节点。",
                2 => "在系统配置中导入订阅或节点。",
                4 => "分流规则在桌面端配置；移动端由系统 VPN 管理流量。",
                5 => "当前核心未提供活动连接明细接口。",
                6 => "当前核心未提供日志流接口。",
                7 => "当前核心未提供 HTTP 连通性或延迟测试接口。",
                _ => "移动端由系统 VPN 管理，桌面代理的回退设置不适用于此设备。",
            };
            card()
                .child(headline(TABS[tab]))
                .child(note(desc))
                .child(setup())
        }
    }
}

fn dashboard(ui: Ui) -> View {
    let status = ui.status.get();
    let profiles = ui.profiles.get();
    let tail = ui.tail.get();
    let wide = window().width >= px(1080.);
    let span = |a: u16, b: u16| if wide { a } else { b };
    view()
        .grid()
        .grid_cols(12u16)
        .gap_4()
        .child(active_strip(ui, &status, span(8, 12)))
        .child(sub_card(ui, &status, &profiles, span(4, 12)))
        .child(traffic_card(ui, &status, span(8, 12)))
        .child(
            view()
                .gap_4()
                .col_span(span(4, 12))
                .child(status_row_card(ui, &status))
                .child(conn_row_card(ui, &status)),
        )
        .child(tailscale_card(ui, &tail, span(7, 12)))
        .child(quick_nodes_card(ui, &status, span(5, 12)))
}

fn active_strip(ui: Ui, status: &Value, span: u16) -> View {
    let state = string(status, "coreState");
    let running = state == "running";
    let name = string(status, "selectedNode");
    let read_error = string(status, "readError");
    let last_error = string(status, "lastError");
    let settings = &status["settings"];
    let version = string(status, "version");
    let supervisor = string(status, "supervisor");
    let (state_label, state_tone) = match state {
        "running" => ("运行中", Tone::Green),
        "stopped" => ("未运行", Tone::Slate),
        "error" => ("连接异常", Tone::Red),
        "restarting" => ("重启中", Tone::Amber),
        _ if status.is_null() => ("读取中", Tone::Slate),
        _ => ("服务不可用", Tone::Amber),
    };
    let started = status["startedAt"].as_u64().unwrap_or(0);
    let uptime = fmt_uptime(running, started);
    let port = settings["mixedPort"]
        .as_u64()
        .map(|p| format!("127.0.0.1:{p}"))
        .unwrap_or_else(|| "—".into());
    let mode_key = status_mode(status).to_owned();
    let mode = mode_label(&mode_key);
    let proxy_on = status["systemProxyActive"] == true || settings["systemProxy"] == true;
    let tun_on = status["tunActive"] == true || settings["tunMode"] == true;
    let fake_on = status["fakeIp"] == true || settings["fakeIp"] == true;
    let lan_on = status["allowLan"] == true || settings["allowLan"] == true;
    let profiles = ui.profiles.get();
    let active_id = status["activeProfileId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| profiles["activeProfileId"].as_str())
        .unwrap_or("");
    let profile_name = profiles
        .get("profiles")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .find(|p| p["id"].as_str() == Some(active_id) && !active_id.is_empty())
        })
        .and_then(|p| p["name"].as_str())
        .unwrap_or("")
        .to_owned();
    let meta = if supervisor.is_empty() {
        format!(
            "{mode} · v{}",
            if version.is_empty() { "—" } else { version }
        )
    } else {
        format!(
            "{mode} · v{} · {supervisor}",
            if version.is_empty() { "—" } else { version }
        )
    };
    let mut card_view = card()
        .col_span(span)
        .p_5()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    text("CURRENT NODE")
                        .text_size(px(10.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .letter_spacing(px(1.8))
                        .text_color(|| theme().muted_foreground),
                )
                .child(badge(state_label, state_tone, running)),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2p5()
                .flex_wrap()
                .child(
                    text(if name.is_empty() {
                        "未选择节点".to_owned()
                    } else {
                        name.to_owned()
                    })
                    .text_size(px(24.))
                    .font_weight(FontWeight::BOLD)
                    .text_color(|| theme().foreground),
                )
                .child(badge(state_label, state_tone, false)),
        )
        .child(
            text(meta)
                .text_size(px(12.))
                .text_color(|| theme().muted_foreground)
                .truncate(),
        )
        .child(
            {
                let mut chips = view()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(meta_chip(Icon::Clock, uptime))
                    .child(meta_chip(Icon::Globe, port))
                    .child(meta_chip(
                        Icon::Cpu,
                        format!("v{}", if version.is_empty() { "—" } else { version }),
                    ))
                    .child(meta_chip(
                        Icon::Layers,
                        if profile_name.is_empty() {
                            "未选择配置".to_owned()
                        } else {
                            profile_name
                        },
                    ));
                if proxy_on {
                    chips = chips.child(badge("系统代理", Tone::Blue, false));
                }
                if tun_on || fake_on {
                    chips = chips.child(badge("TUN + FakeIP", Tone::Violet, false));
                }
                if lan_on {
                    chips = chips.child(badge("局域网", Tone::Amber, false));
                }
                chips
            },
        )
        .child(mode_switch_row(ui, &mode_key))
        .child(
            row()
                .child(if status.is_null() || !read_error.is_empty() {
                    button("刷新状态", true, move || ui.refresh())
                } else if matches!(state, "running" | "stopped" | "error") {
                    button(if running { "断开" } else { "连接" }, true, move || {
                        ui.toggle_core()
                    })
                } else {
                    button("刷新状态", false, move || ui.refresh())
                })
                .child(button("切换节点", false, move || ui.navigate(1)))
                .child(button("订阅管理", false, move || ui.navigate(2))),
        );
    if !read_error.is_empty() {
        card_view = card_view.child(warning_box(format!("无法读取内核状态 · {read_error}")));
    } else if !last_error.is_empty() {
        card_view = card_view.child(warning_box(format!("最近错误 · {last_error}")));
    }
    card_view
}

fn sub_card(ui: Ui, status: &Value, profiles: &Value, span: u16) -> View {
    let active_id = status["activeProfileId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| profiles["activeProfileId"].as_str())
        .unwrap_or("");
    let profile = active_profile(profiles, active_id);
    let format = profile
        .and_then(|p| p["format"].as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("—")
        .to_owned();
    let tailscale_only = status["tailscaleOnly"] == true;
    let name = profile
        .and_then(|p| p["name"].as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(if tailscale_only {
            if status["tailscaleExitNode"] == true {
                "仅 Tailscale · 出口节点"
            } else {
                "仅 Tailscale · 直连"
            }
        } else if active_id.is_empty() {
            "未选择订阅"
        } else {
            "配置摘要不可用"
        })
        .to_owned();
    let kind = profile.and_then(|p| p["kind"].as_str()).unwrap_or("");
    let nodes = profile.and_then(|p| p["nodes"].as_u64()).unwrap_or(0);
    let used = profile.and_then(|p| p["used"].as_u64()).unwrap_or(0);
    let total = profile.and_then(|p| p["total"].as_u64()).unwrap_or(0);
    let meta = if profile.is_some() {
        format!(
            "{} · {nodes} 个节点",
            if kind == "remote" {
                "远程订阅"
            } else {
                "本地配置"
            }
        )
    } else if !active_id.is_empty() {
        format!("活动配置 · {active_id}")
    } else if tailscale_only {
        if status["tailscaleExitNode"] == true {
            "内置 Tailscale 出口节点模式 · 按运行模式与路由规则分流".into()
        } else {
            "内置 Tailscale 直连模式 · 其他流量走 DIRECT".into()
        }
    } else {
        "粘贴订阅链接或配置内容后可在此查看摘要。".into()
    };
    let mut c = card()
        .col_span(span)
        .child(section_header(
            Icon::Layers,
            Tone::Violet,
            "配置",
            "",
            Some(badge(format, Tone::Blue, false)),
        ))
        .child(
            text(name)
                .text_size(px(14.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(|| theme().foreground)
                .truncate(),
        )
        .child(
            text(meta)
                .text_size(px(11.))
                .text_color(|| theme().muted_foreground)
                .truncate(),
        );
    if total > 0 {
        let pct = ((used as f32 / total as f32) * 100.).clamp(0., 100.);
        c = c.child(
            view()
                .gap_1p5()
                .rounded(px(12.))
                .border(px(1.))
                .border_color(|| theme().border.opacity(0.7))
                .bg(|| token_color("surface").opacity(0.7))
                .px_3()
                .py_2p5()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            text(format!("{} / {}", fmt_bytes(used), fmt_bytes(total)))
                                .text_size(px(12.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(|| theme().foreground),
                        )
                        .child(
                            text(format!("{:.0}%", pct))
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(|| theme().primary),
                        ),
                )
                .child(
                    view()
                        .h(px(6.))
                        .w_full()
                        .overflow_hidden()
                        .rounded(px(999.))
                        .bg(|| theme().muted)
                        .child(
                            view()
                                .h(px(6.))
                                .w(relative(pct / 100.))
                                .rounded(px(999.))
                                .bg_linear_to_r()
                                .gradient_from(|| theme().primary)
                                .gradient_to(|| theme().chart_5),
                        ),
                ),
        );
    } else if profile.is_some() {
        c = c.child(
            view()
                .gap_1()
                .rounded(px(12.))
                .border(px(1.))
                .border_color(|| theme().border.opacity(0.7))
                .bg(|| token_color("surface").opacity(0.7))
                .px_3()
                .py_2p5()
                .child(
                    text("本地配置")
                        .text_size(px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(|| theme().foreground),
                )
                .child(
                    text(format!("{nodes} 个节点 · 无远端配额信息"))
                        .text_size(px(11.))
                        .text_color(|| theme().muted_foreground),
                ),
        );
    } else if !profiles.is_null() && profiles.get("profiles").is_none() {
        c = c.child(dashed_note("当前核心未返回配置列表。"));
    }
    let mut actions = row().child(button("管理订阅", false, move || ui.navigate(2)));
    if !tailscale_only && profile.is_some() && status["tailscaleState"] == "Running" {
        actions = actions.child(button("仅 Tailscale 模式", false, move || {
            ui.patch(
                "/api/v1/settings",
                json!({"activeProfileId": ""}),
                move |_| {
                    ui.message.set("已切到仅 Tailscale 模式".into());
                },
            );
        }));
    }
    c.child(actions)
}

fn traffic_card(ui: Ui, status: &Value, span: u16) -> View {
    let running = status["coreState"] == "running";
    let up_speed = status["uploadSpeed"].as_u64().unwrap_or(0);
    let down_speed = status["downloadSpeed"].as_u64().unwrap_or(0);
    let up_total = status["uploadTotal"].as_u64().unwrap_or(0);
    let down_total = status["downloadTotal"].as_u64().unwrap_or(0);
    let (badge_label, badge_tone) = if running {
        ("实时采样", Tone::Green)
    } else {
        ("未运行", Tone::Slate)
    };

    // 最近 24 组采样，右侧对齐；不足 24 组时左侧补零，仅作视觉底线，不代表估算数据。
    let history = ui.traffic_history.get();
    let mut samples = vec![(0u64, 0u64); 24];
    let take = history.len().min(24);
    if take > 0 {
        samples[24 - take..].copy_from_slice(&history[history.len() - take..]);
    }
    let peak = samples
        .iter()
        .flat_map(|(up, down)| [*up, *down])
        .max()
        .unwrap_or(0);
    let bar_h = move |v: u64| -> f32 {
        if peak == 0 || v == 0 {
            2.
        } else {
            (2. + (v as f32 / peak as f32) * 54.).min(56.)
        }
    };
    let mut bars = view().h(px(64.)).w_full().flex_row().items_end().gap(px(3.));
    for (up, down) in &samples {
        bars = bars.child(
            view()
                .flex_1()
                .min_w(px(0.))
                .h_full()
                .flex_row()
                .items_end()
                .gap(px(1.))
                .child(
                    view()
                        .flex_1()
                        .h(px(bar_h(*up)))
                        .rounded_t(px(2.))
                        .bg(|| theme().chart_5),
                )
                .child(
                    view()
                        .flex_1()
                        .h(px(bar_h(*down)))
                        .rounded_t(px(2.))
                        .bg(|| theme().primary),
                ),
        );
    }

    card()
        .col_span(span)
        .child(section_header(
            Icon::Activity,
            Tone::Sky,
            "实时流量",
            "6 秒采样 · 最近 24 组",
            Some(badge(badge_label, badge_tone, false)),
        ))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_3()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(160.))
                        .gap_0p5()
                        .rounded(px(12.))
                        .border(px(1.))
                        .border_color(|| theme().border.opacity(0.7))
                        .bg(|| token_color("surface").opacity(0.6))
                        .px_3()
                        .py_2p5()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .child(
                                    view()
                                        .size(px(6.))
                                        .rounded(px(999.))
                                        .bg(|| theme().chart_5),
                                )
                                .child(
                                    text("上行速率")
                                        .text_size(px(11.))
                                        .text_color(|| theme().muted_foreground),
                                ),
                        )
                        .child(
                            text(format!("{}/s", fmt_bytes(up_speed)))
                                .text_size(px(18.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(|| theme().foreground),
                        )
                        .child(
                            text(format!("累计上行 {}", fmt_bytes(up_total)))
                                .text_size(px(11.))
                                .text_color(|| theme().muted_foreground),
                        ),
                )
                .child(
                    view()
                        .flex_1()
                        .min_w(px(160.))
                        .gap_0p5()
                        .rounded(px(12.))
                        .border(px(1.))
                        .border_color(|| theme().border.opacity(0.7))
                        .bg(|| token_color("surface").opacity(0.6))
                        .px_3()
                        .py_2p5()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .child(
                                    view()
                                        .size(px(6.))
                                        .rounded(px(999.))
                                        .bg(|| theme().primary),
                                )
                                .child(
                                    text("下行速率")
                                        .text_size(px(11.))
                                        .text_color(|| theme().muted_foreground),
                                ),
                        )
                        .child(
                            text(format!("{}/s", fmt_bytes(down_speed)))
                                .text_size(px(18.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(|| theme().foreground),
                        )
                        .child(
                            text(format!("累计下行 {}", fmt_bytes(down_total)))
                                .text_size(px(11.))
                                .text_color(|| theme().muted_foreground),
                        ),
                ),
        )
        .child(
            view()
                .gap_1p5()
                .rounded(px(12.))
                .border(px(1.))
                .border_color(|| theme().border.opacity(0.7))
                .bg(|| token_color("surface").opacity(0.5))
                .px_3()
                .py_2p5()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            text(if running {
                                "速率趋势 · 上行 / 下行"
                            } else {
                                "核心未运行 · 采样归零"
                            })
                            .text_size(px(11.))
                            .text_color(|| theme().muted_foreground),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2p5()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .child(
                                            view()
                                                .size(px(8.))
                                                .rounded(px(2.))
                                                .bg(|| theme().chart_5),
                                        )
                                        .child(
                                            text("上行")
                                                .text_size(px(11.))
                                                .text_color(|| theme().muted_foreground),
                                        ),
                                )
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .child(
                                            view()
                                                .size(px(8.))
                                                .rounded(px(2.))
                                                .bg(|| theme().primary),
                                        )
                                        .child(
                                            text("下行")
                                                .text_size(px(11.))
                                                .text_color(|| theme().muted_foreground),
                                        ),
                                ),
                        ),
                )
                .child(bars),
        )
}

fn status_row_card(ui: Ui, status: &Value) -> View {
    let expanded = ui.status_open.get();
    let version = string(status, "version");
    let running = status["coreState"] == "running";
    let started = status["startedAt"].as_u64().unwrap_or(0);
    let uptime = fmt_uptime(running, started);
    let memory = status["memoryBytes"]
        .as_u64()
        .map(fmt_bytes)
        .unwrap_or_else(|| "—".into());
    let tasks = status["activeInboundTasks"]
        .as_u64()
        .or_else(|| status["goroutines"].as_u64())
        .map(|n| n.to_string())
        .unwrap_or_else(|| "—".into());
    let shards = status["shards"].as_u64();
    let pid = status["workerPid"].as_u64().unwrap_or(0);
    let task_detail = match (shards, pid > 0) {
        (Some(s), true) => format!("{tasks} · {s} 分片 · #{pid}"),
        (Some(s), false) => format!("{tasks} · {s} 分片"),
        (None, true) => format!("{tasks} · #{pid}"),
        (None, false) => tasks.clone(),
    };
    let restarts = status["restartCount"].as_u64().unwrap_or(0);
    let mixed = status["settings"]["mixedPort"]
        .as_u64()
        .map(|p| format!("127.0.0.1:{p}"))
        .unwrap_or_else(|| "—".into());
    let mem_pct = status["memoryBytes"]
        .as_u64()
        .map(|b| ((b as f32 / 140_000_000.) * 100.).clamp(0., 100.))
        .unwrap_or(0.);
    let mut c = view()
        .overflow_hidden()
        .rounded(px(16.))
        .border(px(1.))
        .border_color(|| theme().border)
        .bg(|| theme().card)
        .shadow_xs()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2p5()
                .px_4()
                .py_3()
                .hover(|s| s.bg(|| token_color("surface").opacity(0.6)))
                .active(|s| s.opacity(0.75))
                .on_press(move || ui.status_open.update(|v| *v = !*v))
                .child(
                    view()
                        .min_w(px(0.))
                        .flex_1()
                        .flex_row()
                        .items_center()
                        .gap_2p5()
                        .child(
                            view()
                                .size(px(28.))
                                .flex_shrink_0()
                                .items_center()
                                .justify_center()
                                .rounded(px(8.))
                                .bg(|| theme().muted)
                                .child(icon(Icon::Cpu, 14., || theme().primary)),
                        )
                        .child(
                            view()
                                .min_w(px(0.))
                                .flex_1()
                                .gap_0p5()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            text("状态")
                                                .text_size(px(13.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(|| theme().foreground),
                                        )
                                        .child(badge(
                                            if version.is_empty() { "—" } else { version },
                                            if status.is_null() {
                                                Tone::Slate
                                            } else {
                                                Tone::Blue
                                            },
                                            false,
                                        )),
                                )
                                .child(
                                    text(if status.is_null() {
                                        "读取内核状态…".to_owned()
                                    } else {
                                        format!("{memory} · {tasks} 任务 · {uptime}")
                                    })
                                    .text_size(px(11.))
                                    .text_color(|| theme().muted_foreground)
                                    .truncate(),
                                ),
                        ),
                )
                .child(icon(
                    if expanded {
                        Icon::ChevronDown
                    } else {
                        Icon::ChevronRight
                    },
                    14.,
                    || theme().muted_foreground,
                )),
        );
    if expanded {
        c = c.child(
            view()
                .gap_2p5()
                .border_t(px(1.))
                .border_t_color(|| theme().border.opacity(0.7))
                .bg(|| token_color("surface").opacity(0.5))
                .px_4()
                .py_3()
                .child(
                    view().gap_1p5().child(detail_row("内存", memory)).child(
                        view()
                            .h(px(6.))
                            .w_full()
                            .overflow_hidden()
                            .rounded(px(999.))
                            .bg(|| theme().muted)
                            .child(
                                view()
                                    .h(px(6.))
                                    .w(relative(mem_pct / 100.))
                                    .rounded(px(999.))
                                    .bg(|| theme().primary),
                            ),
                    ),
                )
                .child(detail_row("活动任务 / 分片 / PID", task_detail))
                .child(detail_row(
                    if restarts > 0 {
                        format!("运行时长（守护重启 {restarts}）")
                    } else {
                        "运行时长".into()
                    },
                    uptime,
                ))
                .child(detail_row("混合端口", mixed)),
        );
    }
    c
}

fn conn_row_card(ui: Ui, status: &Value) -> View {
    let running = status["coreState"] == "running";
    let active = status["activeConnections"].as_u64().unwrap_or(0);
    let up_speed = status["uploadSpeed"].as_u64().unwrap_or(0);
    let down_speed = status["downloadSpeed"].as_u64().unwrap_or(0);
    let up_total = status["uploadTotal"].as_u64().unwrap_or(0);
    let down_total = status["downloadTotal"].as_u64().unwrap_or(0);
    let (badge_label, badge_tone) = if running {
        (format!("{active} 活跃"), Tone::Green)
    } else {
        ("未运行".to_owned(), Tone::Slate)
    };
    let subtitle = if running {
        format!(
            "↑ {}/s · ↓ {}/s · 累计 ↑{} ↓{}",
            fmt_bytes(up_speed),
            fmt_bytes(down_speed),
            fmt_bytes(up_total),
            fmt_bytes(down_total)
        )
    } else {
        "启动核心后实时统计活跃连接与流量".to_owned()
    };
    view()
        .overflow_hidden()
        .rounded(px(16.))
        .border(px(1.))
        .border_color(|| theme().border)
        .bg(|| theme().card)
        .shadow_xs()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2p5()
                .px_4()
                .py_3()
                .hover(|s| s.bg(|| token_color("surface").opacity(0.6)))
                .active(|s| s.opacity(0.75))
                .on_press(move || ui.navigate(5))
                .child(
                    view()
                        .min_w(px(0.))
                        .flex_1()
                        .flex_row()
                        .items_center()
                        .gap_2p5()
                        .child(
                            view()
                                .size(px(28.))
                                .flex_shrink_0()
                                .items_center()
                                .justify_center()
                                .rounded(px(8.))
                                .bg(|| theme().muted)
                                .child(icon(Icon::Activity, 14., || tone_bg(Tone::Green))),
                        )
                        .child(
                            view()
                                .min_w(px(0.))
                                .flex_1()
                                .gap_0p5()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            text("连接")
                                                .text_size(px(13.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(|| theme().foreground),
                                        )
                                        .child(badge(badge_label, badge_tone, false)),
                                )
                                .child(
                                    text(subtitle)
                                        .text_size(px(11.))
                                        .text_color(|| theme().muted_foreground)
                                        .truncate(),
                                ),
                        ),
                )
                .child(icon(Icon::ChevronRight, 14., || theme().muted_foreground)),
        )
}

fn tailscale_card(ui: Ui, t: &Value, span: u16) -> View {
    let enabled = t["enabled"] == true;
    let available = t["available"] == true;
    let running = enabled && t["backendState"] == "Running";
    let auth_url = string(t, "authUrl").to_owned();
    let needs_login = enabled
        && !running
        && (t["backendState"] == "NeedsLogin" || !auth_url.is_empty());
    let online_peers: Vec<&Value> = t["peers"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter(|p| p["online"] == true && p["self"] != true && !string(p, "ip").is_empty())
                .collect()
        })
        .unwrap_or_default();
    let online = t["peers"]
        .as_array()
        .map(|list| list.iter().filter(|p| p["online"] == true).count())
        .unwrap_or(0);
    let (label, tone) = if t.is_null() {
        ("读取中", Tone::Slate)
    } else if t["readError"].is_string() {
        ("不可用", Tone::Red)
    } else if !enabled {
        ("已关闭", Tone::Slate)
    } else if !available {
        ("不可用", Tone::Red)
    } else if needs_login {
        ("待登录", Tone::Amber)
    } else if running {
        ("运行中", Tone::Green)
    } else {
        ("已停止", Tone::Slate)
    };
    let subtitle = if t.is_null() {
        "正在读取内置小核…".to_owned()
    } else if t["readError"].is_string() {
        "内置小核状态读取失败".to_owned()
    } else if !enabled {
        "内置小核 (tsnet) · 未开启".to_owned()
    } else if !available {
        "内置小核不可用".to_owned()
    } else if needs_login {
        "内置小核 (tsnet) · 待登录授权".to_owned()
    } else if running {
        format!("内置小核 (tsnet) · 在线 {} 台设备", online)
    } else {
        "内置小核 (tsnet) · 已停止".to_owned()
    };
    let mut c = card().col_span(span).child(section_header(
        Icon::Tailscale,
        Tone::Green,
        "Tailscale",
        subtitle,
        Some(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(badge("内置小核", Tone::Sky, false))
                .child(badge(label, tone, false))
                .child(button("管理", false, move || ui.navigate(3))),
        ),
    ));
    if t.is_null() {
        c = c.child(note("正在读取内置 Tailscale 小核状态…"));
    } else if let Some(e) = t["readError"].as_str() {
        c = c.child(warning_box(e.to_owned()));
    } else if !enabled {
        c = c.child(dashed_note(
            "内置 Tailscale 小核未开启。开启后无需另装客户端，自动与 VPN 规则分流共存（100.64.0.0/10、*.ts.net 与子网路由走内置小核，其余流量照常分流）。",
        ));
    } else if !available {
        let msg = t["error"]
            .as_str()
            .or_else(|| t["message"].as_str())
            .unwrap_or("未找到内置 lumi-tailscale 可执行文件");
        c = c.child(warning_box(msg.to_owned()));
    } else if !auth_url.is_empty() && !running {
        c = c.child(warning_box(
            "需要完成 Tailscale 登录授权，可在 Tailscale 页打开浏览器登录或复制登录链接。",
        ));
    } else if needs_login {
        c = c.child(warning_box(
            "需要登录 Tailscale 完成授权，可在 Tailscale 页获取登录链接。",
        ));
    } else if running {
        let ips = t["tailscaleIPs"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let socks = string(t, "socksAddr");
        let mut detail = String::new();
        if !ips.is_empty() {
            detail.push_str(&format!("本机地址 {ips}"));
        }
        if !socks.is_empty() {
            if !detail.is_empty() {
                detail.push_str(" · ");
            }
            detail.push_str(&format!("分流出口 {socks}"));
        }
        if !detail.is_empty() {
            c = c.child(note(detail));
        }
        if online_peers.is_empty() {
            c = c.child(dashed_note("暂无在线对端设备。"));
        } else {
            let mut list = view().flex_row().flex_wrap().gap_2();
            for p in online_peers.into_iter().take(6) {
                let name = string(p, "name");
                let ip = string(p, "ip").to_owned();
                let copy_ip = ip.clone();
                let exit = p["exitNodeOption"] == true || p["exitNode"] == true;
                list = list.child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .rounded(px(12.))
                        .border(px(1.))
                        .border_color(|| theme().border.opacity(0.7))
                        .bg(|| token_color("surface").opacity(0.7))
                        .px_3()
                        .py_2()
                        .active(|s| s.opacity(0.7))
                        .on_press(move || ui.copy(copy_ip.clone()))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .child(
                                    view()
                                        .size(px(6.))
                                        .rounded(px(999.))
                                        .bg(|| tone_bg(Tone::Green)),
                                )
                                .child(
                                    text(if name.is_empty() {
                                        "未命名设备".to_owned()
                                    } else {
                                        name.to_owned()
                                    })
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(|| theme().foreground),
                                ),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_1p5()
                                .child(if exit {
                                    badge("出口", Tone::Sky, false).into_element()
                                } else {
                                    view().into_element()
                                })
                                .child(
                                    text(ip)
                                        .text_size(px(11.))
                                        .text_color(|| theme().muted_foreground),
                                ),
                        ),
                );
            }
            c = c.child(list);
        }
    } else {
        c = c.child(dashed_note(
            "内置 Tailscale 小核已开启但尚未就绪，可在 Tailscale 页查看详情或重新登录。",
        ));
    }
    c
}

fn conn_status_tone(status: &str) -> Tone {
    match status {
        "ok" => Tone::Green,
        "http_error" => Tone::Amber,
        "timeout" | "failed" => Tone::Red,
        _ => Tone::Slate,
    }
}

fn conn_status_label(status: &str) -> &'static str {
    match status {
        "ok" => "连通",
        "http_error" => "HTTP 异常",
        "timeout" => "超时",
        "failed" => "失败",
        "stopped" => "核心未运行",
        _ => "待测",
    }
}

fn conn_result_summary(result: &Value) -> String {
    match string(result, "status") {
        "ok" | "http_error" => {
            let ms = result["latencyMs"].as_u64().unwrap_or(0);
            let code = result["httpStatus"].as_u64().unwrap_or(0);
            if code > 0 {
                format!("{ms} ms · HTTP {code}")
            } else {
                format!("{ms} ms")
            }
        }
        _ => {
            let detail = string(result, "detail");
            if detail.is_empty() {
                String::new()
            } else {
                detail.to_owned()
            }
        }
    }
}

fn delay_result_badge(delay: &Value) -> Option<View> {
    if !delay.is_object() {
        return None;
    }
    if delay["ok"] == true {
        let ms = delay["delayMs"].as_u64().unwrap_or(0);
        let tone = if ms < 150 {
            Tone::Green
        } else if ms < 400 {
            Tone::Amber
        } else {
            Tone::Red
        };
        Some(badge(format!("{ms} ms"), tone, false))
    } else {
        Some(badge("测速失败", Tone::Red, false))
    }
}

fn delay_badge(delay: &Value, node: &str) -> Option<View> {
    if node.is_empty() || !delay.is_object() || string(delay, "node") != node {
        return None;
    }
    delay_result_badge(delay)
}

fn node_delay_result<'a>(node_delays: &'a Value, node: &str) -> Option<&'a Value> {
    if node.is_empty() {
        return None;
    }
    node_delays.get(node).filter(|v| v.is_object())
}

fn node_delay_badge(node_delays: &Value, node: &str) -> Option<View> {
    node_delay_result(node_delays, node).and_then(delay_result_badge)
}

fn quick_nodes_card(ui: Ui, status: &Value, span: u16) -> View {
    let data = ui.nodes.get();
    let nodes: Vec<Value> = data["nodes"].as_array().cloned().unwrap_or_default();
    let selected = {
        let from_status = string(status, "selectedNode");
        if from_status.is_empty() {
            string(&data, "selectedNode").to_owned()
        } else {
            from_status.to_owned()
        }
    };
    let delay_busy = ui.node_delays_busy.get() || ui.node_delay_busy.get();
    let delay = ui.node_delay.get();
    let delays = ui.node_delays.get();
    let mut c = card().col_span(span).child(section_header(
        Icon::Gauge,
        Tone::Amber,
        "快捷节点",
        if nodes.is_empty() {
            String::new()
        } else {
            format!("{} 个节点", nodes.len())
        },
        Some(button(
            if delay_busy { "测速中…" } else { "测速" },
            false,
            move || ui.test_all_node_delays(),
        )),
    ));
    if nodes.is_empty() {
        c = c.child(dashed_note("暂无节点，请先导入订阅并在节点页选择节点。"));
    } else {
        let mut list = view().gap_2();
        for node in nodes.iter().take(6) {
            let name = string(node, "name").to_owned();
            let protocol = string(node, "protocol").to_owned();
            let is_current = !selected.is_empty() && name == selected;
            let mut item = view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .rounded(px(12.))
                .border(px(1.))
                .border_color(move || {
                    if is_current {
                        theme().primary.opacity(0.35)
                    } else {
                        theme().border.opacity(0.7)
                    }
                })
                .bg(|| token_color("surface").opacity(0.7))
                .px_3()
                .py_2()
                .child(
                    view()
                        .min_w(px(0.))
                        .flex_1()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            text(if name.is_empty() {
                                "未命名节点".to_owned()
                            } else {
                                name.clone()
                            })
                            .text_size(px(12.))
                            .font_weight(if is_current {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::MEDIUM
                            })
                            .text_color(|| theme().foreground)
                            .truncate(),
                        )
                        .child(protocol_badge(&protocol)),
                );
            if is_current {
                let mut flags = view()
                    .flex_row()
                    .items_center()
                    .gap_1p5()
                    .child(badge("当前", Tone::Blue, false));
                if let Some(delay_badge) = node_delay_badge(&delays, &name)
                    .or_else(|| delay_badge(&delay, &selected))
                {
                    flags = flags.child(delay_badge);
                }
                item = item.child(flags);
            } else {
                let target = name.clone();
                let mut actions = view().flex_row().items_center().gap_1p5();
                if let Some(delay_badge) = node_delay_badge(&delays, &name) {
                    actions = actions.child(delay_badge);
                }
                actions = actions.child(badge("切换", Tone::Sky, false));
                item = item
                    .active(|s| s.opacity(0.7))
                    .on_press(move || ui.select_node(target.clone()))
                    .child(actions);
            }
            list = list.child(item);
        }
        c = c.child(list);
    }
    c.child(button("打开节点页", false, move || ui.navigate(1)))
}

fn nodes(ui: Ui) -> View {
    view()
        .gap_4()
        .child(dynamic(move || {
            let current = ui.status.get();
            let name = string(&current, "selectedNode");
            let version = string(&current, "version");
            let delay_busy = ui.node_delay_busy.get();
            let delay = ui.node_delay.get();
            let mut c = card().child(section_header(
                Icon::Layers,
                Tone::Blue,
                "当前节点",
                if version.is_empty() {
                    "".to_owned()
                } else {
                    format!("v{version}")
                },
                Some(button(
                    if delay_busy { "测速中…" } else { "测速" },
                    false,
                    move || ui.test_current_node_delay(),
                )),
            ));
            if name.is_empty() {
                c = c.child(dashed_note("未选择节点，请导入订阅并选择要连接的节点。"));
            } else {
                let mut title_row = view()
                    .flex_row()
                    .items_center()
                    .flex_wrap()
                    .gap_2()
                    .child(headline(name.to_owned()));
                if let Some(delay_badge) = delay_badge(&delay, name) {
                    title_row = title_row.child(delay_badge);
                }
                c = c.child(title_row).child(note(format!(
                    "由 {} 管理 · 仅全局 Mixed 模式受支持",
                    if string(&current, "supervisor").is_empty() {
                        "内核"
                    } else {
                        string(&current, "supervisor")
                    }
                )));
            }
            c.child(
                row()
                    .child(button("导入订阅", true, move || ui.navigate(2)))
                    .child(button("刷新", false, move || ui.refresh())),
            )
        }))
        .child(dynamic(move || configured_nodes_card(ui)))
        .child(dynamic(move || preview_card(ui)))
}

fn configured_nodes_card(ui: Ui) -> View {
    let data = ui.nodes.get();
    if !data.is_object() {
        return card()
            .child(section_header(
                Icon::Layers,
                Tone::Blue,
                "当前配置节点",
                "读取中",
                None,
            ))
            .child(dashed_note("正在读取节点列表…"));
    }
    let nodes: Vec<Value> = data["nodes"].as_array().cloned().unwrap_or_default();
    let selected = string(&data, "selectedNode").to_owned();
    let backup = string(&data, "backupNode").to_owned();
    let auto_switch = data["autoSwitch"] == true;
    let q = ui.node_query.get().trim().to_lowercase();
    let sort_mode = ui.node_sort_mode.get();
    let delays = ui.node_delays.get();
    let delays_busy = ui.node_delays_busy.get();
    let mut rows: Vec<Value> = nodes
        .iter()
        .filter(|n| {
            q.is_empty()
                || string(n, "name").to_lowercase().contains(&q)
                || string(n, "protocol").to_lowercase().contains(&q)
        })
        .cloned()
        .collect();
    match sort_mode {
        1 => rows.sort_by(|a, b| {
            string(a, "name")
                .to_lowercase()
                .cmp(&string(b, "name").to_lowercase())
        }),
        2 => {
            let rank = |node: &Value| -> (u8, u64) {
                let name = string(node, "name");
                match node_delay_result(&delays, name) {
                    Some(result) if result["ok"] == true => {
                        (0, result["delayMs"].as_u64().unwrap_or(u64::MAX))
                    }
                    Some(_) => (1, 0),
                    None => (2, 0),
                }
            };
            rows.sort_by(|a, b| {
                rank(a).cmp(&rank(b)).then_with(|| {
                    string(a, "name")
                        .to_lowercase()
                        .cmp(&string(b, "name").to_lowercase())
                })
            });
        }
        _ => {}
    }
    let c = card()
        .child(section_header(
            Icon::Layers,
            Tone::Blue,
            "当前配置节点",
            format!("{} 个节点", nodes.len()),
            Some(
                row()
                    .child(button(
                        if delays_busy { "测速中…" } else { "全部测速" },
                        false,
                        move || ui.test_all_node_delays(),
                    ))
                    .child(button("刷新", false, move || ui.refresh())),
            ),
        ))
        .child(field(ui.node_query, "搜索节点名称或协议", false))
        .child(
            row()
                .child(button(
                    match sort_mode {
                        1 => "名称排序：A→Z",
                        2 => "延迟排序：低→高",
                        _ => "默认顺序",
                    },
                    sort_mode != 0,
                    move || ui.node_sort_mode.update(|v| *v = (*v + 1) % 3),
                ))
                .child(button("清除搜索", false, move || {
                    ui.node_query.set(String::new())
                })),
        );
    if nodes.is_empty() {
        return c
            .child(dashed_note("当前配置没有可用节点，请先在订阅页导入订阅。"))
            .child(row().child(button("前往订阅页", true, move || ui.navigate(2))));
    }
    if rows.is_empty() {
        return c.child(dashed_note("没有匹配的节点"));
    }
    let mut list = view().gap_2();
    for node in rows {
        let name = string(&node, "name").to_owned();
        let protocol = string(&node, "protocol").to_owned();
        let is_current = !selected.is_empty() && name == selected;
        let is_backup = !is_current && auto_switch && !backup.is_empty() && name == backup;
        let mut left = view()
            .min_w(px(0.))
            .flex_1()
            .gap_1p5()
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        text(if name.is_empty() {
                            "未命名节点".to_owned()
                        } else {
                            name.clone()
                        })
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(|| theme().foreground)
                        .truncate(),
                    )
                    .child(protocol_badge(&protocol)),
            );
        let mut tags = view().flex_row().items_center().flex_wrap().gap_1p5();
        let mut has_tags = false;
        if node["udp"] == true {
            tags = tags.child(badge("UDP", Tone::Green, false));
            has_tags = true;
        }
        if node["tls"] == true {
            tags = tags.child(badge("TLS", Tone::Blue, false));
            has_tags = true;
        }
        if node["ws"] == true {
            tags = tags.child(badge("WSS", Tone::Violet, false));
            has_tags = true;
        }
        if has_tags {
            left = left.child(tags);
        }
        let mut statuses = view().flex_row().items_center().gap_1p5();
        if is_current {
            statuses = statuses.child(badge("当前", Tone::Blue, false));
        } else if is_backup {
            statuses = statuses.child(badge("备用", Tone::Amber, false));
        }
        if let Some(delay_badge) = node_delay_badge(&delays, &name) {
            statuses = statuses.child(delay_badge);
        }
        let mut actions = view().flex_row().items_center().gap_2();
        if !is_current {
            let target = name.clone();
            actions = actions.child(button("切换", true, move || {
                ui.select_node(target.clone())
            }));
            let backup_target = name.clone();
            let backup_label = name.clone();
            actions = actions.child(button("设为备用", false, move || {
                let target = backup_target.clone();
                let label = backup_label.clone();
                ui.patch(
                    "/api/v1/settings",
                    json!({"autoSwitch": true, "backupNode": target}),
                    move |settings| {
                        ui.status.update(|v| v["settings"] = settings);
                        ui.message.set(format!("已设为备用节点 · {label}"));
                    },
                );
            }));
        }
        let delay_target = name.clone();
        actions = actions.child(button("测速", false, move || {
            ui.test_node_delay(delay_target.clone())
        }));
        list = list.child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .rounded(px(12.))
                .border(px(1.))
                .border_color(move || {
                    if is_current {
                        theme().primary.opacity(0.35)
                    } else {
                        theme().border.opacity(0.7)
                    }
                })
                .bg(|| token_color("surface").opacity(0.7))
                .px_3()
                .py_2p5()
                .child(left)
                .child(
                    view()
                        .flex_shrink_0()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .gap_2()
                        .child(statuses)
                        .child(actions),
                ),
        );
    }
    c.child(list)
}

fn preview_card(ui: Ui) -> View {
    let data = ui.preview.get();
    let Some(names) = data["names"].as_array() else {
        return view()
            .px_1()
            .child(note("解析订阅后，可在此预览并选择节点。"));
    };
    if names.is_empty() {
        return view().px_1().child(note("订阅未包含可用节点。"));
    }
    let names: Vec<String> = names
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let skipped: Vec<&Value> = data["skipped"].as_array().into_iter().flatten().collect();
    let warnings: Vec<&str> = data["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let mut c = card().child(section_header(
        Icon::Layers,
        Tone::Blue,
        "订阅预览",
        format!("{} 个节点", names.len()),
        None,
    ));
    if !skipped.is_empty() || !warnings.is_empty() {
        let mut box_view = view()
            .gap_1()
            .rounded(px(12.))
            .border(px(1.))
            .border_color(|| token_color("warn").opacity(0.3))
            .bg(|| token_color("warn").opacity(0.1))
            .px_3()
            .py_2p5();
        if !skipped.is_empty() {
            box_view = box_view.child(
                text(format!("已跳过 {} 个不支持的节点", skipped.len()))
                    .text_size(px(12.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(|| theme().foreground),
            );
            for item in skipped.iter().take(5) {
                let name = string(item, "name");
                let protocol = string(item, "protocol");
                let reason = string(item, "reason");
                let reason = if reason.is_empty() { "不支持" } else { reason };
                let label = match (name.is_empty(), protocol.is_empty()) {
                    (false, false) => format!("{name} ({protocol}) · {reason}"),
                    (false, true) => format!("{name} · {reason}"),
                    _ => reason.to_owned(),
                };
                box_view = box_view.child(
                    text(label)
                        .text_size(px(11.))
                        .text_color(|| theme().muted_foreground),
                );
            }
            if skipped.len() > 5 {
                box_view = box_view.child(
                    text(format!("其余 {} 条省略", skipped.len() - 5))
                        .text_size(px(11.))
                        .text_color(|| theme().muted_foreground),
                );
            }
        }
        if !warnings.is_empty() {
            box_view = box_view.child(
                text(format!(
                    "提示 · {}",
                    warnings.iter().take(5).copied().collect::<Vec<_>>().join("；")
                ))
                .text_size(px(11.))
                .text_color(|| theme().muted_foreground),
            );
        }
        c = c.child(box_view);
    }
    if let (Some(used), Some(total)) = (data["used"].as_u64(), data["total"].as_u64())
        && total > 0
    {
        c = c.child(quota_bar(used, total));
    }
    c.child(field(ui.query, "搜索节点", false))
        .child(dynamic(move || {
            let q = ui.query.get().trim().to_lowercase();
            let mut list = view().gap_2();
            let mut found = false;
            let limit = ui.limit.get();
            for (index, name) in names
                .iter()
                .filter(|n| n.to_lowercase().contains(&q))
                .enumerate()
            {
                if index == limit {
                    return list.child(button("加载更多", false, move || {
                        ui.limit.update(|n| *n += 30)
                    }));
                }
                found = true;
                let name_for_click = name.clone();
                let name_for_text = name.clone();
                list = list.child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .px_3()
                        .py_2p5()
                        .rounded(px(12.))
                        .border(px(1.))
                        .border_color(|| theme().border.opacity(0.7))
                        .bg(|| token_color("surface").opacity(0.7))
                        .child(
                            text(name_for_text)
                                .text_size(px(13.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(|| theme().foreground)
                                .truncate(),
                        )
                        .child(button("选择并连接", true, move || {
                            let preview = ui.preview.get();
                            let name = name_for_click.clone();
                            let mut body = json!({"payload": preview["payload"], "name": name});
                            if let Some(url) = preview["sourceUrl"].as_str().filter(|s| !s.is_empty()) {
                                body["url"] = json!(url);
                            }
                            for key in ["used", "total", "expire"] {
                                if let Some(value) = preview[key].as_u64() {
                                    body[key] = json!(value);
                                }
                            }
                            ui.request("/api/v1/subscription/select", body, move |status| {
                                ui.status.set(status);
                                ui.backup.set(String::new());
                                if ui.tab.get() == 1 {
                                    ui.navigate(0);
                                }
                            });
                        })),
                );
            }
            if found {
                list
            } else {
                list.child(dashed_note("没有匹配的节点"))
            }
        }))
}

fn subscription(ui: Ui) -> View {
    view()
        .gap_4()
        .child(
            card()
                .child(section_header(Icon::Plus, Tone::Blue, "添加订阅", "", None))
                .child(note("粘贴订阅地址或配置，预览后再选择节点连接。"))
                .child(field(ui.draft, "订阅地址或配置内容", true))
                .child(
                    row()
                        .child(button("解析并预览", true, move || {
                            let raw = ui.draft.get();
                            if raw.trim().is_empty() {
                                ui.message.set("请先输入订阅内容".into());
                                return;
                            }
                            ui.request(
                                "/api/v1/subscription/preview",
                                json!({"input":raw.trim()}),
                                move |data| {
                                    if data["names"].as_array().is_none_or(Vec::is_empty)
                                        || string(&data, "payload").is_empty()
                                    {
                                        ui.message.set("没有可用节点，请检查订阅".into());
                                        return;
                                    }
                                    if ui.draft.get() == raw {
                                        ui.draft.set(String::new());
                                    }
                                    ui.limit.set(30);
                                    ui.query.set(String::new());
                                    ui.preview.set(data);
                                    if ui.tab.get() == 2 {
                                        ui.navigate(1);
                                    }
                                },
                            );
                        }))
                        .child(button("导入本地文件", false, move || {
                            desktop_shell::pick_and_import_profile(ui)
                        })),
                ),
        )
        .child(dynamic(move || subscription_profiles_section(ui)))
}

fn subscription_profiles_section(ui: Ui) -> View {
    let mut root = view().gap_4();
    if let Some(id) = ui.edit_profile_id.get() {
        root = root.child(edit_profile_card(ui, id));
    }
    root.child(profiles_card(ui))
}

fn profiles_card(ui: Ui) -> View {
    let profiles = ui.profiles.get();
    let status = ui.status.get();
    let active_id = status["activeProfileId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| profiles["activeProfileId"].as_str())
        .unwrap_or("")
        .to_owned();
    let list = profiles["profiles"].as_array();
    let mut c = card().child(section_header(
        Icon::Link,
        Tone::Sky,
        "我的订阅",
        list.map(|items| format!("{} 个配置", items.len()))
            .unwrap_or_default(),
        None,
    ));
    match list {
        None if profiles.is_null() => {
            c = c.child(dashed_note("正在读取配置…"));
        }
        None => {
            c = c.child(dashed_note("当前核心未返回配置列表。"));
        }
        Some(items) if items.is_empty() => {
            c = c.child(dashed_note(
                "还没有配置。粘贴订阅地址或配置内容，预览后再选择节点连接。",
            ));
        }
        Some(items) => {
            let mut rows = view().gap_2();
            for p in items {
                rows = rows.child(profile_item(ui, p, &active_id));
            }
            c = c.child(rows);
        }
    }
    c
}

fn profile_item(ui: Ui, p: &Value, active_id: &str) -> View {
    let id = string(p, "id").to_owned();
    let name = string(p, "name").to_owned();
    let format = string(p, "format").to_owned();
    let kind = string(p, "kind").to_owned();
    let is_remote = kind == "remote";
    let has_url = p["hasUrl"] == true;
    let nodes = p["nodes"].as_u64().unwrap_or(0);
    let selected = string(p, "selectedNode").to_owned();
    let used = p["used"].as_u64().unwrap_or(0);
    let total = p["total"].as_u64().unwrap_or(0);
    let expire = p["expire"].as_u64().unwrap_or(0);
    let is_active = !id.is_empty() && id == active_id;
    let display_name = if name.is_empty() {
        "未命名配置".to_owned()
    } else {
        name.clone()
    };
    let meta = format!(
        "{} · {} · {} 个节点 · 节点 {}",
        if is_remote { "远程订阅" } else { "本地配置" },
        if format.is_empty() { "—" } else { &format },
        nodes,
        if selected.is_empty() {
            "未选择"
        } else {
            &selected
        },
    );
    let mut item = view()
        .gap_2()
        .rounded(px(12.))
        .border(px(1.))
        .border_color(move || {
            if is_active {
                theme().primary.opacity(0.35)
            } else {
                theme().border.opacity(0.7)
            }
        })
        .bg(|| token_color("surface").opacity(0.7))
        .p_3()
        .child(
            view()
                .flex_row()
                .items_center()
                .flex_wrap()
                .gap_2()
                .child(
                    text(display_name.clone())
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(|| theme().foreground)
                        .truncate(),
                )
                .child(badge(
                    if is_remote { "远程订阅" } else { "本地配置" },
                    if is_remote { Tone::Violet } else { Tone::Slate },
                    false,
                ))
                .child(badge(
                    if format.is_empty() {
                        "—".to_owned()
                    } else {
                        format.clone()
                    },
                    Tone::Blue,
                    false,
                ))
                .child(if is_active {
                    badge("当前", Tone::Green, false)
                } else if has_url {
                    badge("可更新", Tone::Sky, false)
                } else {
                    badge("固定", Tone::Slate, false)
                }),
        )
        .child(
            text(meta)
                .text_size(px(11.))
                .text_color(|| theme().muted_foreground)
                .truncate(),
        );
    if total > 0 {
        item = item.child(quota_bar(used, total));
    }
    if let Some((label, tone)) = expire_status(expire) {
        item = item.child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(badge(label, tone, false)),
        );
    }
    let mut actions = view().flex_row().flex_wrap().items_center().gap_2();
    if !is_active && !id.is_empty() {
        let target = id.clone();
        actions = actions.child(button("设为当前", false, move || {
            ui.activate_profile(target.clone())
        }));
    }
    if is_remote || has_url {
        let target = id.clone();
        actions = actions.child(button("更新", false, move || {
            ui.request(
                format!("/api/v1/profiles/{}/update", target.clone()),
                json!({}),
                move |_summary| {
                    ui.message.set("已更新订阅".into());
                },
            );
        }));
    }
    if !id.is_empty() {
        let edit_id = id.clone();
        actions = actions.child(button("编辑", false, move || {
            ui.open_profile_editor(edit_id.clone())
        }));
        let delete_id = id.clone();
        actions = actions.child(button("删除", false, move || {
            ui.confirm_delete_profile.set(Some(delete_id.clone()))
        }));
    }
    item = item.child(actions);
    let confirming = ui.confirm_delete_profile.get().as_deref() == Some(id.as_str());
    if !id.is_empty() && confirming {
        let confirm_id = id.clone();
        item = item
            .child(warning_box(format!(
                "确认删除配置「{display_name}」？活动配置删除后会断开核心并清空活动配置。"
            )))
            .child(
                row()
                    .child(button("取消", false, move || {
                        ui.confirm_delete_profile.set(None)
                    }))
                    .child(button("确认删除", true, move || {
                        let target = confirm_id.clone();
                        ui.delete(format!("/api/v1/profiles/{}", target), move |_| {
                            ui.confirm_delete_profile.set(None);
                            ui.message.set("已删除配置".into());
                        });
                    })),
            );
    }
    item
}

fn edit_profile_card(ui: Ui, id: String) -> View {
    card()
        .child(section_header(
            Icon::Edit,
            Tone::Violet,
            "编辑配置",
            "修改名称或配置原文",
            None,
        ))
        .child(field(ui.edit_profile_name, "配置名称", false))
        .child(field(
            ui.edit_profile_raw,
            "配置原文 (JSON 或 Clash YAML)",
            true,
        ))
        .child(note(
            "保存配置原文后会重新校验节点；若当前正在使用该配置且内容变化，内核会自动重载。",
        ))
        .child(
            row()
                .child(button("保存修改", true, move || {
                    let name = ui.edit_profile_name.get();
                    let raw = ui.edit_profile_raw.get();
                    let name = name.trim().to_owned();
                    if name.is_empty() {
                        ui.message.set("请填写配置名称".into());
                        return;
                    }
                    if raw.trim().is_empty() {
                        ui.message.set("请填写配置原文".into());
                        return;
                    }
                    ui.patch(
                        format!("/api/v1/profiles/{id}"),
                        json!({"name": name, "rawConfig": raw}),
                        move |_summary| {
                            ui.edit_profile_id.set(None);
                            ui.message.set("配置已保存".into());
                        },
                    );
                }))
                .child(button("取消", false, move || {
                    ui.edit_profile_id.set(None)
                })),
        )
}

fn settings(ui: Ui) -> View {
    view()
        .gap_4()
        .child(dynamic(move || {
            let status = ui.status.get();
            let s = &status["settings"];
            if !s.is_object() {
                return card()
                    .child(section_header(
                        Icon::Sliders,
                        Tone::Blue,
                        "内核与运行模式",
                        "",
                        None,
                    ))
                    .child(dashed_note("暂时无法读取内核设置"));
            }
            let engine = string(s, "engine");
            let mode = string(s, "mode");
            let version = string(&status, "version");
            let mixed = s["mixedPort"]
                .as_u64()
                .map(|p| format!("127.0.0.1:{p}"))
                .unwrap_or_else(|| "—".into());
            let api = s["apiPort"]
                .as_u64()
                .map(|p| format!("127.0.0.1:{p}"))
                .unwrap_or_else(|| "—".into());
            let log = string(s, "logLevel");
            let proxy_on = status["systemProxyActive"] == true || s["systemProxy"] == true;
            let tun_on = status["tunActive"] == true || s["tunMode"] == true;
            let fake_on = status["fakeIp"] == true || s["fakeIp"] == true;
            let lan_on = status["allowLan"] == true || s["allowLan"] == true;
            let dns_listen = string(&status, "dnsListen");
            let mut c = card()
                .child(section_header(
                    Icon::Sliders,
                    Tone::Blue,
                    "内核与运行模式",
                    if version.is_empty() {
                        "".to_owned()
                    } else {
                        format!("v{version}")
                    },
                    None,
                ))
                .child(detail_row(
                    "内核",
                    if engine.is_empty() { "—".into() } else { engine.to_owned() },
                ))
                .child(detail_row(
                    "运行模式",
                    match mode {
                        "rule" => "规则模式".to_owned(),
                        "direct" => "直连模式".to_owned(),
                        _ => "全局模式 (Mixed)".to_owned(),
                    },
                ))
                .child(detail_row("混合端口", mixed))
                .child(detail_row("API 端口", api))
                .child(detail_row(
                    "系统代理",
                    if proxy_on { "已启用" } else { "已关闭" },
                ))
                .child(detail_row(
                    "TUN + FakeIP",
                    match (tun_on, fake_on) {
                        (true, true) => "TUN 已启用 · FakeIP 已启用".to_owned(),
                        (true, false) => "TUN 已启用 · FakeIP 未启用".to_owned(),
                        (false, true) => "FakeIP 已启用（独立模式）".to_owned(),
                        (false, false) => "已关闭".to_owned(),
                    },
                ))
                .child(detail_row(
                    "局域网共享",
                    if lan_on { "已启用" } else { "已关闭" },
                ))
                .child(detail_row(
                    "内置 DNS 监听",
                    if dns_listen.is_empty() {
                        "未监听".to_owned()
                    } else {
                        dns_listen.to_owned()
                    },
                ))
                .child(detail_row(
                    "日志级别",
                    if log.is_empty() { "—".to_owned() } else { log.to_owned() },
                ))
                .child(mode_switch_row(ui, mode));
            if let Some(warnings) = status["warnings"].as_array() {
                let line = warnings
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("；");
                if !line.is_empty() {
                    c = c.child(note(format!("核心提示 · {line}")));
                }
            }
            if let Some(e) = status["readError"].as_str() {
                c = c.child(warning_box(e.to_owned()));
            }
            c.child(note(
                "支持全局 / 规则 / 直连模式零中断热切换；系统代理、TUN + FakeIP、局域网共享与内置 DNS 可在下方卡片中控制。",
            ))
        }))
        .child(
            card()
                .child(section_header(
                    Icon::Globe,
                    Tone::Blue,
                    "系统代理与局域网",
                    "systemProxy · allowLan",
                    None,
                ))
                .child(dynamic(move || {
                    let status = ui.status.get();
                    let s = &status["settings"];
                    let on = status["systemProxyActive"] == true || s["systemProxy"] == true;
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(180.))
                                .gap_0p5()
                                .child(
                                    text("系统代理（macOS / Windows）")
                                        .text_size(px(13.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(|| theme().foreground),
                                )
                                .child(note("停止内核时会自动恢复原系统代理设置")),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(badge(
                                    if on { "已启用" } else { "已关闭" },
                                    if on { Tone::Green } else { Tone::Slate },
                                    false,
                                ))
                                .child(button(
                                    if on { "关闭系统代理" } else { "开启系统代理" },
                                    !on,
                                    move || {
                                        let next = !on;
                                        ui.request(
                                            "/api/v1/settings",
                                            json!({"systemProxy": next}),
                                            move |settings| {
                                                ui.status
                                                    .update(|v| v["settings"] = settings);
                                                ui.message.set(
                                                    if next {
                                                        "已开启系统代理 · 停止内核将自动恢复原系统代理"
                                                    } else {
                                                        "已关闭系统代理"
                                                    }
                                                    .into(),
                                                );
                                            },
                                        );
                                    },
                                )),
                        )
                }))
                .child(dynamic(move || {
                    let status = ui.status.get();
                    let s = &status["settings"];
                    let on = status["allowLan"] == true || s["allowLan"] == true;
                    view()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(180.))
                                .gap_0p5()
                                .child(
                                    text("局域网共享")
                                        .text_size(px(13.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(|| theme().foreground),
                                )
                                .child(note(
                                    "仅允许局域网私网与回环设备接入，控制面 API 仍锁定 127.0.0.1",
                                )),
                        )
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(badge(
                                    if on { "已启用" } else { "已关闭" },
                                    if on { Tone::Green } else { Tone::Slate },
                                    false,
                                ))
                                .child(button(
                                    if on { "关闭局域网共享" } else { "开启局域网共享" },
                                    !on,
                                    move || {
                                        let next = !on;
                                        ui.request(
                                            "/api/v1/settings",
                                            json!({"allowLan": next}),
                                            move |settings| {
                                                ui.status
                                                    .update(|v| v["settings"] = settings);
                                                ui.message.set(
                                                    if next {
                                                        "已开启局域网共享 · 仅允许私网与回环设备接入"
                                                    } else {
                                                        "已关闭局域网共享"
                                                    }
                                                    .into(),
                                                );
                                            },
                                        );
                                    },
                                )),
                        )
                })),
        )
        .child(
            card()
                .child(section_header(
                    Icon::Shield,
                    Tone::Violet,
                    "TUN + FakeIP 与独立提权服务",
                    "tunService",
                    None,
                ))
                .child(dynamic(move || {
                    let status = ui.status.get();
                    let fetched = ui.tun_service.get();
                    let service = if fetched.is_object() {
                        fetched
                    } else {
                        status["tunService"].clone()
                    };
                    let s = &status["settings"];
                    let platform = match string(&service, "platform") {
                        "macos" => "macOS",
                        "windows" => "Windows",
                        "android" => "Android",
                        _ => "当前平台",
                    };
                    let supported = service["supported"] == true;
                    let installed = service["installed"] == true;
                    let running = service["running"] == true;
                    let privileged = service["privileged"] == true;
                    let can_one_click = service["canOneClickInstall"] == true;
                    let (service_label, service_tone) = if !supported {
                        ("当前平台不支持", Tone::Red)
                    } else if running {
                        ("运行中", Tone::Green)
                    } else if installed {
                        ("已安装未运行", Tone::Amber)
                    } else {
                        ("未安装", Tone::Slate)
                    };
                    let tun_on = status["tunActive"] == true || s["tunMode"] == true;
                    let fake_on = status["fakeIp"] == true || s["fakeIp"] == true;
                    let message = string(&service, "message").to_owned();
                    let install_hint = string(&service, "installHint").to_owned();
                    let plan_open = ui.tun_plan_open.get();
                    let plan = service["installPlan"].clone();
                    let install_cmds = plan["commands"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    let uninstall_cmds = plan["uninstallCommands"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    let mut body = view()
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
                                .child(badge(service_label, service_tone, false))
                                .child(badge(
                                    if privileged { "已提权" } else { "未提权" },
                                    if privileged { Tone::Green } else { Tone::Slate },
                                    false,
                                )),
                        );
                    if !message.is_empty() {
                        body = body.child(note(message));
                    }
                    let one_click_hint =
                        "点击一键安装后将弹出 macOS 管理员密码 / Touch ID 授权框，仅需授权一次";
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
                    let tun_toggle = button(
                        if tun_on {
                            "关闭 TUN + FakeIP"
                        } else {
                            "开启 TUN + FakeIP"
                        },
                        !tun_on,
                        move || {
                            if tun_on {
                                ui.request(
                                    "/api/v1/settings",
                                    json!({"tunMode": false}),
                                    move |settings| {
                                        ui.status.update(|v| v["settings"] = settings);
                                        ui.message.set("已关闭 TUN 模式".into());
                                    },
                                );
                            } else {
                                ui.request(
                                    "/api/v1/settings",
                                    json!({"tunMode": true, "fakeIp": true}),
                                    move |settings| {
                                        ui.status.update(|v| v["settings"] = settings);
                                        ui.message.set("已开启 TUN + FakeIP".into());
                                    },
                                );
                            }
                        },
                    );
                    let fake_ip_toggle = button(
                        if fake_on { "关闭 FakeIP" } else { "仅开启 FakeIP" },
                        false,
                        move || {
                            if tun_on {
                                ui.message
                                    .set("TUN 模式需要保持 FakeIP 开启".into());
                                return;
                            }
                            let next = !fake_on;
                            ui.request(
                                "/api/v1/settings",
                                json!({"fakeIp": next}),
                                move |settings| {
                                    ui.status.update(|v| v["settings"] = settings);
                                    ui.message.set(
                                        if next { "已开启 FakeIP" } else { "已关闭 FakeIP" }
                                            .into(),
                                    );
                                },
                            );
                        },
                    );
                    let plan_toggle = button(
                        if plan_open {
                            "收起提权服务安装命令"
                        } else {
                            "查看提权服务安装命令"
                        },
                        false,
                        move || ui.tun_plan_open.update(|v| *v = !*v),
                    );
                    let mut actions = row();
                    if running {
                        actions = actions
                            .child(tun_toggle)
                            .child(fake_ip_toggle)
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
                    } else if can_one_click {
                        actions = actions
                            .child(button(
                                if installed {
                                    "重新安装并启动服务"
                                } else {
                                    "一键安装提权服务"
                                },
                                true,
                                move || {
                                    ui.request_notice(
                                        "/api/v1/tun/service/install",
                                        json!({}),
                                        "正在请求系统管理员授权以安装 TUN 服务...",
                                        move |data| {
                                            apply_tun_service_result(
                                                ui,
                                                data,
                                                "独立提权 TUN 服务已安装并启动",
                                            );
                                        },
                                    );
                                },
                            ))
                            .child(button("一键安装并开启 TUN", false, move || {
                                ui.request_notice(
                                    "/api/v1/tun/service/install",
                                    json!({"enableTun": true}),
                                    "正在请求系统管理员授权以安装并开启 TUN...",
                                    move |data| {
                                        apply_tun_service_result(
                                            ui,
                                            data,
                                            "已安装提权服务并开启 TUN + FakeIP",
                                        );
                                    },
                                );
                            }))
                            .child(fake_ip_toggle);
                    } else {
                        actions = actions.child(tun_toggle).child(fake_ip_toggle);
                    }
                    body = body.child(actions.child(plan_toggle));
                    if plan_open {
                        if install_cmds.is_empty() && uninstall_cmds.is_empty() {
                            body = body.child(dashed_note("当前平台没有可用的安装命令"));
                        } else {
                            let mut plan_view = view().gap_1p5();
                            let title = plan["title"].as_str().unwrap_or_default();
                            if !title.is_empty() {
                                plan_view = plan_view.child(note(title.to_owned()));
                            }
                            for cmd in &install_cmds {
                                plan_view = plan_view.child(command_line(cmd));
                            }
                            if !uninstall_cmds.is_empty() {
                                plan_view = plan_view.child(note("卸载命令"));
                                for cmd in &uninstall_cmds {
                                    plan_view = plan_view.child(command_line(cmd));
                                }
                            }
                            let copy_all = install_cmds.join("\n");
                            plan_view = plan_view.child(button("复制安装命令", true, move || {
                                if copy_all.is_empty() {
                                    ui.message.set("暂无安装命令".into());
                                } else {
                                    ui.copy_text("安装命令", copy_all.clone());
                                }
                            }));
                            body = body.child(plan_view);
                        }
                    }
                    body
                }))
                .child(note(
                    "开启 TUN 时会同时启用 FakeIP；仅切换 FakeIP 在未开启 TUN 时可用。",
                )),
        )
        .child(
            card()
                .child(section_header(
                    Icon::Terminal,
                    Tone::Sky,
                    "内置 DNS 与 FakeIP 参数",
                    "dns.fakeIpRange · directServer · remoteServer · hosts",
                    None,
                ))
                .child(note(
                    "FakeIP 网段与 DNS 服务器仅作用于内置 DNS；保存后由后端校验并热应用。",
                ))
                .child(field(
                    ui.dns_fake_range,
                    "FakeIP IPv4 网段（默认 198.18.0.0/15）",
                    false,
                ))
                .child(field(
                    ui.dns_direct,
                    "直连 DNS（默认 223.5.5.5:53）",
                    false,
                ))
                .child(field(
                    ui.dns_remote,
                    "远程代理 DNS（默认 1.1.1.1:53）",
                    false,
                ))
                .child(field(
                    ui.dns_hosts,
                    "自定义 Hosts（每行一条，例如 local.test=192.0.2.10）",
                    true,
                ))
                .child(
                    row()
                        .child(button("保存 DNS 设置", true, move || {
                            let fake_range = ui.dns_fake_range.get();
                            let direct = ui.dns_direct.get();
                            let remote = ui.dns_remote.get();
                            let hosts = ui.dns_hosts.get();
                            let body = dns_params(&fake_range, &direct, &remote, &hosts);
                            ui.request("/api/v1/settings", body, move |settings| {
                                ui.status.update(|v| v["settings"] = settings);
                                ui.reset_dns_draft();
                                ui.message.set("DNS 设置已保存".into());
                            });
                        }))
                        .child(button("重置", false, move || {
                            ui.reset_dns_draft();
                            ui.message.set("已重置为当前 DNS 设置".into());
                        })),
                ),
        )
        .child(dynamic(move || {
            let status = ui.status.get();
            let s = &status["settings"];
            if !s.is_object() {
                return card()
                    .child(section_header(
                        Icon::Shield,
                        Tone::Amber,
                        "失败处理",
                        "",
                        None,
                    ))
                    .child(dashed_note("暂时无法读取回退设置"));
            }
            let auto = s["autoSwitch"] == true;
            let direct = s["directFallback"] == true;
            let policy = match (auto, direct) {
                (false, false) => "严格模式",
                (true, false) => "仅备用节点",
                (false, true) => "允许直连",
                (true, true) => "备用后允许直连",
            };
            let mut body = card()
                .child(section_header(
                    Icon::Shield,
                    Tone::Amber,
                    "失败处理",
                    policy,
                    None,
                ))
                .child(headline(policy))
                .child(note(
                    "严格模式下，节点不可用时停止转发，不切换节点，也不绕过代理。",
                ))
                .child(button("恢复严格模式", !auto && !direct, move || {
                    save(
                        ui,
                        json!({"autoSwitch":false,"directFallback":false,"backupNode":""}),
                    )
                }));
            if auto {
                body = body
                    .child(note(format!(
                        "备用节点 · {}",
                        string(s, "backupNode")
                    )))
                    .child(button("关闭自动切换", false, move || {
                        save(ui, json!({"autoSwitch":false}))
                    }));
            }
            if !direct && ui.confirm_direct.get() {
                return body
                    .child(warning_box(
                        "确认允许直连？代理失败时将绕过代理，暴露真实 IP。",
                    ))
                    .child(
                        row()
                            .child(button("取消", false, move || {
                                ui.confirm_direct.set(false)
                            }))
                            .child(button("确认允许直连", false, move || {
                                save(ui, json!({"directFallback":true}))
                            })),
                    );
            }
            body.child(note("允许直连会暴露真实 IP，且可能绕过代理。"))
                .child(button(
                    if direct {
                        "禁止直连回退"
                    } else {
                        "允许失败时直连"
                    },
                    false,
                    move || {
                        if direct {
                            save(ui, json!({"directFallback":false}))
                        } else {
                            ui.confirm_direct.set(true)
                        }
                    },
                ))
        }))
        .child(
            card()
                .child(section_header(
                    Icon::Key,
                    Tone::Blue,
                    "备用节点",
                    "自动切换",
                    None,
                ))
                .child(note("填写当前订阅中的另一个节点名称，保存后启用自动切换。"))
                .child(dynamic(move || {
                    let mut group =
                        view().gap_2().child(field(ui.backup, "备用节点完整名称", false));
                    if let Some(chips) = node_chips(ui, ui.backup, true) {
                        group = group.child(chips);
                    }
                    group
                }))
                .child(button("启用备用节点", false, move || {
                    let name = ui.backup.get();
                    if name.trim().is_empty()
                        || name.trim() == string(&ui.status.get(), "selectedNode")
                    {
                        ui.message.set("请填写与当前节点不同的备用节点".into());
                        return;
                    }
                    save(ui, json!({"autoSwitch":true,"backupNode":name.trim()}));
                })),
        )
        .child(
            card()
                .child(section_header(
                    Icon::Sliders,
                    Tone::Violet,
                    "端口与测速参数",
                    "mixedPort · apiPort · delayTest",
                    None,
                ))
                .child(note(
                    "端口范围 1-65535，混合端口与 API 端口不能相同；修改端口后需要重启内核才能生效。",
                ))
                .child(field(ui.mixed_port, "混合端口 (mixedPort)", false))
                .child(field(ui.api_port, "API 端口 (apiPort)", false))
                .child(field(
                    ui.log_level,
                    "日志级别 (logLevel: debug / info / warn / error)",
                    false,
                ))
                .child(field(ui.delay_url, "测速 URL (delayTestUrl)", false))
                .child(field(
                    ui.delay_timeout,
                    "测速超时 ms (delayTestTimeout, 500-30000)",
                    false,
                ))
                .child(
                    row()
                        .child(button("保存参数", true, move || {
                            let mixed = ui.mixed_port.get();
                            let api = ui.api_port.get();
                            let level = ui.log_level.get();
                            let url = ui.delay_url.get();
                            let timeout = ui.delay_timeout.get();
                            match settings_params(&mixed, &api, &level, &url, &timeout) {
                                Ok(body) => save_params(ui, body),
                                Err(msg) => ui.message.set(msg.into()),
                            }
                        }))
                        .child(button("重置为当前值", false, move || {
                            ui.reset_settings_draft();
                        })),
                ),
        )
        .child(
            card()
                .child(section_header(
                    Icon::Zap,
                    Tone::Sky,
                    "桌面体验",
                    "仅桌面应用生效",
                    None,
                ))
                .child(dynamic(move || {
                    let enabled = ui.launch_at_login.get();
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(0.))
                                .gap_0p5()
                                .child(
                                    text("开机自动启动")
                                        .text_size(px(13.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(|| theme().foreground),
                                )
                                .child(
                                    text("登录系统后自动启动 Lumi")
                                        .text_size(px(11.))
                                        .text_color(|| theme().muted_foreground),
                                ),
                        )
                        .child(button(
                            if enabled { "已开启" } else { "已关闭" },
                            enabled,
                            move || desktop_shell::toggle_launch_at_login(ui, !enabled),
                        ))
                }))
                .child(dynamic(move || {
                    let enabled = ui.notify_enabled.get();
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(0.))
                                .gap_0p5()
                                .child(
                                    text("状态变更通知")
                                        .text_size(px(13.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(|| theme().foreground),
                                )
                                .child(
                                    text("内核启动或停止时发送系统通知")
                                        .text_size(px(11.))
                                        .text_color(|| theme().muted_foreground),
                                ),
                        )
                        .child(button(
                            if enabled { "已开启" } else { "已关闭" },
                            enabled,
                            move || {
                                let next = !enabled;
                                ui.notify_enabled.set(next);
                                ui.message.set(
                                    if next {
                                        "状态变更通知已开启"
                                    } else {
                                        "状态变更通知已关闭"
                                    }
                                    .into(),
                                );
                            },
                        ))
                }))
                .child(
                    view()
                        .gap_2()
                        .child(
                            text("全局快捷键")
                                .text_size(px(13.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(|| theme().foreground),
                        )
                        .child(note(
                            "留空表示不注册。示例：Alt+Shift+L 显隐窗口，Alt+Shift+P 启停核心。",
                        ))
                        .child(field(
                            ui.shortcut_show_window,
                            "显示/隐藏窗口（如 Alt+Shift+L）",
                            false,
                        ))
                        .child(field(
                            ui.shortcut_toggle_core,
                            "启停核心（如 Alt+Shift+P）",
                            false,
                        ))
                        .child(
                            row()
                                .child(button("应用快捷键", true, move || {
                                    let window_key = ui.shortcut_show_window.get();
                                    let core_key = ui.shortcut_toggle_core.get();
                                    desktop_shell::apply_shortcuts(ui, &window_key, &core_key);
                                }))
                                .child(button("清除快捷键", false, move || {
                                    ui.shortcut_show_window.set(String::new());
                                    ui.shortcut_toggle_core.set(String::new());
                                    desktop_shell::apply_shortcuts(ui, "", "");
                                })),
                        ),
                ),
        )
        .child(
            card()
                .child(section_header(
                    Icon::Download,
                    Tone::Green,
                    "配置备份与恢复",
                    "本地 JSON 文件",
                    None,
                ))
                .child(note(
                    "导出当前设置与订阅配置为本地 JSON 文件；导入将覆盖当前设置并恢复订阅。备份不包含 WebDAV 密码等凭据。",
                ))
                .child(
                    row()
                        .child(button("导出备份", false, move || {
                            desktop_shell::export_backup_file(ui)
                        }))
                        .child(button("导入备份", true, move || {
                            desktop_shell::import_backup_file(ui)
                        })),
                ),
        )
}

fn command_line(cmd: &str) -> View {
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

fn dns_params(fake_range: &str, direct: &str, remote: &str, hosts: &str) -> Value {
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

fn settings_params(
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
    if !matches!(level.as_str(), "debug" | "info" | "warn" | "error") {
        return Err("日志级别必须是 debug、info、warn 或 error");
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

fn save_params(ui: Ui, body: Value) {
    ui.request("/api/v1/settings", body, move |settings| {
        ui.status.update(|v| v["settings"] = settings);
        ui.reset_settings_draft();
        ui.message.set("参数已保存".into());
    });
}

fn save(ui: Ui, body: Value) {
    save_settings(ui, body, false);
}

fn save_settings(ui: Ui, body: Value, submitted_form: bool) {
    ui.confirm_direct.set(false);
    ui.confirm_clear.set(None);
    ui.request("/api/v1/settings", body, move |settings| {
        ui.status.update(|v| v["settings"] = settings);
        if submitted_form {
            reset_editor(ui);
        }
        ui.message.set("路由设置已更新".into());
    });
}

fn route_list(settings: &Value) -> Option<Vec<Value>> {
    if !settings.is_object() {
        return None;
    }
    match &settings["exitRoute"] {
        Value::Null => Some(vec![]),
        Value::Array(items) => Some(items.clone()),
        item @ Value::Object(_) => Some(vec![item.clone()]),
        _ => None,
    }
}

fn route_entry(node: &str, port: Option<&str>, raw: &str) -> Result<Value, &'static str> {
    let rules: Vec<_> = raw
        .split([',', '，', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if rules.is_empty() {
        return Err("请填写至少一条匹配规则");
    }
    if rules.len() > 128 {
        return Err("每个出口最多填写 128 个匹配条件");
    }
    if let Some(port) = port {
        let port = port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| *p >= 1024)
            .ok_or("请填写 1024–65535 的本机端口")?;
        Ok(json!({"port":port,"rules":rules}))
    } else if node.trim().is_empty() {
        Err("请填写订阅节点的精确名称")
    } else {
        Ok(json!({"node":node.trim(),"rules":rules}))
    }
}

fn reset_editor(ui: Ui) {
    ui.editing.set(None);
    ui.exit_rules.set(String::new());
    ui.exit_node.set(String::new());
    ui.exit_port.set(String::new());
}

fn submit_route(ui: Ui) {
    let Some(mut items) = route_list(&ui.status.get()["settings"]) else {
        ui.message.set("无法读取分流配置，请先刷新".into());
        return;
    };
    let port = ui.exit_port.get();
    let entry = match route_entry(
        &ui.exit_node.get(),
        ui.use_tail.get().then_some(&port),
        &ui.exit_rules.get(),
    ) {
        Ok(entry) => entry,
        Err(e) => {
            ui.message.set(e.into());
            return;
        }
    };
    if let Some((snapshot, index)) = ui.editing.get() {
        if snapshot != items {
            ui.message.set("分流配置已变化，请取消后重新编辑".into());
            return;
        }
        items[index] = entry;
    } else {
        if items.len() >= 16 {
            ui.message
                .set("最多支持 16 条分流，请编辑或删除已有规则".into());
            return;
        }
        items.push(entry);
    }
    save_settings(ui, json!({"exitRoute":items}), true);
}

fn route_editor(ui: Ui) -> View {
    let editing = ui.editing.get().map(|(_, i)| i);
    let tail = ui.use_tail.get();
    let mut form = card().child(section_header(
        Icon::Route,
        Tone::Blue,
        editing.map_or_else(|| "新增规则".to_owned(), |i| format!("编辑第 {} 条", i + 1)),
        if tail {
            "Tailscale 本机 SOCKS5"
        } else {
            "订阅节点"
        },
        None,
    ));
    form = form.child(
        row()
            .child(button("订阅节点", !tail, move || {
                ui.use_tail.set(false)
            }))
            .child(button("Tailscale", tail, move || ui.use_tail.set(true))),
    );
    form = if tail {
        form.child(note("仅限已配置出口的本机 Tailscale 用户态 SOCKS5，独立于设备联动。Lumi 无法核验实际公网出口。"))
            .child(field(ui.exit_port, "本机 SOCKS5 端口，例如 1055", false))
    } else {
        let mut f = form.child(field(ui.exit_node, "当前订阅中的精确节点名", false));
        if let Some(chips) = node_chips(ui, ui.exit_node, false) {
            f = f.child(chips);
        }
        f
    };
    let mut actions = row().child(button(
        if editing.is_some() {
            "保存修改"
        } else {
            "追加到末尾"
        },
        true,
        move || submit_route(ui),
    ));
    if editing.is_some() {
        actions = actions.child(button("取消编辑", false, move || reset_editor(ui)));
    }
    form.child(field(
        ui.exit_rules,
        "域名后缀、IP 或 CIDR，用逗号或换行分隔",
        true,
    ))
    .child(actions)
}

fn route_rows(ui: Ui) -> View {
    let Some(items) = route_list(&ui.status.get()["settings"]) else {
        return card().child(dashed_note("暂时无法读取分流配置"));
    };
    if items.is_empty() {
        return card()
            .child(section_header(
                Icon::Route,
                Tone::Slate,
                "活动分流规则",
                "0 条",
                None,
            ))
            .child(dashed_note("未启用分流 · 沿用节点策略"));
    }
    let len = items.len();
    let items = std::rc::Rc::new(items);
    let mut list = card().child(section_header(
        Icon::Route,
        Tone::Green,
        "活动分流规则",
        format!("已启用 · {len} 条"),
        None,
    ));
    let editing = ui.editing.get().is_some();
    for (i, item) in items.iter().enumerate() {
        let target = match item["node"].as_str() {
            Some(name) => format!("订阅节点 · {name}"),
            None => format!("Tailscale · 127.0.0.1:{}", item["port"]),
        };
        let rules = item["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let mut rule_view = view()
            .gap_2()
            .rounded(px(12.))
            .border(px(1.))
            .border_color(|| theme().border.opacity(0.7))
            .bg(|| token_color("surface").opacity(0.7))
            .p_3()
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        text(format!("{}.", i + 1))
                            .text_size(px(11.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(|| theme().primary),
                    )
                    .child(
                        text(target)
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(|| theme().foreground)
                            .truncate(),
                    ),
            )
            .child(note(rules.clone()));
        if editing {
            list = list.child(rule_view);
            continue;
        }
        let snapshot = items.clone();
        let mut actions = row().child(button("编辑", false, move || {
            let entry = &snapshot[i];
            ui.confirm_clear.set(None);
            ui.use_tail.set(entry["port"].is_number());
            ui.exit_node.set(string(entry, "node").to_owned());
            ui.exit_port.set(
                entry["port"]
                    .as_u64()
                    .map(|n| n.to_string())
                    .unwrap_or_default(),
            );
            ui.exit_rules.set(rules.clone());
            ui.editing.set(Some((snapshot.as_ref().clone(), i)));
        }));
        for (label, j) in [
            ("上移", i.checked_sub(1)),
            ("下移", (i + 1 < items.len()).then_some(i + 1)),
        ] {
            if let Some(j) = j {
                let snapshot = items.clone();
                actions = actions.child(button(label, false, move || {
                    let mut next = snapshot.as_ref().clone();
                    next.swap(i, j);
                    save(ui, json!({"exitRoute":next}));
                }));
            }
        }
        if items.len() > 1 {
            let snapshot = items.clone();
            actions = actions.child(button("删除", false, move || {
                let mut next = snapshot.as_ref().clone();
                next.remove(i);
                save(ui, json!({"exitRoute":next}));
            }));
        }
        rule_view = rule_view.child(actions);
        list = list.child(rule_view);
    }
    if editing {
        return list;
    }
    if ui.confirm_clear.get().as_ref() == Some(items.as_ref()) {
        list.child(warning_box(
            "确认删除全部规则并关闭分流？原命中流量将恢复节点策略，可能允许直连。",
        ))
        .child(
            row()
                .child(button("取消", false, move || ui.confirm_clear.set(None)))
                .child(button("确认清空并关闭", false, move || {
                    save(ui, json!({"exitRoute":null}))
                })),
        )
    } else {
        list.child(button("清空并关闭分流", false, move || {
            ui.confirm_clear.set(Some(items.as_ref().clone()))
        }))
    }
}

const RULE_TYPES: [&str; 9] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "DST-PORT",
    "NETWORK",
    "RULE-SET",
    "MATCH",
];

fn rule_type_tone(kind: &str) -> Tone {
    match kind {
        "DOMAIN" | "DOMAIN-SUFFIX" => Tone::Blue,
        "DOMAIN-KEYWORD" => Tone::Sky,
        "IP-CIDR" | "IP-CIDR6" => Tone::Violet,
        "IP" => Tone::Amber,
        "DST-PORT" | "NETWORK" => Tone::Amber,
        "RULE-SET" => Tone::Violet,
        "MATCH" => Tone::Slate,
        _ => Tone::Sky,
    }
}

/// Tone of a matched target: DIRECT green, REJECT red, node blue.
fn target_tone(kind: &str, target: &str) -> Tone {
    if kind == "reject" || target.eq_ignore_ascii_case("REJECT") {
        Tone::Red
    } else if kind == "direct" || target.eq_ignore_ascii_case("DIRECT") {
        Tone::Green
    } else if target.is_empty() || kind == "default" {
        Tone::Slate
    } else {
        Tone::Blue
    }
}

fn rule_specs(rules: &[Value]) -> Vec<Value> {
    rules
        .iter()
        .map(|rule| {
            json!({
                "type": string(rule, "type"),
                "payload": string(rule, "payload"),
                "target": string(rule, "target"),
            })
        })
        .collect()
}

fn rule_match_card(ui: Ui) -> View {
    card()
        .child(section_header(
            Icon::Activity,
            Tone::Violet,
            "规则命中测试",
            "实时命中验证",
            None,
        ))
        .child(dynamic(move || {
            let current = ui.rule_match_net.get();
            let mut buttons = row();
            for (key, label) in [("tcp", "TCP"), ("udp", "UDP")] {
                let active = current == key;
                buttons = buttons.child(button(label, active, move || {
                    ui.rule_match_net.set(key.into())
                }));
            }
            view()
                .gap_1p5()
                .child(
                    text("网络类型")
                        .text_size(px(11.))
                        .text_color(|| theme().muted_foreground),
                )
                .child(buttons)
        }))
        .child(field(
            ui.rule_query,
            "输入域名、IP 或 host:port，例如 example.com:443",
            false,
        ))
        .child(row().child(button("测试命中", true, move || {
            let query = ui.rule_query.get();
            let query = query.trim();
            if query.is_empty() {
                ui.message.set("请输入要测试的域名、IP 或 host:port".into());
                return;
            }
            let query = query.to_owned();
            let network = ui.rule_match_net.get_untracked();
            ui.request(
                "/api/v1/rules/match",
                json!({"query": query, "network": network}),
                move |result| {
                    ui.rule_match.set(result);
                    ui.message.set(String::new());
                },
            );
        })))
        .child(dynamic(move || rule_match_result(ui)))
        .child(note(
            "用于验证当前模式与独立普通规则引擎的实时命中；首条匹配优先，全局/直连模式下规则不参与判定。",
        ))
}

fn rule_match_result(ui: Ui) -> View {
    let result = ui.rule_match.get();
    if !result.is_object() {
        return dashed_note("输入目标后点击「测试命中」查看当前匹配结果");
    }
    let matched = result["matched"] == true;
    let query = string(&result, "query").to_owned();
    let network = string(&result, "network").to_owned();
    let mode = string(&result, "mode").to_owned();
    let rule = string(&result, "rule").to_owned();
    let target = string(&result, "target").to_owned();
    let target_kind = string(&result, "targetKind").to_owned();
    let policy = string(&result, "policy").to_owned();
    let rule_index = result["ruleIndex"].as_u64();
    let kind_label = match target_kind.as_str() {
        "direct" => "直连",
        "reject" => "拒绝",
        "node" => "节点",
        "default" => "默认策略",
        "tailscale" => "Tailscale 本机出口",
        "" => "—",
        other => other,
    };
    let mut head = view().flex_row().items_center().flex_wrap().gap_2();
    head = head
        .child(badge(
            if matched { "命中" } else { "未命中" },
            if matched { Tone::Green } else { Tone::Slate },
            false,
        ))
        .child(
            text(query)
                .text_size(px(12.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(|| theme().foreground),
        );
    if !network.is_empty() {
        head = head.child(badge(network.to_uppercase(), Tone::Sky, false));
    }
    if !mode.is_empty() {
        head = head.child(badge(mode_label(&mode), Tone::Blue, false));
    }
    let rule_text = if rule.is_empty() {
        match rule_index {
            Some(index) => format!("规则 #{index}"),
            None => "—".to_owned(),
        }
    } else {
        match rule_index {
            Some(index) => format!("#{index} · {rule}"),
            None => rule.clone(),
        }
    };
    view()
        .gap_2()
        .rounded(px(12.))
        .border(px(1.))
        .border_color(|| theme().border.opacity(0.7))
        .bg(|| token_color("surface").opacity(0.7))
        .p_3()
        .child(head)
        .child(detail_row("命中规则", rule_text))
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    text("目标动作")
                        .text_size(px(12.))
                        .text_color(|| theme().muted_foreground),
                )
                .child(badge(
                    if target.is_empty() {
                        "—".to_owned()
                    } else {
                        target.clone()
                    },
                    target_tone(&target_kind, &target),
                    false,
                )),
        )
        .child(detail_row("动作类型", kind_label))
        .child(detail_row(
            "策略说明",
            if policy.is_empty() { "—".to_owned() } else { policy },
        ))
}

fn rules_engine_header(ui: Ui) -> View {
    let status = ui.status.get();
    let rules = ui.rules.get();
    let mode = status_mode(&status).to_owned();
    let count = status["ruleCount"]
        .as_u64()
        .or_else(|| rules["ruleCount"].as_u64())
        .map(|n| n as usize)
        .or_else(|| rules["rules"].as_array().map(Vec::len))
        .unwrap_or(0);
    let right = (mode != "rule")
        .then(|| button("切换到规则模式", true, move || ui.set_mode("rule")));
    section_header(
        Icon::Route,
        Tone::Blue,
        "路由规则",
        format!("{} 条 · {}", count, mode_label(&mode)),
        right,
    )
}

fn rule_target_chips(ui: Ui) -> View {
    let current = ui.new_rule_target.get();
    let mut chips = view().flex_row().flex_wrap().gap_1p5();
    for target in ["DIRECT", "REJECT", "GLOBAL"] {
        let active = current.eq_ignore_ascii_case(target);
        chips = chips.child(button(target, active, move || {
            ui.new_rule_target.set(target.into())
        }));
    }
    let nodes = ui.nodes.get();
    if let Some(list) = nodes["nodes"].as_array() {
        for node in list.iter().take(8) {
            let name = string(node, "name").to_owned();
            if name.is_empty() {
                continue;
            }
            let active = current == name;
            let fill = name.clone();
            chips = chips.child(button(name, active, move || {
                ui.new_rule_target.set(fill.clone())
            }));
        }
    }
    chips
}

fn add_rule(ui: Ui) {
    if !is_desktop() || ui.busy.get_untracked() {
        return;
    }
    let kind = ui.new_rule_type.get_untracked();
    let payload = ui.new_rule_payload.get_untracked().trim().to_owned();
    let target = ui.new_rule_target.get_untracked().trim().to_owned();
    if kind != "MATCH" && payload.is_empty() {
        ui.message.set("请填写规则内容".into());
        return;
    }
    if target.is_empty() {
        ui.message
            .set("请填写目标动作（DIRECT / REJECT / GLOBAL / 节点名）".into());
        return;
    }
    let data = ui.rules.get_untracked();
    let Some(existing) = data["rules"].as_array() else {
        ui.message.set("规则列表尚未加载，请稍后重试".into());
        return;
    };
    let mut next = rule_specs(existing);
    next.push(json!({"type": kind, "payload": payload, "target": target}));
    ui.request("/api/v1/rules", json!({ "rules": next }), move |_res| {
        ui.new_rule_payload.set(String::new());
        ui.message.set("已添加规则并热生效".into());
    });
}

fn save_rules(ui: Ui, rules: Vec<Value>, done_msg: &'static str) {
    ui.request("/api/v1/rules", json!({ "rules": rules }), move |_res| {
        ui.message.set(done_msg.into());
    });
}

fn rules_editor_list(ui: Ui) -> View {
    let data = ui.rules.get();
    let Some(list) = data["rules"].as_array() else {
        return dashed_note("正在读取生效规则…");
    };
    if list.is_empty() {
        return dashed_note("暂无规则 · 在上方填写后点击「添加规则」热生效");
    }
    let items = std::rc::Rc::new(rule_specs(list));
    let len = items.len();
    let mut rows = view().gap_2();
    for (i, item) in items.iter().enumerate() {
        let kind = string(item, "type").to_owned();
        let payload = string(item, "payload").to_owned();
        let target = string(item, "target").to_owned();
        let mut actions = row();
        if i > 0 {
            let snapshot = items.clone();
            actions = actions.child(button("上移", false, move || {
                let mut next = snapshot.as_ref().clone();
                next.swap(i, i - 1);
                save_rules(ui, next, "已上移规则并热生效");
            }));
        }
        if i + 1 < len {
            let snapshot = items.clone();
            actions = actions.child(button("下移", false, move || {
                let mut next = snapshot.as_ref().clone();
                next.swap(i, i + 1);
                save_rules(ui, next, "已下移规则并热生效");
            }));
        }
        {
            let snapshot = items.clone();
            actions = actions.child(button("删除", false, move || {
                let mut next = snapshot.as_ref().clone();
                next.remove(i);
                save_rules(ui, next, "已删除规则并热生效");
            }));
        }
        rows = rows.child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .rounded(px(12.))
                .border(px(1.))
                .border_color(|| theme().border.opacity(0.7))
                .bg(|| token_color("surface").opacity(0.7))
                .px_3()
                .py_2p5()
                .child(
                    view()
                        .min_w(px(0.))
                        .flex_1()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            text(format!("{}", i + 1))
                                .text_size(px(11.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(|| theme().primary),
                        )
                        .child(badge(
                            if kind.is_empty() {
                                "—".to_owned()
                            } else {
                                kind.clone()
                            },
                            rule_type_tone(&kind),
                            false,
                        ))
                        .child(
                            text(if payload.is_empty() {
                                "—".to_owned()
                            } else {
                                payload.clone()
                            })
                            .text_size(px(12.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(|| theme().foreground)
                            .truncate(),
                        ),
                )
                .child(
                    view()
                        .flex_shrink_0()
                        .flex_row()
                        .items_center()
                        .gap_1p5()
                        .child(badge(
                            if target.is_empty() {
                                "—".to_owned()
                            } else {
                                target.clone()
                            },
                            target_tone("", &target),
                            false,
                        ))
                        .child(actions),
                ),
        );
    }
    rows
}

fn rules_engine_card(ui: Ui) -> View {
    card()
        .child(dynamic(move || rules_engine_header(ui)))
        .child(note(
            "独立普通规则引擎：按优先级首条命中；新增、排序、删除均实时热生效，无需重启。",
        ))
        .child(
            view()
                .gap_2()
                .child(
                    text("新增规则 · 类型")
                        .text_size(px(11.))
                        .text_color(|| theme().muted_foreground),
                )
                .child(dynamic(move || {
                    let current = ui.new_rule_type.get();
                    let mut chips = view().flex_row().flex_wrap().gap_1p5();
                    for kind in RULE_TYPES {
                        let active = current == kind;
                        chips = chips.child(button(kind, active, move || {
                            ui.new_rule_type.set(kind.into())
                        }));
                    }
                    chips
                })),
        )
        .child(field(
            ui.new_rule_payload,
            "规则内容（如 google.com、192.168.0.0/16、cn；MATCH 留空）",
            false,
        ))
        .child(
            view()
                .gap_2()
                .child(
                    text("目标动作 · 快捷选择")
                        .text_size(px(11.))
                        .text_color(|| theme().muted_foreground),
                )
                .child(dynamic(move || rule_target_chips(ui))),
        )
        .child(field(
            ui.new_rule_target,
            "目标动作（DIRECT / REJECT / GLOBAL / 节点名）",
            false,
        ))
        .child(row().child(button("添加规则", true, move || add_rule(ui))))
        .child(dynamic(move || rules_editor_list(ui)))
}

fn compile_ruleset(ui: Ui) {
    if !is_desktop() || ui.busy.get_untracked() {
        return;
    }
    let name = ui.new_ruleset_name.get_untracked().trim().to_owned();
    let source = ui.new_ruleset_source.get_untracked();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        ui.message
            .set("规则集名称仅支持英文、数字、- 和 _".into());
        return;
    }
    if source.trim().is_empty() {
        ui.message.set("请粘贴规则集源内容".into());
        return;
    }
    let label = name.clone();
    ui.request(
        "/api/v1/rulesets",
        json!({"name": name, "source": source}),
        move |res| {
            let bytes = res["bytes"].as_u64().unwrap_or(0);
            let accepted = res["accepted"].as_u64().unwrap_or(0);
            let skipped = res["skipped"].as_u64().unwrap_or(0);
            ui.new_ruleset_name.set(String::new());
            ui.new_ruleset_source.set(String::new());
            ui.message.set(format!(
                "已编译规则集 {label} · {} · 收录 {accepted} 条{}",
                fmt_bytes(bytes),
                if skipped > 0 {
                    format!("，跳过 {skipped} 条")
                } else {
                    String::new()
                }
            ));
        },
    );
}

fn rulesets_list(ui: Ui) -> View {
    let data = ui.rulesets.get();
    let digest = data.get("ruleSets").unwrap_or(&data);
    let Some(list) = digest.as_array() else {
        return dashed_note("正在读取规则集…");
    };
    if list.is_empty() {
        return dashed_note("暂无规则集 · 在上方粘贴规则源并编译保存");
    }
    let items = std::rc::Rc::new(list.clone());
    let confirm = ui.confirm_delete_ruleset.get();
    let mut rows = view().gap_2();
    for item in items.iter() {
        let name = string(item, "name").to_owned();
        let bytes = item["bytes"].as_u64().unwrap_or(0);
        let exact = item["exactDomains"].as_u64().unwrap_or(0);
        let suffix = item["domainSuffixes"].as_u64().unwrap_or(0);
        let keyword = item["domainKeywords"].as_u64().unwrap_or(0);
        let v4 = item["ipv4Ranges"].as_u64().unwrap_or(0);
        let v6 = item["ipv6Ranges"].as_u64().unwrap_or(0);
        let ports = item["portRanges"].as_u64().unwrap_or(0);
        let stats = format!(
            "域名 {exact} · 后缀 {suffix} · 关键词 {keyword} · IPv4 {v4} · IPv6 {v6} · 端口 {ports}"
        );
        let mut actions = row();
        {
            let fill = name.clone();
            actions = actions.child(button("添加为 RULE-SET 规则", false, move || {
                ui.new_rule_type.set("RULE-SET".into());
                ui.new_rule_payload.set(fill.clone());
                ui.message.set(format!(
                    "已填入 RULE-SET 规则 · {fill}，设置目标动作后点击「添加规则」"
                ));
            }));
        }
        if confirm.as_deref() == Some(name.as_str()) {
            let del_name = name.clone();
            let del_label = name.clone();
            actions = actions.child(button("确认删除", true, move || {
                ui.confirm_delete_ruleset.set(None);
                let path = format!("/api/v1/rulesets/{}", del_name);
                let label = del_label.clone();
                ui.delete(path, move |res| {
                    let deleted = res["deleted"]
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or(label);
                    ui.message.set(format!("已删除规则集 {deleted}"));
                });
            }));
            actions = actions.child(button("取消", false, move || {
                ui.confirm_delete_ruleset.set(None);
            }));
        } else {
            let ask = name.clone();
            actions = actions.child(button("删除", false, move || {
                ui.confirm_delete_ruleset.set(Some(ask.clone()));
            }));
        }
        rows = rows.child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .rounded(px(12.))
                .border(px(1.))
                .border_color(|| theme().border.opacity(0.7))
                .bg(|| token_color("surface").opacity(0.7))
                .px_3()
                .py_2p5()
                .child(
                    view()
                        .min_w(px(0.))
                        .flex_1()
                        .gap_1()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .flex_wrap()
                                .gap_2()
                                .child(
                                    text(name.clone())
                                        .text_size(px(13.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(|| theme().foreground)
                                        .truncate(),
                                )
                                .child(badge(fmt_bytes(bytes), Tone::Violet, false)),
                        )
                        .child(
                            text(stats)
                                .text_size(px(11.))
                                .text_color(|| theme().muted_foreground),
                        ),
                )
                .child(actions),
        );
    }
    rows
}

fn rulesets_card(ui: Ui) -> View {
    card()
        .child(section_header(
            Icon::Layers,
            Tone::Violet,
            "精简规则集 (.rrs)",
            "编译并热加载",
            None,
        ))
        .child(note(
            "将 Clash 文本/YAML 或 sing-box JSON 规则集编译为精简 .rrs；在「路由规则」中选 RULE-SET 类型即可引用。",
        ))
        .child(field(
            ui.new_ruleset_name,
            "规则集名称（如 cn、ads，仅英文/数字/-/_）",
            false,
        ))
        .child(field(
            ui.new_ruleset_source,
            "粘贴 Clash 文本/YAML 或 sing-box JSON 规则集，自动编译为精简 .rrs",
            true,
        ))
        .child(row().child(button("编译并保存 .rrs", true, move || {
            compile_ruleset(ui)
        })))
        .child(dynamic(move || rulesets_list(ui)))
}

fn routes(ui: Ui) -> View {
    view()
        .gap_4()
        .child(rule_match_card(ui))
        .child(rules_engine_card(ui))
        .child(rulesets_card(ui))
        .child(
            view()
                .gap_3()
                .child(
                    card()
                        .child(section_header(
                            Icon::Tailscale,
                            Tone::Slate,
                            "Tailscale 专属出口分流",
                            "仅用于 Tailscale Exit Node 或指定出口",
                            None,
                        ))
                        .child(note(
                            "此处分流仅用于 Tailscale Exit Node 或指定出口，与上方独立普通规则引擎互不影响；普通代理分流请使用「路由规则」。",
                        )),
                )
                .child(dynamic(move || {
                    if ui.busy.get() {
                        return view().child(card().child(note("处理中…")));
                    }
                    view()
                        .gap_4()
                        .child(dynamic(move || route_editor(ui)))
                        .child(dynamic(move || route_rows(ui)))
                })),
        )
}

fn tailnet(ui: Ui) -> View {
    view()
        .gap_4()
        .child(dynamic(move || {
            let t = ui.tail.get();
            if t.is_null() {
                return card()
                    .child(section_header(
                        Icon::Tailscale,
                        Tone::Green,
                        "Tailscale",
                        "内置小核 (tsnet)",
                        Some(badge("内置小核 · tsnet", Tone::Sky, false)),
                    ))
                    .child(dashed_note("正在读取内置 Tailscale 小核状态…"));
            }
            if let Some(e) = t["readError"].as_str() {
                return card()
                    .child(section_header(
                        Icon::Tailscale,
                        Tone::Green,
                        "Tailscale",
                        "内置小核 (tsnet)",
                        Some(badge("内置小核 · tsnet", Tone::Sky, false)),
                    ))
                    .child(warning_box(e.to_owned()));
            }
            let enabled = t["enabled"] == true;
            let available = t["available"] == true;
            let backend_state = string(&t, "backendState").to_owned();
            let running = backend_state == "Running";
            let auth_url = string(&t, "authUrl").to_owned();
            let hostname = string(&t, "hostname").to_owned();
            let dns_name = string(&t, "dnsName").to_owned();
            let magic_suffix = string(&t, "magicDnsSuffix").to_owned();
            let socks = string(&t, "socksAddr").to_owned();
            let exit_node = string(&t, "exitNode").to_owned();
            let exit_label = t["peers"]
                .as_array()
                .and_then(|peers| peers.iter().find(|p| p["exitNode"] == true))
                .map(|p| {
                    let name = string(p, "name");
                    let ip = string(p, "ip");
                    if ip.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{name} · {ip}")
                    }
                })
                .filter(|label| !label.is_empty())
                .unwrap_or_else(|| {
                    if exit_node.is_empty() {
                        "未设置".to_owned()
                    } else {
                        exit_node.clone()
                    }
                });
            let accept_routes = t["acceptRoutes"] == true;
            let ips = t["tailscaleIPs"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let advertised = t["advertisedSubnets"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let title = if !enabled {
                "内置 Tailscale 小核 (tsnet)".to_owned()
            } else if !available {
                "内置小核不可用".to_owned()
            } else if running {
                if !dns_name.is_empty() {
                    dns_name.clone()
                } else if !magic_suffix.is_empty() {
                    format!("已连接 {magic_suffix}")
                } else {
                    "已连接 Tailnet".to_owned()
                }
            } else if !auth_url.is_empty() {
                "完成 Tailscale 登录授权".to_owned()
            } else {
                match backend_state.as_str() {
                    "NeedsLogin" => "等待 Tailscale 登录".to_owned(),
                    "NeedsMachineAuth" => "等待管理员批准".to_owned(),
                    "Starting" => "正在启动内置小核…".to_owned(),
                    _ => "内置小核已停止".to_owned(),
                }
            };
            let state_label = if !enabled {
                "已关闭"
            } else if !available {
                "不可用"
            } else if !auth_url.is_empty() && !running {
                "待登录"
            } else {
                match backend_state.as_str() {
                    "Running" => "运行中",
                    "NeedsLogin" => "待登录",
                    "NeedsMachineAuth" => "待批准",
                    "Starting" => "启动中",
                    _ => "已停止",
                }
            };
            let tone = match state_label {
                "运行中" => Tone::Green,
                "待登录" | "待批准" | "启动中" => Tone::Amber,
                "不可用" => Tone::Red,
                _ => Tone::Slate,
            };
            let mut actions = row().child(button(
                if enabled {
                    "关闭内置小核"
                } else {
                    "开启内置小核"
                },
                !enabled,
                move || {
                    ui.request(
                        "/api/v1/tailscale/config",
                        json!({"enabled": !enabled}),
                        move |v| {
                            let error = string(&v, "error").to_owned();
                            ui.tail.set(v);
                            if error.is_empty() {
                                ui.message.set(
                                    if enabled {
                                        "已关闭内置 Tailscale 小核，流量恢复按原规则分流".into()
                                    } else {
                                        "已开启内置 Tailscale 小核".into()
                                    },
                                );
                            } else {
                                ui.message.set(format!("操作失败 · {error}"));
                            }
                        },
                    );
                },
            ));
            if enabled && available && !running && !auth_url.is_empty() {
                let link = auth_url.clone();
                let copy_link = auth_url.clone();
                actions = actions
                    .child(button("打开浏览器登录 Tailscale", true, move || {
                        ui.open_link(link.clone())
                    }))
                    .child(button("复制登录链接", false, move || {
                        ui.copy_text("登录链接", copy_link.clone())
                    }));
            } else if enabled && available && !running {
                actions = actions.child(button("登录 Tailscale", true, move || {
                    ui.request("/api/v1/tailscale/login", json!({}), move |v| {
                        let auth = string(&v, "authUrl").to_owned();
                        let error = string(&v, "error").to_owned();
                        if v.is_object() {
                            ui.tail.set(v.clone());
                        }
                        if !auth.is_empty() {
                            ui.message.set("已获取 Tailscale 登录链接，请打开浏览器完成授权".into());
                        } else if !error.is_empty() {
                            ui.message.set(format!("登录失败 · {error}"));
                        } else if v["loggedIn"] == true {
                            ui.message.set("Tailscale 已登录".into());
                        } else {
                            ui.message.set("已发起 Tailscale 登录".into());
                        }
                    });
                }));
            }
            if enabled && available && running {
                actions = actions.child(button("重新登录", false, move || {
                    ui.request("/api/v1/tailscale/login", json!({}), move |v| {
                        if v.is_object() {
                            ui.tail.set(v.clone());
                        }
                        let auth = string(&v, "authUrl").to_owned();
                        if !auth.is_empty() {
                            ui.message.set("已获取 Tailscale 登录链接，请打开浏览器完成授权".into());
                        } else {
                            ui.message.set("Tailscale 已在线".into());
                        }
                    });
                }));
            }
            let live_status = ui.status.get();
            let tailscale_only = live_status["tailscaleOnly"] == true;
            let has_profile = live_status["activeProfileId"]
                .as_str()
                .is_some_and(|id| !id.is_empty());
            if enabled && running && !tailscale_only && has_profile {
                actions = actions.child(button("仅 Tailscale 模式", false, move || {
                    ui.patch(
                        "/api/v1/settings",
                        json!({"activeProfileId": ""}),
                        move |_| {
                            ui.message.set("已切到仅 Tailscale 模式".into());
                        },
                    );
                }));
            }
            let confirm_logout = ui.confirm_ts_logout.get();
            let can_logout = enabled
                && available
                && matches!(backend_state.as_str(), "Running" | "NeedsMachineAuth");
            if can_logout && !confirm_logout {
                actions = actions.child(button("退出登录", false, move || {
                    ui.confirm_ts_logout.set(true)
                }));
            }
            let mut c = card()
                .child(section_header(
                    Icon::Tailscale,
                    Tone::Green,
                    "Tailscale",
                    if enabled {
                        if socks.is_empty() {
                            "内置小核 (tsnet) · 自动分流".to_owned()
                        } else {
                            format!("内置小核 (tsnet) · 出口 {socks}")
                        }
                    } else {
                        "内置小核 (tsnet) · 未开启".to_owned()
                    },
                    Some(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(badge("内置小核 · tsnet", Tone::Sky, false))
                            .child(badge(state_label, tone, false)),
                    ),
                ))
                .child(headline(title))
                .child(note(
                    "由内置 lumi-tailscale（tsnet 用户态小核）管理登录、连接与自动分流；不创建 utun、不改写系统路由，可与现有 VPN 规则共存。",
                ));
            if enabled && !available {
                let msg = t["error"]
                    .as_str()
                    .or_else(|| t["message"].as_str())
                    .unwrap_or("未找到内置 lumi-tailscale 可执行文件");
                c = c.child(warning_box(msg.to_owned()));
            } else if !enabled && !available {
                c = c.child(warning_box(
                    "未找到内置 lumi-tailscale 可执行文件，请重新安装 Lumi 或设置 LUMI_TAILSCALE_BIN。",
                ));
            } else if enabled && !running && !auth_url.is_empty() {
                c = c.child(warning_box(
                    "浏览器尚未完成 Tailscale 登录授权。点击「打开浏览器登录 Tailscale」，或复制登录链接后在其他浏览器中打开。",
                ));
            } else if enabled && backend_state == "NeedsLogin" {
                c = c.child(warning_box(
                    "需要完成 Tailscale 登录授权；点击「登录 Tailscale」获取登录链接。",
                ));
            } else if enabled && backend_state == "NeedsMachineAuth" {
                c = c.child(warning_box(
                    "已登录，等待 Tailnet 管理员批准此设备。",
                ));
            } else if enabled && !running {
                let msg = t["error"]
                    .as_str()
                    .or_else(|| t["message"].as_str())
                    .unwrap_or("内置 Tailscale 小核未运行");
                c = c.child(warning_box(msg.to_owned()));
            }
            let mut c = c.child(actions);
            if tailscale_only {
                let exit_ready = ui.status.get()["tailscaleExitNode"] == true;
                c = c.child(note(if exit_ready {
                    "当前为「仅 Tailscale」模式：内置小核已选择出口节点，普通流量按运行模式与路由规则经出口节点或直连，订阅节点不参与。到「订阅」页把配置设为当前即可恢复代理模式。"
                } else {
                    "当前为「仅 Tailscale」模式：未选择出口节点时，只有 Tailscale 网段与 *.ts.net 走内置小核，其余流量直连。在下方设备列表把带「出口」能力的设备设为出口节点后，普通流量即可按运行模式与路由规则经出口节点；订阅节点不参与。到「订阅」页把配置设为当前即可恢复代理模式。"
                }));
            }
            if can_logout && confirm_logout {
                c = c
                    .child(warning_box(
                        "确认退出 Tailscale 登录？退出后需要重新登录才能使用 Tailnet。",
                    ))
                    .child(
                        row()
                            .child(button("取消", false, move || {
                                ui.confirm_ts_logout.set(false)
                            }))
                            .child(button("确认退出", true, move || {
                                ui.request("/api/v1/tailscale/logout", json!({}), move |v| {
                                    if v["status"].is_object() {
                                        ui.tail.set(v["status"].clone());
                                    }
                                    ui.confirm_ts_logout.set(false);
                                    ui.message.set("已退出 Tailscale 登录".into());
                                });
                            })),
                    );
            }
            if enabled {
                let subnet_value = if advertised.is_empty() {
                    "100.64.0.0/10 · fd7a:115c:a1e0::/48 · *.ts.net".to_owned()
                } else {
                    format!(
                        "100.64.0.0/10 · fd7a:115c:a1e0::/48 · *.ts.net · {advertised}"
                    )
                };
                let magic = if magic_suffix.is_empty() {
                    "—".to_owned()
                } else if dns_name.is_empty() {
                    format!("{hostname}.{magic_suffix}")
                } else {
                    dns_name.clone()
                };
                let ips_value = if ips.is_empty() {
                    if backend_state == "NeedsLogin" || !auth_url.is_empty() {
                        "待登录后分配".to_owned()
                    } else {
                        "—".to_owned()
                    }
                } else {
                    ips.clone()
                };
                let socks_value = if socks.is_empty() {
                    "启动后自动分配".to_owned()
                } else {
                    socks.clone()
                };
                c = c.child(
                    view()
                        .gap_2p5()
                        .rounded(px(12.))
                        .border(px(1.))
                        .border_color(|| theme().border.opacity(0.7))
                        .bg(|| token_color("surface").opacity(0.7))
                        .px_3()
                        .py_2p5()
                        .child(detail_row("内置模式", "lumi-tailscale · tsnet 用户态"))
                        .child(detail_row(
                            "后端状态",
                            if backend_state.is_empty() {
                                "Stopped".to_owned()
                            } else {
                                backend_state.clone()
                            },
                        ))
                        .child(detail_row("节点主机名", hostname.clone()))
                        .child(detail_row("Tailnet 地址", ips_value))
                        .child(detail_row("MagicDNS", magic))
                        .child(detail_row("本机 SOCKS5 出口", socks_value))
                        .child(detail_row("自动分流网段", subnet_value))
                        .child(detail_row(
                            "接受子网路由",
                            if accept_routes { "开启" } else { "关闭" },
                        ))
                        .child(detail_row(
                            "出口节点",
                            exit_label,
                        )),
                );
            }
            c
        }))
        .child(field(ui.devices, "搜索设备、系统或地址", false))
        .child(dynamic(move || {
            let t = ui.tail.get();
            let mut list = view().gap_3();
            let auth_pending = t["enabled"] == true
                && !string(&t, "authUrl").is_empty()
                && t["backendState"] != "Running";
            if t["enabled"] != true || t["backendState"] != "Running" {
                return list.child(dashed_note(
                    if auth_pending || (t["enabled"] == true && t["backendState"] == "NeedsLogin") {
                        "完成登录授权后可查看 Tailnet 设备。"
                    } else {
                        "开启内置 Tailscale 小核并完成登录后，可在此搜索、复制地址与测试设备。"
                    },
                ));
            }
            let q = ui.devices.get().trim().to_lowercase();
            let mut count = 0;
            let local = t.get("self").filter(|p| p.is_object());
            for p in local
                .into_iter()
                .chain(t["peers"].as_array().into_iter().flatten().filter(|p| {
                    p["self"] != true && (string(p, "ip").is_empty() || p["ip"] != t["self"]["ip"])
                }))
            {
                if !["name", "fqdn", "ip", "ipv6", "os"]
                    .iter()
                    .any(|key| string(p, key).to_lowercase().contains(&q))
                {
                    continue;
                }
                count += 1;
                let own = local.is_some_and(|s| std::ptr::eq(s, p));
                let online = p["online"] == true;
                let ip = string(p, "ip").to_owned();
                let ipv6 = string(p, "ipv6").to_owned();
                let exit_ip = if ip.is_empty() { ipv6.clone() } else { ip.clone() };
                let address = if ip.is_empty() {
                    ipv6.clone()
                } else {
                    ip.clone()
                };
                let name = ["name", "fqdn", "ip", "ipv6"]
                    .iter()
                    .map(|k| string(p, k))
                    .find(|s| !s.is_empty())
                    .unwrap_or("未命名")
                    .to_owned();
                let mut device = view()
                    .gap_2()
                    .rounded(px(14.))
                    .border(px(1.))
                    .border_color(|| theme().border.opacity(0.7))
                    .bg(|| token_color("surface").opacity(0.7))
                    .p_3()
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(view().size(px(6.)).rounded(px(999.)).bg(move || {
                                if online {
                                    tone_bg(Tone::Green)
                                } else {
                                    theme().muted_foreground.opacity(0.4)
                                }
                            }))
                            .child(
                                text(format!("{name}{}", if own { " · 本机" } else { "" }))
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(|| theme().foreground)
                                    .truncate(),
                            ),
                    )
                    .child(note(format!(
                        "{} · {}",
                        if online { "在线" } else { "离线" },
                        if address.is_empty() {
                            "无地址"
                        } else {
                            &address
                        }
                    )));
                let mut actions = row();
                if !address.is_empty() {
                    let address = address.clone();
                    actions = actions.child(button("复制地址", false, move || {
                        ui.copy(address.clone())
                    }));
                }
                if !own && online && (!ip.is_empty() || !ipv6.is_empty()) {
                    let target = if ip.is_empty() { ipv6 } else { ip };
                    let label_ip = target.clone();
                    actions = actions.child(button("测试连接", false, move || {
                        let ip = target.clone();
                        let label = label_ip.clone();
                        ui.request(
                            "/api/v1/tailscale/ping",
                            json!({"target": ip, "ip": ip}),
                            move |v| {
                                ui.message.set(match v["latencyMs"].as_f64() {
                                    Some(ms) => {
                                        let path = string(&v, "path");
                                        if path.is_empty() {
                                            format!("{label} · {ms:.1} ms")
                                        } else {
                                            format!("{label} · {ms:.1} ms · {path}")
                                        }
                                    }
                                    None => format!("{label} 测试失败"),
                                });
                            },
                        );
                    }));
                }
                if !own && p["exitNodeOption"] == true && !exit_ip.is_empty() {
                    let selected = p["exitNode"] == true;
                    let target = exit_ip.clone();
                    let label = name.clone();
                    actions = actions.child(button(
                        if selected { "取消出口节点" } else { "设为出口节点" },
                        false,
                        move || {
                            let value = if selected { String::new() } else { target.clone() };
                            let label = label.clone();
                            ui.request(
                                "/api/v1/tailscale/config",
                                json!({"exitNode": value}),
                                move |v| {
                                    ui.tail.set(v.clone());
                                    ui.message.set(if selected {
                                        format!("已取消出口节点 · {label}")
                                    } else {
                                        format!("已设为出口节点 · {label}")
                                    });
                                },
                            );
                        },
                    ));
                }
                device = device.child(actions);
                list = list.child(device);
            }
            if count == 0 {
                list.child(dashed_note("未找到设备"))
            } else {
                list
            }
        }))
}

fn connections(ui: Ui) -> View {
    view()
        .gap_4()
        .child(
            card()
                .child(section_header(
                    Icon::Globe,
                    Tone::Sky,
                    "连接概览与控制",
                    "每 6 秒刷新",
                    Some(view().child(dynamic(move || {
                        let status = ui.status.get();
                        if status.is_null() {
                            badge("读取中", Tone::Slate, false)
                        } else if status["coreState"] == "running" {
                            badge("运行中", Tone::Green, false)
                        } else {
                            badge("未运行", Tone::Slate, false)
                        }
                    }))),
                ))
                .child(dynamic(move || {
                    let status = ui.status.get();
                    let conns = ui.connections.get();
                    let up_speed = status["uploadSpeed"].as_u64().unwrap_or(0);
                    let down_speed = status["downloadSpeed"].as_u64().unwrap_or(0);
                    let up_total = conns["uploadTotal"]
                        .as_u64()
                        .or_else(|| status["uploadTotal"].as_u64())
                        .unwrap_or(0);
                    let down_total = conns["downloadTotal"]
                        .as_u64()
                        .or_else(|| status["downloadTotal"].as_u64())
                        .unwrap_or(0);
                    let active = conns["activeCount"]
                        .as_u64()
                        .or_else(|| status["activeConnections"].as_u64())
                        .unwrap_or(0);
                    let shards = conns["shards"]
                        .as_u64()
                        .or_else(|| status["shards"].as_u64())
                        .unwrap_or(0);
                    view()
                        .gap_2p5()
                        .rounded(px(12.))
                        .border(px(1.))
                        .border_color(|| theme().border.opacity(0.7))
                        .bg(|| token_color("surface").opacity(0.7))
                        .px_3()
                        .py_2p5()
                        .child(detail_row("活跃连接", active.to_string()))
                        .child(detail_row("分片", format!("{shards} 分片")))
                        .child(detail_row(
                            "实时速率",
                            format!(
                                "↑ {}/s · ↓ {}/s",
                                fmt_bytes(up_speed),
                                fmt_bytes(down_speed)
                            ),
                        ))
                        .child(detail_row(
                            "累计流量",
                            format!(
                                "↑ {} · ↓ {}",
                                fmt_bytes(up_total),
                                fmt_bytes(down_total)
                            ),
                        ))
                }))
                .child(field(
                    ui.conn_filter,
                    "按目标地址、出站或协议筛选连接",
                    false,
                ))
                .child(
                    row()
                        .child(button("刷新", false, move || ui.refresh_connections()))
                        .child(button("全部断开", false, move || {
                            ui.confirm_close_conns.set(true)
                        })),
                )
                .child(dynamic(move || {
                    if !ui.confirm_close_conns.get() {
                        return view();
                    }
                    view()
                        .gap_2()
                        .rounded(px(12.))
                        .border(px(1.))
                        .border_color(|| token_color("bad").opacity(0.35))
                        .bg(|| token_color("bad").opacity(0.08))
                        .px_3()
                        .py_2p5()
                        .child(
                            text("确认断开当前全部活跃连接？此操作会立即中断正在进行的连接。")
                                .text_size(px(12.))
                                .text_color(|| theme().foreground),
                        )
                        .child(
                            row()
                                .child(button("取消", false, move || {
                                    ui.confirm_close_conns.set(false)
                                }))
                                .child(button("确认断开全部", true, move || {
                                    ui.close_all_connections()
                                })),
                        )
                })),
        )
        .child(
            card()
                .child(section_header(
                    Icon::Activity,
                    Tone::Green,
                    "活跃连接列表",
                    "实时快照",
                    None,
                ))
                .child(dynamic(move || {
                    let status = ui.status.get();
                    if status["coreState"] != "running" {
                        return dashed_note("核心未运行，启动核心后可在此查看活跃连接。");
                    }
                    let data = ui.connections.get();
                    let all: Vec<Value> = data["connections"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default();
                    if all.is_empty() {
                        return dashed_note("当前没有活跃连接");
                    }
                    let filter = ui.conn_filter.get().trim().to_lowercase();
                    let filtered: Vec<Value> = all
                        .into_iter()
                        .filter(|conn| {
                            filter.is_empty()
                                || string(conn, "target").to_lowercase().contains(&filter)
                                || string(conn, "outbound").to_lowercase().contains(&filter)
                                || string(conn, "network").to_lowercase().contains(&filter)
                                || string(conn, "rule").to_lowercase().contains(&filter)
                                || string(conn, "source").to_lowercase().contains(&filter)
                        })
                        .collect();
                    if filtered.is_empty() {
                        return dashed_note("没有匹配的连接");
                    }
                    let mut list = view().gap_2();
                    for conn in filtered {
                        let id = conn["id"].as_u64().unwrap_or(0);
                        let shard = conn["shard"].as_u64().unwrap_or(0);
                        let network = string(&conn, "network").to_owned();
                        let source = string(&conn, "source").to_owned();
                        let target = string(&conn, "target").to_owned();
                        let outbound = string(&conn, "outbound").to_owned();
                        let rule = string(&conn, "rule").to_owned();
                        let upload = conn["upload"].as_u64().unwrap_or(0);
                        let download = conn["download"].as_u64().unwrap_or(0);
                        let net_badge = match network.to_lowercase().as_str() {
                            "tcp" => badge("TCP", Tone::Blue, false),
                            "udp" => badge("UDP", Tone::Violet, false),
                            _ if network.is_empty() => badge("未知", Tone::Slate, false),
                            _ => badge(network.to_uppercase(), Tone::Slate, false),
                        };
                        let out_label = if outbound.is_empty() {
                            "—".to_owned()
                        } else {
                            outbound
                        };
                        let rule_label = if rule.is_empty() {
                            "—".to_owned()
                        } else {
                            rule
                        };
                        let mut meta = format!("出站 {out_label} · 规则 {rule_label}");
                        if !source.is_empty() {
                            meta.push_str(&format!(" · 来源 {source}"));
                        }
                        list = list.child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .rounded(px(12.))
                                .border(px(1.))
                                .border_color(|| theme().border.opacity(0.7))
                                .bg(|| token_color("surface").opacity(0.7))
                                .px_3()
                                .py_2p5()
                                .child(
                                    view()
                                        .min_w(px(0.))
                                        .flex_1()
                                        .gap_1p5()
                                        .child(
                                            view()
                                                .flex_row()
                                                .items_center()
                                                .flex_wrap()
                                                .gap_2()
                                                .child(net_badge)
                                                .child(
                                                    text(if target.is_empty() {
                                                        "—".to_owned()
                                                    } else {
                                                        target
                                                    })
                                                    .text_size(px(13.))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(|| theme().foreground)
                                                    .truncate(),
                                                )
                                                .child(
                                                    text(format!("#{id} · 分片 {shard}"))
                                                        .text_size(px(11.))
                                                        .text_color(|| theme().muted_foreground),
                                                ),
                                        )
                                        .child(
                                            text(meta)
                                                .text_size(px(11.))
                                                .text_color(|| theme().muted_foreground)
                                                .truncate(),
                                        ),
                                )
                                .child(
                                    view()
                                        .flex_shrink_0()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            text(format!(
                                                "↑ {} · ↓ {}",
                                                fmt_bytes(upload),
                                                fmt_bytes(download)
                                            ))
                                            .text_size(px(11.))
                                            .text_color(|| theme().muted_foreground),
                                        )
                                        .child(button("断开", false, move || {
                                            ui.close_connection(id)
                                        })),
                                ),
                        );
                    }
                    list
                })),
        )
}

fn log_level_tone(level: &str) -> Tone {
    match level {
        "warn" => Tone::Amber,
        "error" => Tone::Red,
        _ => Tone::Blue,
    }
}

fn filtered_logs(logs: &Value, level: &str, query: &str) -> Vec<Value> {
    let needle = query.trim().to_lowercase();
    let mut entries: Vec<Value> = logs["entries"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| {
            (level == "all" || string(entry, "level") == level)
                && (needle.is_empty()
                    || string(entry, "message").to_lowercase().contains(&needle))
        })
        .collect();
    entries.reverse();
    entries.truncate(150);
    entries
}

fn logs(ui: Ui) -> View {
    view()
        .gap_4()
        .child(
            card()
                .child(dynamic(move || {
                    let paused = ui.logs_paused.get();
                    section_header(
                        Icon::Logs,
                        Tone::Amber,
                        "日志控制",
                        if paused { "已暂停拉取" } else { "每 6 秒刷新" },
                        None,
                    )
                }))
                .child(dynamic(move || {
                    let level = ui.logs_level.get();
                    let mut level_row = row();
                    for (id, label) in [
                        ("all", "全部"),
                        ("info", "Info"),
                        ("warn", "Warn"),
                        ("error", "Error"),
                    ] {
                        level_row = level_row.child(button(label, level == id, move || {
                            ui.logs_level.set(id.to_owned())
                        }));
                    }
                    level_row
                }))
                .child(field(ui.logs_query, "按关键字搜索日志", false))
                .child(
                    row()
                        .child(dynamic(move || {
                            let paused = ui.logs_paused.get();
                            button(
                                if paused { "恢复拉取" } else { "暂停拉取" },
                                false,
                                move || ui.logs_paused.update(|v| *v = !*v),
                            )
                        }))
                        .child(button("刷新", false, move || ui.refresh_logs()))
                        .child(button("复制全部", false, move || {
                            let entries = filtered_logs(
                                &ui.logs.get_untracked(),
                                &ui.logs_level.get_untracked(),
                                &ui.logs_query.get_untracked(),
                            );
                            let text = entries
                                .iter()
                                .map(|entry| {
                                    format!(
                                        "[{}] {}: {}",
                                        string(entry, "level").to_uppercase(),
                                        string(entry, "source"),
                                        string(entry, "message")
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join("\n");
                            if text.is_empty() {
                                ui.message.set("暂无可复制的日志".into());
                                return;
                            }
                            ui.owner.run(|| {
                                spawn(async move {
                                    ui.message.set(
                                        match set_clipboard_text(text).await {
                                            ClipboardWrite::Failed => "无法访问剪贴板",
                                            _ => "已复制日志",
                                        }
                                        .into(),
                                    );
                                });
                            });
                        }))
                        .child(button("清空日志", false, move || {
                            ui.request("/api/v1/logs/clear", json!({}), move |_| {
                                ui.logs.set(json!({"entries": [], "lastId": 0}));
                                ui.message.set("已清空日志".into());
                            });
                        })),
                ),
        )
        .child(dynamic(move || {
            let logs = ui.logs.get();
            let level = ui.logs_level.get();
            let query = ui.logs_query.get();
            let entries = filtered_logs(&logs, &level, &query);
            let c = card().child(section_header(
                Icon::Terminal,
                Tone::Sky,
                "实时日志",
                if entries.is_empty() {
                    String::new()
                } else {
                    format!("{} 条", entries.len())
                },
                None,
            ));
            if entries.is_empty() {
                return c.child(dashed_note(if logs.is_null() {
                    "正在读取日志…"
                } else {
                    "暂无匹配日志"
                }));
            }
            let mut list = view().gap_1p5();
            for entry in entries {
                let lv = string(&entry, "level").to_owned();
                let source = string(&entry, "source").to_owned();
                let message = string(&entry, "message").to_owned();
                list = list.child(
                    view()
                        .gap_1p5()
                        .rounded(px(10.))
                        .border(px(1.))
                        .border_color(|| theme().border.opacity(0.6))
                        .bg(|| token_color("surface").opacity(0.7))
                        .px_3()
                        .py_2()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(badge(lv.to_uppercase(), log_level_tone(&lv), false))
                                .child(
                                    text(source)
                                        .text_size(px(11.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(|| theme().muted_foreground),
                                ),
                        )
                        .child(
                            text(message)
                                .text_size(px(12.))
                                .text_color(|| theme().foreground),
                        ),
                );
            }
            c.child(list)
        }))
}

fn connectivity(ui: Ui) -> View {
    view()
        .gap_4()
        .child(dynamic(move || {
            let status = ui.status.get();
            if status["coreState"] == "running" {
                view()
            } else {
                warning_box("核心未运行：此时测试会返回「核心未运行」，请先在仪表盘启动核心。")
            }
        }))
        .child(
        card()
            .child(section_header(
                Icon::Activity,
                Tone::Green,
                "自定义 HTTPS 测试",
                "经当前代理请求",
                None,
            ))
            .child(field(ui.conn_custom_url, "https://example.com/", false))
            .child(
                row()
                    .child(button("测试此地址", true, move || {
                        let url = ui.conn_custom_url.get();
                        let url = url.trim().to_owned();
                        if url.is_empty() {
                            ui.message.set("请输入要测试的 HTTPS 地址".into());
                            return;
                        }
                        ui.probe_connectivity_one("custom".to_owned(), json!({"url": url}));
                    }))
                    .child(dynamic(move || {
                        let busy = ui.conn_busy.get();
                        button(
                            if busy { "测试中…" } else { "全部测试" },
                            false,
                            move || ui.probe_connectivity_all(),
                        )
                    })),
            )
            .child(dynamic(move || {
                let results = ui.conn_results.get();
                let result = &results["custom"];
                if !result.is_object() || string(result, "status").is_empty() {
                    return dashed_note("输入 HTTPS 地址后点击「测试此地址」查看连通性与耗时");
                }
                let status_text = string(result, "status").to_owned();
                let url = string(result, "url").to_owned();
                let url = if url.is_empty() {
                    ui.conn_custom_url.get_untracked()
                } else {
                    url
                };
                view()
                    .gap_2()
                    .rounded(px(12.))
                    .border(px(1.))
                    .border_color(|| theme().border.opacity(0.7))
                    .bg(|| token_color("surface").opacity(0.7))
                    .p_3()
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .flex_wrap()
                            .gap_2()
                            .child(badge(
                                conn_status_label(&status_text),
                                conn_status_tone(&status_text),
                                false,
                            ))
                            .child(
                                text(url)
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(|| theme().foreground)
                                    .truncate(),
                            ),
                    )
                    .child(detail_row("结果", conn_result_summary(result)))
            })),
    )
    .child(dynamic(move || {
        let targets = ui.conn_targets.get();
        let results = ui.conn_results.get();
        let list = targets["targets"].as_array().cloned().unwrap_or_default();
        let c = card().child(section_header(
            Icon::Globe,
            Tone::Sky,
            "常用服务连通性",
            if list.is_empty() {
                String::new()
            } else {
                format!("{} 个目标", list.len())
            },
            None,
        ));
        if list.is_empty() {
            return c.child(dashed_note("正在读取测试目标…"));
        }
        let mut rows = view().gap_2();
        for target in list {
            let id = string(&target, "id").to_owned();
            let name = string(&target, "name").to_owned();
            let url = string(&target, "url").to_owned();
            let result = &results[id.as_str()];
            let measured = result.is_object() && !string(result, "status").is_empty();
            let status_text = if measured {
                string(result, "status").to_owned()
            } else {
                String::new()
            };
            let detail = if measured {
                conn_result_summary(result)
            } else {
                url.clone()
            };
            let probe_id = id.clone();
            rows = rows.child(
                view()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .rounded(px(12.))
                    .border(px(1.))
                    .border_color(|| theme().border.opacity(0.7))
                    .bg(|| token_color("surface").opacity(0.7))
                    .px_3()
                    .py_2()
                    .child(
                        view()
                            .min_w(px(0.))
                            .flex_1()
                            .gap_0p5()
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .flex_wrap()
                                    .gap_2()
                                    .child(
                                        text(if name.is_empty() { id.clone() } else { name })
                                            .text_size(px(12.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(|| theme().foreground)
                                            .truncate(),
                                    )
                                    .child(badge(
                                        if measured {
                                            conn_status_label(&status_text)
                                        } else {
                                            "待测"
                                        },
                                        if measured {
                                            conn_status_tone(&status_text)
                                        } else {
                                            Tone::Slate
                                        },
                                        false,
                                    )),
                            )
                            .child(
                                text(if detail.is_empty() { url } else { detail })
                                    .text_size(px(11.))
                                    .text_color(|| theme().muted_foreground)
                                    .truncate(),
                            ),
                    )
                    .child(button("测试", false, move || {
                        ui.probe_connectivity_one(
                            probe_id.clone(),
                            json!({"id": probe_id}),
                        );
                    })),
            );
        }
        c.child(rows)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_preserve_legacy_target_and_array_order() {
        let local = json!({"port":1055,"rules":["192.0.2.0/24"]});
        let node = json!({"node":"节点 A","rules":["example.org","example.net"]});
        assert_eq!(
            route_list(&json!({"exitRoute":local})),
            Some(vec![local.clone()])
        );
        assert_eq!(
            route_list(&json!({"exitRoute":[node,local]})),
            Some(vec![node, local])
        );
        assert_eq!(route_list(&json!({"exitRoute":null})), Some(vec![]));
        assert_eq!(route_list(&Value::Null), None);
    }

    #[test]
    fn route_form_only_sends_selected_target() {
        assert_eq!(
            route_entry(" 节点 A ", None, "example.org，\n example.net,").unwrap(),
            json!({"node":"节点 A","rules":["example.org","example.net"]})
        );
        assert_eq!(
            route_entry("节点 A", Some("1055"), "192.0.2.0/24").unwrap(),
            json!({"port":1055,"rules":["192.0.2.0/24"]})
        );
        for port in ["", "1023", "65536"] {
            assert!(route_entry("节点 A", Some(port), "example.org").is_err());
        }
        assert!(route_entry(" ", None, "example.org").is_err());
        assert!(route_entry("节点 A", None, "，,\n").is_err());
    }

    #[test]
    fn settings_params_validates_ports_levels_and_timeout() {
        assert_eq!(
            settings_params(
                " 7890 ",
                "9090",
                "Info",
                "https://www.gstatic.com/generate_204",
                "5000"
            )
            .unwrap(),
            json!({
                "mixedPort": 7890,
                "apiPort": 9090,
                "logLevel": "info",
                "delayTestUrl": "https://www.gstatic.com/generate_204",
                "delayTestTimeout": 5000,
            })
        );
        // An empty delay URL falls back to the default test URL.
        assert_eq!(
            settings_params("7890", "9090", "info", "  ", "5000")
                .unwrap()["delayTestUrl"],
            json!(state::DEFAULT_DELAY_URL)
        );
        for (mixed, api, level, url, timeout) in [
            ("0", "9090", "info", "https://example.com", "5000"),
            ("65536", "9090", "info", "https://example.com", "5000"),
            ("7890", "7890", "info", "https://example.com", "5000"),
            ("7890", "abc", "info", "https://example.com", "5000"),
            ("7890", "9090", "trace", "https://example.com", "5000"),
            ("7890", "9090", "info", "ftp://example.com", "5000"),
            ("7890", "9090", "info", "https://example.com", "499"),
            ("7890", "9090", "info", "https://example.com", "30001"),
            ("7890", "9090", "info", "https://example.com", "x"),
        ] {
            assert!(
                settings_params(mixed, api, level, url, timeout).is_err(),
                "{mixed}/{api}/{level}/{url}/{timeout} should be rejected"
            );
        }
    }
}
