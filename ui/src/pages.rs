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
    mobile::screen(ui, tab)
}

mod mobile;

fn dashboard(ui: Ui) -> View {
    let status = ui.status.get();
    let profiles = ui.profiles.get();
    let tail = ui.tail.get();
    let wide = window().width >= px(1080.);
    let span = |a: u16, b: u16| if wide { a } else { b };
    view()
        .grid()
        .grid_cols(12u16)
        .gap(px(14.))
        .child(active_strip(ui, &status, span(8, 12)))
        .child(sub_card(ui, &status, &profiles, span(4, 12)))
        .child(traffic_card(ui, &status, span(8, 12)))
        .child(status_row_card(ui, &status).col_span(span(4, 12)))
        .child(quick_nodes_card(ui, &status, span(6, 12)))
        .child(tailscale_card(ui, &tail, span(6, 12)))
}

fn dashboard_header(title: &str, subtitle: impl Into<String>, actions: View) -> View {
    let subtitle = subtitle.into();
    let mut heading = view().flex_row().items_center().gap_2().flex_1().min_w(px(0.))
        .child(headline(title).text_size(px(13.)).truncate());
    if !subtitle.is_empty() {
        heading = heading.child(note(subtitle).text_size(px(11.)).truncate());
    }
    view().flex_row().items_center().gap_2().child(heading).child(actions)
}

fn dashboard_link(label: &str, click: impl Fn() + 'static) -> View {
    view().px_1().py(px(2.)).hover(|s| s.opacity(0.8)).active(|s| s.opacity(0.6))
        .on_press(click).child(note(label).font_weight(FontWeight::MEDIUM))
}

fn active_strip(ui: Ui, status: &Value, span: u16) -> View {
    let state = string(status, "coreState");
    let running = state == "running";
    let name = string(status, "selectedNode");
    let read_error = string(status, "readError");
    let last_error = string(status, "lastError");
    let settings = &status["settings"];
    let (state_label, state_tone) = match state {
        _ if !read_error.is_empty() => ("读取失败", Tone::Red),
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
    let data = ui.nodes.get();
    let protocol = data["nodes"].as_array().into_iter().flatten()
        .find(|n| !name.is_empty() && string(n, "name") == name)
        .map(|n| string(n, "protocol")).unwrap_or_default();
    let delays = ui.node_delays.get();
    let current = ui.node_delay.get();
    let mut meta = row().gap(px(14.)).child(note(port));
    if running && started > 0 {
        meta = meta.child(note(format!("已运行 {uptime}")));
    }
    if let Some(delay) = node_delay_badge(&delays, name).or_else(|| delay_badge(&current, name)) {
        meta = meta.child(delay);
    } else if !name.is_empty() {
        meta = meta.child(note("延迟 —"));
    }
    if !protocol.is_empty() {
        meta = meta.child(note(protocol.to_owned()));
    }
    let action_btn = if status.is_null() || !read_error.is_empty() {
        button("刷新状态", true, move || ui.refresh())
    } else if running {
        button("断开", true, move || ui.toggle_core()).bg(|| tone_bg(Tone::Red))
    } else if matches!(state, "stopped" | "error") {
        button("连接", true, move || ui.toggle_core())
    } else {
        button("刷新状态", false, move || ui.refresh())
    };
    let hero_left = view()
        .flex_1()
        .min_w(px(0.))
        .gap(px(10.))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_1p5()
                .child(view().size(px(7.)).rounded(px(999.)).bg(move || {
                    tone_bg(state_tone)
                }))
                .child(
                    text(state_label)
                        .text_size(px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(move || tone_bg(state_tone)),
                ),
        )
        .child(
            text(if name.is_empty() {
                "未选择节点".to_owned()
            } else {
                name.to_owned()
            })
            .text_size(px(24.))
            .font_weight(FontWeight::BOLD)
            .text_color(|| theme().foreground)
            .truncate(),
        )
        .child(meta);
    let hero_actions = view()
        .flex_row()
        .flex_shrink_0()
        .items_center()
        .gap(px(10.))
        .child(button("切换节点", false, move || ui.navigate(1)))
        .child(action_btn);
    let mut card_view = card().col_span(span).min_h(px(168.)).px(px(24.)).py(px(20.)).justify_center();
    if window().width >= px(860.) {
        card_view = card_view.child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_4()
                .child(hero_left)
                .child(hero_actions),
        );
    } else {
        card_view = card_view
            .child(hero_left)
            .child(mode_switch_row(ui, &mode_key))
            .child(hero_actions);
    }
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
    let is_ts_profile = profile.is_some_and(|p| p["format"] == "Tailscale");
    let name = if tailscale_only || is_ts_profile {
        if status["tailscaleExitNode"] == true {
            "仅 Tailscale · 出口节点".to_owned()
        } else {
            "仅 Tailscale · 直连".to_owned()
        }
    } else {
        profile
            .and_then(|p| p["name"].as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(if active_id.is_empty() {
                "未选择订阅"
            } else {
                "配置摘要不可用"
            })
            .to_owned()
    };
    let mut c = card().col_span(span).p(px(19.)).min_h(px(168.))
        .child(dashboard_header("当前订阅", "", dashboard_link("管理", move || ui.navigate(2))))
        .child(headline(name).text_size(px(15.)).truncate());
    if is_ts_profile {
        c = c
            .child(note("使用内置 Tailscale 规则分流与 Exit Node；切回其他订阅时自动停用小核。"))
            .child(row().justify_between()
                .child(badge("内置小核", Tone::Blue, false))
                .child(button("配置 Exit Node →", false, move || ui.navigate(3))));
    } else if let Some(p) = profile {
        c = c.child(profile_usage(p));
        let mut footer = row().justify_between();
        if let Some((label, tone)) = expire_status(p["expire"].as_u64().unwrap_or_default()) {
            footer = footer.child(badge(label, tone, false));
        } else {
            footer = footer.child(note(if p["hasUrl"] == true { "可手动更新" } else { "本地配置" }));
        }
        c = c.child(footer.child(badge(format, Tone::Blue, false)));
    } else if !profiles.is_null() && profiles.get("profiles").is_none() {
        c = c.child(dashed_note("当前核心未返回配置列表。"));
    } else if !tailscale_only {
        c = c.child(note("导入并启用订阅后可查看用量。"));
    }
    if !tailscale_only && !is_ts_profile {
        c = c.child(button("仅 Tailscale 模式", false, move || {
            ui.request(
                "/api/v1/profiles/tailscale",
                json!({"activate": true}),
                move |_| {
                    ui.message.set("已切到仅 Tailscale 模式".into());
                },
            );
        }));
    }
    c
}

fn profile_usage(p: &Value) -> View {
    let used = p["used"].as_u64();
    let total = p["total"].as_u64().filter(|v| *v > 0);
    let mut usage = view().gap_1p5().child(row().justify_between()
        .child(note(used.map(|v| format!("{} 已用", fmt_bytes(v)))
            .unwrap_or_else(|| "用量未提供".into())))
        .child(note(total.map(|v| format!("共 {}", fmt_bytes(v)))
            .unwrap_or_else(|| "无配额信息".into()))));
    if let (Some(used), Some(total)) = (used, total) {
        let ratio = (used as f32 / total as f32).min(1.);
        usage = usage.child(view().h(px(6.)).w_full().rounded(px(6.)).bg(|| theme().muted)
            .child(view().h(px(6.)).w(relative(ratio)).rounded(px(6.))
                .bg(move || if ratio >= 0.9 { tone_bg(Tone::Amber) } else { theme().primary })));
    }
    usage
}

fn traffic_card(ui: Ui, status: &Value, span: u16) -> View {
    let history = ui.traffic_history.get();
    let running = status["coreState"] == "running" && string(status, "readError").is_empty();
    let valid = running && status["downloadSpeed"].is_u64() && status["uploadSpeed"].is_u64();
    let recent = &history[history.len().saturating_sub(24)..];
    // Inactive polls also produce (0, 0); keep idle samples only after traffic starts.
    let first = recent.iter().position(|&sample| sample != (0, 0)).unwrap_or(recent.len());
    let samples = if valid { &recent[first..] } else { &[] };
    let peak = samples.iter().map(|&(up, down)| up.max(down)).max().unwrap_or(1);
    let mut chart = String::from(r#"<svg xmlns="http://www.w3.org/2000/svg" width="552" height="112" viewBox="0 0 552 112" preserveAspectRatio="none">"#);
    chart.push_str(r##"<path d="M0 27H552 M0 65H552" fill="none" stroke="#94a3b8" stroke-opacity="0.22" stroke-dasharray="3 4"/><path d="M0 103H552" stroke="#94a3b8" stroke-opacity="0.2"/>"##);
    let mut legend = row();
    let mut metrics = row().gap(px(10.));
    for (down, label, token, speed, total) in [
        (true, "下行", "down", "downloadSpeed", "downloadTotal"),
        (false, "上行", "up", "uploadSpeed", "uploadTotal"),
    ] {
        let color = match (down, dark()) {
            (true, false) => "#2563eb",
            (true, true) => "#4f8cff",
            (false, false) => "#64748b",
            (false, true) => "#94a3b8",
        };
        legend = legend.child(view().size(px(7.)).rounded(px(4.)).bg(move || token_color(token)))
            .child(note(label));
        let speed = status[speed].as_u64().filter(|_| running).map(fmt_bytes);
        let mut rate = view().flex_row().items_baseline().gap_1p5();
        if let Some((number, unit)) = speed.as_deref().and_then(|s| s.split_once(' ')) {
            rate = rate.child(headline(number).text_size(px(24.)))
                .child(note(format!("{unit}/s")));
        } else {
            rate = rate.child(headline("—").text_size(px(24.)));
        }
        let total = status[total].as_u64().map(fmt_bytes).unwrap_or_else(|| "—".into());
        metrics = metrics.child(view().min_w(px(112.)).gap(px(2.))
            .child(note(format!("{label}速率")))
            .child(rate)
            .child(note(format!("累计 {total}")).text_size(px(11.))));
        // Right-align partial histories. Horizontal Bézier tangents avoid overshooting samples.
        let mut path = String::new();
        let mut previous = 0.;
        for (i, &(up, dn)) in samples.iter().enumerate() {
            let x = (24 - samples.len() + i) * 24;
            let rate = if down { dn } else { up };
            let y = 103. - 84. * rate as f64 / peak as f64;
            if i == 0 {
                path.push_str(&format!("M{x} {y:.2}"));
            } else {
                let mid = x - 12;
                path.push_str(&format!(" C{mid} {previous:.2} {mid} {y:.2} {x} {y:.2}"));
            }
            previous = y;
        }
        if samples.len() >= 2 {
            if down {
                let start = (24 - samples.len()) * 24;
                chart.push_str(&format!(r#"<defs><linearGradient id="download" gradientUnits="userSpaceOnUse" x1="0" y1="19" x2="0" y2="103"><stop stop-color="{color}" stop-opacity="0.22"/><stop offset="1" stop-color="{color}" stop-opacity="0"/></linearGradient></defs><path d="{path} V103 H{start} Z" fill="url(#download)"/><path d="{path}" fill="none" stroke="{color}" stroke-width="2"/>"#));
            } else {
                chart.push_str(&format!(r#"<path d="{path}" fill="none" stroke="{color}" stroke-width="1.5" stroke-dasharray="4 3"/>"#));
            }
        }
    }
    chart.push_str("</svg>");
    let subtitle = if samples.is_empty() { String::new() } else { format!("最近 {} 组采样", samples.len()) };
    card().col_span(span).p(px(19.)).min_h(px(270.))
        .child(dashboard_header("实时流量", subtitle, legend))
        .child(metrics)
        .child(svg(nsh_core::element::ImageSrc::svg_markup(&chart)).w_full().h(px(112.)))
}

fn status_row_card(ui: Ui, status: &Value) -> View {
    let expanded = ui.status_open.get();
    let version = string(status, "version");
    let engine = match string(status, "engine") {
        "rill" => "Rill (Rust)",
        "" => "—",
        other => other,
    };
    let dns = match status["fakeIp"].as_bool().or_else(|| status["settings"]["fakeIp"].as_bool()) {
        Some(true) => match string(&status["settings"]["dns"], "fakeIpRange") {
            "" => "FakeIP".to_owned(),
            range => format!("FakeIP · {range}"),
        },
        Some(false) => "非 FakeIP".into(),
        None => "—".into(),
    };
    let tail = ui.tail.get();
    let online = match string(&tail, "backendState") {
        _ if tail["readError"].is_string() => "不可用".into(),
        _ if tail["enabled"] == false => "已关闭".into(),
        "Running" => tail["devices"].as_array().or_else(|| tail["peers"].as_array()).map(|peers| {
            format!("{} 台在线", peers.iter().filter(|p| p["online"] == true).count())
        }).unwrap_or_else(|| "运行中".into()),
        "" => "—".into(),
        other => other.to_owned(),
    };
    let count = |key: &str| status[key].as_u64().map(|v| v.to_string()).unwrap_or_else(|| "—".into());
    fn network_row(label: &str, value: impl Into<String>) -> View {
        detail_row(label, value).min_h(px(34.)).border_b(px(1.))
            .border_b_color(|| theme().border.opacity(0.7))
    }
    let connections = status["activeConnections"].as_u64().map(|v| format!("{v} 条"))
        .unwrap_or_else(|| "—".into());
    let mut c = card().p(px(19.)).min_h(px(270.)).gap(px(0.))
        .child(dashboard_header("内核与网络", "", row()
            .child(note(if version.is_empty() { "—".into() } else { format!("v{version}") }))
            .child(icon(if expanded { Icon::ChevronDown } else { Icon::ChevronRight }, 14., || theme().muted_foreground))).pb_2()
            .on_press(move || ui.status_open.update(|v| *v = !*v)))
        .child(network_row("内核引擎", engine))
        .child(network_row("活动连接", connections).on_press(move || ui.navigate(5)))
        .child(network_row("DNS 模式", dns))
        .child(network_row("Tailnet", online).on_press(move || ui.navigate(3)))
        .child(network_row("内存占用", status["memoryBytes"].as_u64().map(fmt_bytes).unwrap_or_else(|| "—".into()))
            .border_b(px(if expanded { 1. } else { 0. })));
    if expanded {
        c = c.child(network_row("任务 / 分片 / PID", format!("{} / {} / {}",
            count("activeInboundTasks"), count("shards"), count("workerPid"))))
            .child(network_row("守护重启", count("restartCount")))
            .child(network_row("混合端口", status["settings"]["mixedPort"].as_u64()
                .map(|v| format!("127.0.0.1:{v}")).unwrap_or_else(|| "—".into())))
            .child(detail_row("运行时长", fmt_uptime(status["coreState"] == "running",
                status["startedAt"].as_u64().unwrap_or_default())).min_h(px(34.)));
    }
    c
}

fn tailscale_card(ui: Ui, t: &Value, span: u16) -> View {
    let enabled = t["enabled"] == true;
    let available = t["available"] == true;
    let running = enabled && t["backendState"] == "Running";
    let auth_url = string(t, "authUrl").to_owned();
    let needs_login = enabled
        && !running
        && (t["backendState"] == "NeedsLogin" || !auth_url.is_empty());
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
    let mut c = card().col_span(span).p(px(19.)).child(dashboard_header(
        "Tailscale 设备", string(t, "tailnet"),
        row().child(badge(label, tone, false))
            .child(dashboard_link("管理", move || ui.navigate(3))),
    ));
    if t.is_null() {
        c = c.child(note("正在读取内置 Tailscale 小核状态…"));
    } else if let Some(e) = t["readError"].as_str().or_else(|| t["error"].as_str()) {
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
        let mut peers: Vec<_> = t["devices"].as_array().or_else(|| t["peers"].as_array())
            .into_iter().flatten().collect();
        peers.sort_by_key(|p| (p["self"] != true, p["online"] != true));
        if peers.is_empty() {
            c = c.child(dashed_note("暂无设备。"));
        }
        for peer in peers.into_iter().take(4) {
            let name = string(peer, "name");
            let ip = match string(peer, "ip") {
                "" => string(peer, "ipv6"),
                ip => ip,
            }.to_owned();
            let os = string(peer, "os");
            let info = [ip.as_str(), os].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ");
            let online = peer["online"] == true;
            let (tag, tone) = if peer["self"] == true {
                ("本机", Tone::Blue)
            } else if !online {
                ("离线", Tone::Slate)
            } else if peer["exitNode"] == true || peer["exitNodeOption"] == true {
                ("Exit", Tone::Sky)
            } else if !string(peer, "curAddr").is_empty() {
                ("直连", Tone::Green)
            } else {
                ("在线", Tone::Green)
            };
            let mut device = view().flex_row().items_center().gap_3().py_1()
                .child(view().size(px(7.)).rounded(px(4.)).bg(move || {
                    tone_bg(if online { Tone::Green } else { Tone::Slate })
                }))
                .child(view().flex_1().min_w(px(0.)).gap_1()
                    .child(headline(if name.is_empty() { "未命名设备" } else { name }).text_size(px(13.)).truncate())
                    .child(note(info).truncate()))
                .child(badge(tag, tone, false));
            if !ip.is_empty() {
                device = device.active(|s| s.opacity(0.7)).on_press(move || ui.copy(ip.clone()));
            }
            c = c.child(device);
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
        let ms = delay["delayMs"].as_u64()?;
        let tone = if ms < 100 {
            Tone::Green
        } else if ms < 400 {
            Tone::Amber
        } else {
            Tone::Red
        };
        Some(badge(format!("{ms} ms"), tone, false))
    } else {
        let error = string(delay, "error").to_lowercase();
        let timeout = error.contains("timeout") || error.contains("timed out") || error.contains("超时");
        Some(badge(if timeout { "超时" } else { "测速失败" }, Tone::Red, false))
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
    let mut nodes: Vec<Value> = data["nodes"].as_array().cloned().unwrap_or_default();
    let selected = {
        let from_status = string(status, "selectedNode");
        if from_status.is_empty() {
            string(&data, "selectedNode").to_owned()
        } else {
            from_status.to_owned()
        }
    };
    nodes.sort_by_key(|n| string(n, "name") != selected);
    let delay_busy = ui.node_delays_busy.get() || ui.node_delay_busy.get();
    let delay = ui.node_delay.get();
    let delays = ui.node_delays.get();
    let mut c = card().col_span(span).p(px(19.)).child(dashboard_header(
        "常用节点", "",
        row().child(dashboard_link(if delay_busy { "测速中…" } else { "测速" },
            move || ui.test_all_node_delays()))
            .child(dashboard_link("全部节点 →", move || ui.navigate(1))),
    ));
    if nodes.is_empty() {
        c = c.child(dashed_note("暂无节点，请先导入订阅并在节点页选择节点。"));
    } else {
        let mut list = view().gap_2();
        for node in nodes.iter().take(4) {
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
                if node_delay_result(&delays, &name).is_none() {
                    actions = actions.child(note("未测速"));
                }
                item = item
                    .active(|s| s.opacity(0.7))
                    .on_press(move || ui.select_node(target.clone()))
                    .child(actions);
            }
            list = list.child(item);
        }
        c = c.child(list);
    }
    c
}

fn nodes(ui: Ui) -> View {
    let filter = signal(0u8);
    let filters_open = signal(false);
    let expanded = signal(String::new());
    view().gap_3()
        .child(dynamic(move || preview_card(ui)))
        .child(dynamic(move || {
            let active = filter.get();
            let open = filters_open.get();
            let filtered = active != 0 || (!open && !ui.node_query.get().trim().is_empty());
            let busy = ui.node_delays_busy.get();
            let sort = ui.node_sort_mode.get();
            let tabs = segment_bar()
                .child(segment("代理节点", !open && !filtered, move || {
                    filter.set(0);
                    ui.node_query.set(String::new());
                    filters_open.set(false);
                }))
                .child(segment(if open { "收起筛选" } else if filtered { "已筛选" } else { "搜索筛选" },
                    open || filtered, move || filters_open.set(!open)))
                .child(segment("Tailscale", false, move || ui.navigate(3)));
            let toolbar = row().justify_between().child(tabs).child(row()
                .child(button(if sort == 2 { "延迟 ↑" } else { "按延迟排序" }, false,
                    move || ui.node_sort_mode.set(if sort == 2 { 0 } else { 2 })))
                .child(button(if busy { "测速中…" } else { "全部测速" }, true,
                    move || ui.test_all_node_delays())));
            if !open {
                return toolbar;
            }
            let mut groups = segment_bar();
            for (id, label) in [(0, "全部"), (1, "测速成功"), (2, "测速失败"), (3, "未测速")] {
                groups = groups.child(segment(label, active == id, move || filter.set(id)));
            }
            view().gap_2().child(toolbar)
                .child(row()
                    .child(view().flex_1().min_w(px(160.)).child(field(ui.node_query, "搜索节点名称、协议或标签", false)))
                    .child(button("清除", false, move || { ui.node_query.set(String::new()); filter.set(0); }))
                    .child(button("刷新", false, move || ui.refresh()))
                    .child(button("导入订阅", false, move || ui.navigate(2))))
                .child(row().justify_between().child(groups)
                    .child(button("按名称排序", sort == 1, move || ui.node_sort_mode.set(if sort == 1 { 0 } else { 1 }))))
        }))
        .child(dynamic(move || configured_nodes_card(ui, filter.get(), expanded)))
}

fn segment_bar() -> View {
    view().flex_row().flex_wrap().items_center().p(px(3.)).rounded(px(8.))
        .bg(|| token_color("surface"))
}

fn segment(label: &'static str, selected: bool, click: impl Fn() + 'static) -> View {
    let tab = view().px_2p5().py_1().rounded(px(6.))
        .active(|s| s.opacity(0.65)).on_press(click);
    let tab = if selected { tab.bg(|| theme().card).shadow_xs() } else { tab };
    tab.child(text(label).text_size(px(12.)).font_weight(FontWeight::MEDIUM)
        .text_color(move || if selected { theme().foreground } else { theme().muted_foreground }))
}

fn missing_list(status: &Value, list: &str) -> View {
    dashed_note(if status.get("readError").is_some() || status.is_null() {
        format!("未连接到 Lumi 服务，暂时无法获取{list}。请检查服务后刷新。")
    } else {
        format!("当前服务未返回{list}，请刷新重试。")
    })
}

fn configured_nodes_card(ui: Ui, filter: u8, expanded: Signal<String>) -> View {
    let data = ui.nodes.get();
    let Some(nodes) = data["nodes"].as_array() else {
        return missing_list(&ui.status.get(), "节点列表");
    };
    let selected = string(&data, "selectedNode");
    let backup = string(&data, "backupNode");
    let q = ui.node_query.get().trim().to_lowercase();
    let sort_mode = ui.node_sort_mode.get();
    let delays = ui.node_delays.get();
    let mut rows: Vec<_> = nodes.iter().filter(|n| {
        let result = node_delay_result(&delays, string(n, "name"));
        let group = match result {
            Some(d) if d["ok"] == true => 1,
            Some(_) => 2,
            None => 3,
        };
        (filter == 0 || group == filter) && (q.is_empty()
            || string(n, "name").to_lowercase().contains(&q)
            || string(n, "protocol").to_lowercase().contains(&q)
            || ["udp", "tls", "ws"].iter().any(|&tag| n[tag] == true && tag.contains(&q)))
    }).collect();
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
    if nodes.is_empty() {
        return dashed_note("当前配置没有可用节点，请先导入订阅。");
    }
    if rows.is_empty() {
        return dashed_note("没有匹配的节点");
    }
    let cols = if window().width >= px(1190.) { 3u16 } else if window().width >= px(870.) { 2 } else { 1 };
    let mut list = view().grid().grid_cols(cols).gap(px(10.));
    let open = expanded.get();
    for node in &rows {
        let name = string(node, "name").to_owned();
        let is_current = !name.is_empty() && name == selected;
        let is_backup = data["autoSwitch"] == true && !backup.is_empty() && name == backup;
        let delay = node_delay_result(&delays, &name);
        let mut tags = vec![string(node, "protocol")];
        for (key, label) in [("udp", "UDP"), ("tls", "TLS"), ("ws", "WS")] {
            if node[key] == true {
                tags.push(label);
            }
        }
        if is_backup {
            tags.push("备用");
        }
        let shown = !name.is_empty() && open == name;
        let hint = match (is_current, shown) {
            (true, true) => "已选中 · 收起",
            (true, false) => "已选中 ▾",
            (_, true) => "收起",
            _ if name.is_empty() => "不可选",
            _ => "选择 / 测速 ▾",
        };
        let target = name.clone();
        let header = view().gap_1().active(|s| s.opacity(0.7))
            .on_press(move || expanded.set(if shown { String::new() } else { target.clone() }))
            .child(view().flex_row().items_center().gap_2()
                .child(view().flex_1().min_w(px(0.)).child(headline(if name.is_empty() {
                    "未命名节点".to_owned()
                } else { name.clone() }).text_size(px(13.)).truncate()))
                .child(delay.and_then(delay_result_badge).unwrap_or_else(|| view().child(note("未测速")))))
            .child(view().flex_row().items_center().gap_2()
                .child(view().flex_1().min_w(px(0.)).child(note(tags.join(" · ")).truncate()))
                .child(note(hint).text_size(px(11.))));
        let item = card().min_w(px(0.)).gap_2().p_3()
            .border_color(move || if is_current { theme().primary } else { theme().border })
            .bg(move || if is_current { theme().accent } else { theme().card })
            .child(header);
        if !shown {
            list = list.child(item);
            continue;
        }
        let mut actions = row();
        if !is_current {
            let target = name.clone();
            actions = actions.child(button("切换", true, move || ui.select_node(target.clone())));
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
        if is_current {
            actions = actions.child(button(if ui.node_delay_busy.get() { "测速中…" } else { "测速" }, false,
                move || ui.test_current_node_delay()));
        } else {
            actions = actions.child(button("测速", false, move || ui.test_node_delay(name.clone())));
        }
        list = list.child(item.child(actions));
    }
    if filter != 0 || !q.is_empty() {
        view().gap_2().child(note(format!("{} / {} 个节点", rows.len(), nodes.len()))).child(list)
    } else {
        list
    }
}

fn preview_card(ui: Ui) -> View {
    let data = ui.preview.get();
    let Some(names) = data["names"].as_array() else {
        return view();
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
                            let mut body = json!({"payload": preview["payload"], "name": name, "sourceStats": preview["sourceStats"]});
                            if let Some(label) = preview["profileName"].as_str().filter(|s| !s.is_empty()) {
                                body["profileName"] = json!(label);
                            }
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

use state::ProfileLayer;
pub(crate) fn injection_choice(p: &Value) -> Option<bool> {
    p["injectTailscale"].as_bool().filter(|enabled| {
        *enabled || p["injectTailscaleOverride"] == true
    })
}

fn injection_label(p: &Value) -> &'static str {
    match injection_choice(p) {
        None => "跟随全局",
        Some(true) => "开启 · 需全局启用",
        Some(false) => "关闭 · 出口节点优先",
    }
}

mod profile_dialogs;
use profile_dialogs::profile_layer;
pub(crate) use profile_dialogs::valid_profile_id;

fn source_counts(p: &Value) -> String {
    let stats = &p["sourceStats"];
    match (stats["groups"].as_u64(), stats["ruleSets"].as_u64(), stats["rules"].as_u64()) {
        (Some(g), Some(s), Some(r)) => format!("{g} 个策略组 · {s} 个规则集 · {r} 条规则"),
        _ => "未记录源统计".into(),
    }
}
fn subscription(ui: Ui) -> View {
    let mode = signal(0u8);
    view()
        .gap_4()
        .child(dynamic(move || {
            let current = mode.get();
            let mut tabs = segment_bar();
            for (id, label) in [(0, "订阅链接"), (1, "粘贴内容"), (2, "本地文件")] {
                tabs = tabs.child(segment(label, current == id, move || {
                    if id == 1 {
                        ui.show_profile_layer(ProfileLayer::Paste)
                    } else {
                        mode.set(id)
                    }
                }));
            }
            let mut import = card().child(
                row()
                    .justify_between()
                    .child(headline("导入订阅或配置").text_size(px(14.)))
                    .child(tabs),
            );
            if current == 2 {
                return import.child(
                    row()
                        .child(note("YAML、JSON、TXT 或 CONF · 最大 2 MiB"))
                        .child(button("选择本地文件", true, move || {
                            desktop_shell::pick_and_import_profile(ui)
                        })),
                );
            }
            let input = field(ui.draft, "输入订阅链接 · 支持 Clash YAML / sing-box JSON", false);
            let actions = row()
                .child(button("打开编辑器", false, move || {
                    ui.show_profile_layer(ProfileLayer::Paste)
                }))
                .child(button("导入并预览", true, move || {
                    preview_subscription(ui, false)
                }));
            if window().width < px(900.) {
                import = import.child(input).child(actions);
            } else {
                import = import.child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(view().flex_1().min_w(px(0.)).child(input))
                        .child(actions),
                );
            }
            import
        }))
        .child(dynamic(move || profiles_card(ui, mode)))
        .child(dynamic(move || profile_layer(ui)))
}

fn preview_subscription(ui: Ui, paste: bool) {
    let epoch = ui.profile_epoch.get_untracked();
    let raw = if paste {
        ui.edit_profile_raw.get()
    } else {
        ui.draft.get()
    };
    let name = if paste {
        ui.edit_profile_name.get().trim().to_owned()
    } else {
        String::new()
    };
    if name.len() > 128 || name.chars().any(char::is_control) {
        ui.message.set("名称不能超过 128 字节或含控制字符".into());
        return;
    }
    if raw.trim().is_empty() {
        ui.message.set("请先输入订阅内容".into());
        return;
    }
    ui.request(
        "/api/v1/subscription/preview",
        json!({"input":raw.trim()}),
        move |mut data| {
            if epoch != ui.profile_epoch.get_untracked() {
                return;
            }
            if data["names"].as_array().is_none_or(Vec::is_empty)
                || string(&data, "payload").is_empty()
            {
                ui.message.set("没有可用节点，请检查订阅".into());
                return;
            }
            if paste {
                if ui.edit_profile_raw.get() != raw || ui.edit_profile_name.get().trim() != name {
                    ui.message.set("内容已变更，请重新预览".into());
                    return;
                }
                ui.close_profile_layer();
            } else if ui.draft.get() == raw {
                ui.draft.set(String::new());
            }
            ui.limit.set(30);
            ui.query.set(String::new());
            data["profileName"] = json!(name);
            ui.preview.set(data);
            if ui.tab.get() == 2 {
                ui.navigate(1);
            }
        },
    );
}

fn profiles_card(ui: Ui, mode: Signal<u8>) -> View {
    let profiles = ui.profiles.get();
    let status = ui.status.get();
    let active = status["activeProfileId"]
        .as_str()
        .or_else(|| profiles["activeProfileId"].as_str())
        .unwrap_or_default();
    let Some(items) = profiles["profiles"].as_array() else {
        return card().child(missing_list(&status, "订阅列表"));
    };
    let has_ts_profile = items.iter().any(|p| p["format"] == "Tailscale");
    let mut header_actions = row().gap_1p5();
    if !has_ts_profile {
        header_actions = header_actions.child(button("+ Tailscale", false, move || {
            ui.request(
                "/api/v1/profiles/tailscale",
                json!({"activate": true}),
                move |_| {
                    ui.message.set("已添加并切到 Tailscale 模式".into());
                },
            );
        }));
    }
    header_actions = header_actions.child(button("+ 新增", false, move || {
        mode.set(0);
        ui.message.set("请在上方导入订阅或配置".into());
    }));
    let mut left = card().gap_2().child(row().justify_between()
        .child(headline(format!("全部订阅  {}", items.len())).text_size(px(14.)))
        .child(header_actions));
    if items.is_empty() {
        return left.child(dashed_note("还没有配置。导入并预览后选择节点连接，或点击「+ Tailscale」直接使用内置 Tailscale 规则分流。"));
    }
    let target = ui.selected_profile_id.get();
    let detail = items
        .iter()
        .find(|p| string(p, "id") == target)
        .or_else(|| items.iter().find(|p| string(p, "id") == active))
        .unwrap_or(&items[0]);
    for p in items {
        let id = string(p, "id").to_owned();
        let current = valid_profile_id(&id) && id == active;
        let chosen = id == string(detail, "id");
        let label = if current {
            "使用中"
        } else if p["kind"] == "local" {
            "本地"
        } else {
            string(p, "format")
        };
        let name = string(p, "name");
        let entry = view()
            .gap_1p5()
            .p_2()
            .rounded(px(10.))
            .border(px(1.))
            .border_color(move || {
                if chosen {
                    theme().primary
                } else {
                    theme().border
                }
            })
            .bg(move || if chosen { theme().accent } else { theme().card })
            .active(|s| s.opacity(0.7))
            .on_press(move || {
                ui.close_profile_layer();
                ui.selected_profile_id.set(id.clone());
                ui.load_profile_detail(id.clone());
            })
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        view().flex_1().min_w(px(0.)).child(
                            headline(if name.is_empty() {
                                "未命名配置"
                            } else {
                                name
                            })
                            .text_size(px(13.))
                            .truncate(),
                        ),
                    )
                    .child(badge(
                        label,
                        if current { Tone::Blue } else { Tone::Slate },
                        false,
                    )),
            )
            .child(subscription_meter(p))
            .child(if p["format"] == "Tailscale" {
                row().child(note("内置小核 · 规则分流 / Exit Node").text_size(px(11.)))
            } else {
                row().justify_between()
                    .child(note(subscription_usage(p)).text_size(px(11.)))
                    .child(note(subscription_node_count(p)).text_size(px(11.)))
            });
        left = left.child(entry);
    }
    let right = profile_item(ui, detail, active);
    if window().width >= px(980.) {
        view()
            .flex_row()
            .items_start()
            .gap_4()
            .child(left.w(px(300.)).flex_shrink_0())
            .child(right.flex_1().min_w(px(0.)))
    } else {
        view().gap_4().child(left).child(right)
    }
}

fn subscription_node_count(p: &Value) -> String {
    p["nodes"].as_u64().map(|n| format!("{n} 个节点"))
        .unwrap_or_else(|| "节点数未提供".into())
}

fn subscription_usage(p: &Value) -> String {
    match (p["used"].as_u64(), p["total"].as_u64().filter(|v| *v > 0)) {
        (Some(used), Some(total)) => format!("{} / {}", fmt_bytes(used), fmt_bytes(total)),
        (Some(used), None) => format!("已用 {}", fmt_bytes(used)),
        (None, Some(total)) => format!("共 {}", fmt_bytes(total)),
        _ => "无配额信息".into(),
    }
}

fn subscription_meter(p: &Value) -> View {
    let (Some(used), Some(total)) = (p["used"].as_u64(), p["total"].as_u64().filter(|v| *v > 0)) else {
        return view();
    };
    let ratio = (used as f32 / total as f32).min(1.);
    view().w_full().h(px(5.)).rounded(px(5.)).bg(|| theme().muted)
        .child(view().w(relative(ratio)).h(px(5.)).rounded(px(5.))
            .bg(move || if ratio >= 0.9 { tone_bg(Tone::Amber) } else { theme().primary }))
}

fn profile_rule_profile_selector(ui: Ui, id: String, bound: String) -> View {
    if !is_desktop() || !valid_profile_id(&id) {
        return view();
    }
    let rules_data = ui.rules.get();
    let profiles = rules_data["ruleProfiles"]
        .as_array()
        .cloned()
        .unwrap_or_else(|| {
            vec![
                json!({"id": "builtin-cn-direct", "name": "中国直连 · 外部代理", "builtin": true}),
                json!({"id": "global", "name": "全局自定义规则"}),
            ]
        });
    let mut chips = view().flex_row().flex_wrap().gap_1p5();
    {
        let pid = id.clone();
        let active = bound.is_empty();
        chips = chips.child(button("跟随默认", active, move || {
            if !ui.busy.get_untracked() {
                ui.patch(
                    format!("/api/v1/profiles/{pid}"),
                    json!({"ruleProfileId": ""}),
                    move |_| {
                        ui.message.set("已切换为跟随默认规则方案".into());
                    },
                );
            }
        }));
    }
    for rp in profiles {
        let rp_id = string(&rp, "id").to_owned();
        let rp_name = string(&rp, "name").to_owned();
        if rp_id.is_empty() || rp_name.is_empty() {
            continue;
        }
        let active = bound == rp_id;
        let pid = id.clone();
        let send_id = rp_id.clone();
        let label = rp_name.clone();
        chips = chips.child(button(rp_name, active, move || {
            if !ui.busy.get_untracked() {
                let msg_label = label.clone();
                ui.patch(
                    format!("/api/v1/profiles/{pid}"),
                    json!({"ruleProfileId": send_id}),
                    move |_| {
                        ui.message.set(format!("已为当前订阅绑定规则方案「{msg_label}」"));
                    },
                );
            }
        }));
    }
    view()
        .gap_1p5()
        .child(note("分流规则方案（不同订阅可使用相同或不同的规则方案）").text_size(px(11.)))
        .child(chips)
}

fn profile_item(ui: Ui, p: &Value, active_id: &str) -> View {
    let id = string(p, "id").to_owned();
    let bound_rp = string(p, "ruleProfileId").to_owned();
    let is_ts = p["format"] == "Tailscale";
    let has_url = p["hasUrl"] == true;
    let is_active = valid_profile_id(&id) && id == active_id;
    let display_name = match string(p, "name") {
        "" => "未命名配置",
        name => name,
    };
    let mut title = row().child(headline(display_name).text_size(px(17.)).truncate());
    if is_active {
        title = title.child(badge("使用中", Tone::Green, false));
    }
    title = title.child(badge(string(p, "format"), Tone::Blue, false));
    let mut item = card().gap_2p5();
    let mut actions = view().flex_row().flex_wrap().items_center().gap_2();
    if !is_active && valid_profile_id(&id) {
        let target = id.clone();
        actions = actions.child(button("设为当前", false, move || {
            ui.activate_profile(target.clone())
        }));
    }
    if is_ts {
        actions = actions.child(button("前往配置 Exit Node →", false, move || ui.navigate(3)));
        if valid_profile_id(&id) {
            let delete_id = id.clone();
            let name = string(p, "name").to_owned();
            actions = actions.child(button("删除", false, move || {
                ui.show_profile_layer(ProfileLayer::Delete {
                    id: delete_id.clone(),
                    name: name.clone(),
                    active: is_active,
                })
            }));
        }
        return item
            .child(row().justify_between().child(title).child(actions))
            .child(note(
                "仅使用内置 Tailscale 小核进行规则分流与 Exit Node 出站；切换到此卡片时按需拉起小核，切回其他订阅或删除此卡片时自动停用小核。",
            ))
            .child(profile_rule_profile_selector(ui, id.clone(), bound_rp));
    }
    if has_url && valid_profile_id(&id) {
        let target = id.clone();
        actions = actions.child(button("立即更新", false, move || {
            ui.request(
                format!("/api/v1/profiles/{}/update", target.clone()),
                json!({}),
                move |_summary| {
                    ui.message.set("已更新订阅".into());
                },
            );
        }));
    }
    if valid_profile_id(&id) {
        let edit_id = id.clone();
        actions = actions.child(button("编辑订阅", false, move || {
            ui.open_profile_editor(edit_id.clone())
        }));
        let preview_id = id.clone();
        actions = actions.child(button("预览配置", false, move || {
            ui.show_profile_layer(ProfileLayer::Preview(preview_id.clone()))
        }));
        let delete_id = id.clone();
        let name = string(p, "name").to_owned();
        actions = actions.child(button("删除", false, move || {
            ui.show_profile_layer(ProfileLayer::Delete {
                id: delete_id.clone(),
                name: name.clone(),
                active: is_active,
            })
        }));
    }
    item = item.child(row().justify_between().child(title).child(actions));
    let expiry = expire_status(p["expire"].as_u64().unwrap_or_default());
    let policy = if has_url && p["autoUpdate"] == true {
        p["intervalHours"].as_u64().map(|h| format!("每 {h} 小时")).unwrap_or_else(|| "自动更新".into())
    } else if has_url {
        "仅手动".to_owned()
    } else if p["kind"] == "local" {
        "本地配置".to_owned()
    } else {
        "无更新地址".to_owned()
    };
    let mut summary = view().grid().grid_cols(if window().width >= px(1220.) { 4 } else { 2 })
        .gap_2().p_3().rounded(px(10.)).bg(|| token_color("surface"));
    for (label, value) in [
        ("已用 / 总量", subscription_usage(p)),
        ("可用节点", subscription_node_count(p)),
        ("更新策略", policy),
    ] {
        summary = summary.child(view().min_w(px(0.)).gap_1()
            .child(note(label).text_size(px(11.)))
            .child(headline(value).text_size(px(13.))));
    }
    summary = summary.child(view().gap_1().items_start()
        .child(note("有效期 / 周期").text_size(px(11.)))
        .child(expiry.map(|(label, tone)| badge(label, tone, false))
            .unwrap_or_else(|| badge("未提供", Tone::Slate, false))));
    item = item.child(summary).child(subscription_meter(p))
        .child(detail_row("源配置", source_counts(p)));
    if has_url && valid_profile_id(&id) {
        let auto = p["autoUpdate"] == true;
        let target = id.clone();
        item = item.child(row().justify_between().child(note("自动更新"))
            .child(button(if auto { "已开启 · 关闭" } else { "已关闭 · 开启" }, auto, move || {
                if !ui.busy.get_untracked() {
                    ui.patch(format!("/api/v1/profiles/{target}"), json!({"autoUpdate":!auto}), move |_| {
                        ui.message.set(if auto { "已关闭自动更新" } else { "已开启自动更新" }.into());
                    });
                }
            })));
    }
    if let Some(updated) = p["updated"].as_u64().filter(|v| *v > 0) {
        let mins = (nsh_core::time::unix_ms() as u64).saturating_sub(updated) / 60_000;
        let ago = match mins {
            0 => "刚刚".to_owned(),
            1..=59 => format!("{mins} 分钟前"),
            60..=1439 => format!("{} 小时前", mins / 60),
            _ => format!("{} 天前", mins / 1440),
        };
        item = item.child(detail_row("上次更新", ago));
    }
    item = item.child(profile_rule_profile_selector(ui, id.clone(), bound_rp));
    item = item.child(detail_row("Tailscale 路由注入", injection_label(p)));
    let selected = string(p, "selectedNode");
    if !selected.is_empty() {
        item = item.child(detail_row("已选节点", selected));
    }
    {
        let data = ui.profile_detail.get();
        let mut header = row().justify_between().child(headline("包含节点预览").text_size(px(13.)));
        if is_active {
            header = header.child(button("去节点页管理 →", false, move || ui.navigate(1)));
        }
        item = item.child(header);
        if string(&data, "id") == id && let Some(nodes) = data["nodes"].as_array() {
            if nodes.is_empty() {
                return item.child(note("此配置没有可预览的节点。"));
            }
            let delays = if is_active { ui.node_delays.get() } else { Value::Null };
            for node in nodes.iter().take(4) {
                let name = string(node, "name");
                let mut line = view()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(view().flex_1().min_w(px(0.)).gap_1()
                        .child(headline(name).text_size(px(13.)).truncate())
                        .child(note(string(node, "protocol")).text_size(px(11.))));
                if let Some(delay) = node_delay_badge(&delays, name) {
                    line = line.child(delay);
                }
                item = item.child(line);
            }
        } else {
            item = item.child(note(if string(&data, "id") == id && data["loading"] == true { "正在读取节点…" } else { "节点预览不可用，请重新选择订阅。" }));
        }
    }
    item
}

fn settings_layer(
    title: &'static str,
    subtitle: &'static str,
    drawer: bool,
    content: View,
    actions: View,
    close: impl Fn() + Copy + 'static,
) -> View {
    dialog_layer(title, subtitle, drawer, 500., 360., content, actions, close)
}
fn dialog_layer(
    title: impl Into<String>,
    subtitle: impl Into<String>,
    drawer: bool,
    width: f32,
    height: f32,
    content: View,
    actions: View,
    close: impl Fn() + Copy + 'static,
) -> View {
    let layer = if drawer {
        view().flex_1().items_end()
    } else {
        view().flex_1().items_center().justify_center().p(px(20.))
    };
    let panel = if drawer {
        view()
            .w(px(420.))
            .max_w(relative(0.92))
            .h_full()
            .border_l(px(1.))
    } else {
        view()
            .w_full()
            .max_w(px(width))
            .h(px(height))
            .max_h(relative(1.))
            .border(px(1.))
            .rounded(px(16.))
    };
    let header = view()
        .flex_row()
        .items_center()
        .px(px(20.))
        .pt(px(16.))
        .pb(px(12.))
        .border_b(px(1.))
        .border_color(|| theme().border)
        .child(
            view()
                .flex_1()
                .gap(px(2.))
                .child(
                    text(title.into())
                        .text_size(px(14.5))
                        .font_weight(FontWeight::SEMIBOLD),
                )
                .child(note(subtitle).text_size(px(11.5))),
        )
        .child(
            view()
                .w(px(28.))
                .h(px(28.))
                .items_center()
                .justify_center()
                .rounded(px(8.))
                .hover(|s| s.bg(|| token_color("surface")))
                .on_press(close)
                .child(text("×").text_size(px(18.))),
        );
    let footer = actions
        .justify_end()
        .gap(px(8.))
        .px(px(20.))
        .pt(px(12.))
        .pb(px(16.))
        .border_t(px(1.))
        .border_color(|| theme().border)
        .bg(|| theme().background);
    let panel = panel
        .overflow_hidden()
        .shadow_lg()
        .border_color(|| theme().input)
        .bg(|| theme().card)
        .text_color(|| theme().foreground)
        .child(header)
        .child(
            scroll()
                .flex_1()
                .min_h(px(0.))
                .child(content.px(px(20.)).py(px(16.)).gap(px(13.))),
        )
        .child(footer);
    view().child(
        nsh_base::dialog()
            .animation(ModalAnimation::Fade)
            .on_cancel(close)
            .child(
                layer
                    .child(view().absolute().inset_0().on_press(close).bg(|| {
                        AdaptiveColor::from(rgba(if dark() { 0x0000008f } else { 0x0f172a57 }))
                    }))
                    .child(panel),
            ),
    )
}
fn settings(ui: Ui) -> View {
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

    fn toggle(on: bool, click: impl Fn() + 'static) -> View {
        view().w(px(34.)).h(px(19.)).rounded(px(10.)).p(px(2.))
            .bg(move || if on { theme().primary } else { theme().muted_foreground.opacity(0.4) })
            .active(|s| s.opacity(0.7)).on_press(click)
            .child(view().w(px(15.)).h(px(15.)).ml(px(if on { 15. } else { 0. }))
                .rounded(px(8.)).bg(AdaptiveColor::from(rgb(0xffffff))).shadow_xs())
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

    let backup_open = signal(false);
    let core_card = move || {
        let status = ui.status.get();
        let s = &status["settings"];
        let (state, tone) = match string(&status, "coreState") {
            "running" => ("运行中", Tone::Green),
            "stopped" => ("已停止", Tone::Slate),
            "error" => ("异常", Tone::Red),
            _ => ("状态未知", Tone::Slate),
        };
        let mut body = group("连接与出站方式", "决定 Lumi 平时怎么帮你转发网络、掉线时怎么处理",
            Some(badge(state, tone, false)));
        if !s.is_object() {
            return body.child(line().child(dashed_note("暂时无法读取内核设置")));
        }
        let mode = status["mode"].as_str().filter(|m| !m.is_empty()).unwrap_or_else(|| string(s, "mode"));
        body = body.child(setting("默认分流模式", "规则（推荐：国内直连、国外走代理）、全局（全部走代理）、直连（不代理）",
            segments(mode, &[("rule", "规则"), ("global", "全局"), ("direct", "直连")], move |key| ui.set_mode(key))));
        if let Some(warnings) = status["warnings"].as_array() {
            for warning in warnings.iter().filter_map(Value::as_str) {
                body = body.child(line().child(note(warning.to_owned())));
            }
        }
        if let Some(error) = status["readError"].as_str() {
            body = body.child(line().child(warning_box(error.to_owned())));
        }
        body
    };
    let proxy_card = group("系统代理与局域网共享", "控制哪些软件或设备可以通过 Lumi 上网", None)
        .child(dynamic(move || {
            let status = ui.status.get();
            let s = &status["settings"];
            let proxy = status["systemProxyActive"] == true || s["systemProxy"] == true;
            let lan = status["allowLan"] == true || s["allowLan"] == true;
            view()
                .child(setting("系统代理", "打开后，浏览器等常见软件会自动走 Lumi，无需逐个配置。停止内核时恢复原系统代理。",
                    toggle(proxy, move || {
                        ui.request("/api/v1/settings", json!({"systemProxy": !proxy}), move |settings| {
                            ui.status.update(|v| v["settings"] = settings);
                            ui.message.set(if proxy { "已关闭系统代理" } else { "已开启系统代理" }.into());
                        });
                    })))
                .child(setting("允许局域网设备接入", "同一 Wi-Fi 下的手机或平板也能共用代理。仅允许私网与回环设备，控制面仍限本机。",
                    toggle(lan, move || {
                        ui.request("/api/v1/settings", json!({"allowLan": !lan}), move |settings| {
                            ui.status.update(|v| v["settings"] = settings);
                            ui.message.set(if lan { "已关闭局域网共享" } else { "已开启局域网共享" }.into());
                        });
                    })))
        }));
    let (tun_title, tun_description) = if cfg!(windows) {
        ("Windows TUN（仅 IPv4 FakeIP）", "仅处理 IPv4 FakeIP 地址范围内的流量，不接管默认路由或 IPv6。")
    } else {
        ("TUN 全局接管（增强模式）", "把整台电脑的网络流量都接过来，适合终端、游戏等不认系统代理的软件")
    };
    let tun_card = group(tun_title, tun_description, None)
                .child(dynamic(move || {
                    let status = ui.status.get();
                    let fetched = ui.tun_service.get();
                    let service = if !cfg!(windows) && fetched.is_object() {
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
                    let tun_on = if cfg!(windows) {
                        windows_tun::requested(&status)
                    } else {
                        status["tunActive"] == true || s["tunMode"] == true
                    };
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
                                .child(badge(service_label, service_tone, false))
                                .child(badge(
                                    if privileged { "已提权" } else { "未提权" },
                                    if privileged { Tone::Green } else { Tone::Slate },
                                    false,
                                )),
                        );
                    if cfg!(windows) {
                        let (label, tone) = windows_tun::feedback(&status);
                        body = body.child(row().child(badge(if label == "TUN" { "TUN 已关闭" } else { label }, tone, false)));
                        let error = string(&service, "error");
                        if !error.is_empty() && error != message {
                            body = body.child(note(error.to_owned()));
                        }
                    }
                    if !message.is_empty() {
                        body = body.child(note(message));
                    }
                    let one_click_hint = if cfg!(windows) {
                        "开启时将先确认，再请求 Windows 管理员授权安装或启动服务。"
                    } else {
                        "点击一键安装后将弹出 macOS 管理员密码 / Touch ID 授权框，仅需授权一次"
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
                    let tun_toggle = toggle(tun_on,
                        move || {
                            if cfg!(windows) {
                                return windows_tun::toggle(ui);
                            }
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
                    let mut section = view();
                    if cfg!(windows) || running || !can_one_click || tun_on {
                        section = section.child(setting("启用 TUN 模式", "如果只用浏览器上网，开上面的「系统代理」就够了。开启 TUN 时会同时启用 FakeIP。", tun_toggle));
                    }
                    let (title, hint) = if cfg!(windows) {
                        ("Windows TUN 服务", "服务运行不代表隧道已激活，需等待内核和 Wintun 探测通过。")
                    } else {
                        ("免密提权服务", "安装一次后台服务，之后开关 TUN 不用每次输入电脑密码。")
                    };
                    section = section.child(setting(title, hint, button("检查状态", false, move || ui.refresh())));
                    let mut actions = row();
                    if cfg!(windows) {
                        actions = actions.child(fake_ip_toggle);
                        if installed || running {
                            actions = actions.child(button("卸载 TUN 服务", false, move || windows_tun::uninstall(ui)));
                        }
                    } else if running {
                        actions = actions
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
                        actions = actions.child(fake_ip_toggle);
                    }
                    body = body.child(actions.child(plan_toggle));
                    if plan_open {
                        let close = move || ui.tun_plan_open.set(false);
                        let mut content = view();
                        if install_cmds.is_empty() && uninstall_cmds.is_empty() {
                            content = content.child(dashed_note("当前平台没有可用的安装命令"));
                        }
                        if let Some(title) = plan["title"].as_str().filter(|s| !s.is_empty()) {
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
                    section.child(body)
                }));
    let dns_card = group("域名解析（DNS）设置", "已对齐 Lumi / Rill 内核真实默认值（新手保持默认即可）",
        Some(button("恢复默认", false, move || {
            ui.dns_fake_range.set(state::DEFAULT_DNS_FAKE_RANGE.into());
            ui.dns_direct.set(state::DEFAULT_DNS_DIRECT.into());
            ui.dns_remote.set(state::DEFAULT_DNS_REMOTE.into());
            ui.dns_hosts.set(String::new());
        })))
        .child(setting("虚拟地址范围（FakeIP）", "给网址临时分配的内部编号。默认 198.18.0.0/15，包含 Clash Verge 常用的 198.18.0.1/16，一般不用改。",
            entry(ui.dns_fake_range, state::DEFAULT_DNS_FAKE_RANGE, 190., false)))
        .child(setting("国内 DNS", "查询国内网站地址时用，填写「IP:端口」，默认阿里 DNS（223.5.5.5:53）",
            entry(ui.dns_direct, state::DEFAULT_DNS_DIRECT, 190., false)))
        .child(setting("海外 DNS", "查询国外网站地址时用，填写「IP:端口」，默认 Cloudflare（1.1.1.1:53）",
            entry(ui.dns_remote, state::DEFAULT_DNS_REMOTE, 190., false)))
        .child(setting("自定义域名指向（Hosts）", "想让某个名字固定连到指定 IP 时填写，每行一条",
            entry(ui.dns_hosts, "local.test=192.0.2.10", 260., true)));
    let dns_save = save_bar("改完后记得点「保存更改」，设置才会生效", move || ui.reset_dns_draft(), move || {
        let body = dns_params(&ui.dns_fake_range.get(), &ui.dns_direct.get(),
            &ui.dns_remote.get(), &ui.dns_hosts.get());
        ui.request("/api/v1/settings", body, move |settings| {
            ui.status.update(|v| v["settings"] = settings);
            ui.reset_dns_draft();
            ui.message.set("DNS 设置已保存".into());
        });
    });
    let connection = view().child(dynamic(move || {
        let status = ui.status.get();
        let s = &status["settings"];
        if !s.is_object() {
            return core_card();
        }
        let auto = s["autoSwitch"] == true;
        let direct = s["directFallback"] == true;
        let mut controls = row()
            .child(button("保持不动", !auto && !direct, move || {
                save(ui, json!({"autoSwitch":false,"directFallback":false,"backupNode":""}));
            }))
            .child(button(if direct { "禁止直连回退" } else { "临时改成直连" }, direct, move || {
                if direct {
                    save(ui, json!({"directFallback":false}));
                } else {
                    ui.confirm_direct.set(true);
                }
            }));
        if auto {
            controls = controls.child(button("关闭自动切换", false, move || {
                save(ui, json!({"autoSwitch":false}));
            }));
        }
        let desc = match (auto, direct) {
            (true, true) => "先尝试备用节点，失败后直连，会暴露真实 IP。",
            (true, false) => "当前节点超时或断线后，自动切到备用节点。",
            (false, true) => "代理失败后直连，会暴露真实 IP。",
            (false, false) => "当前节点超时或断线后停止转发，不切换节点或绕过代理。",
        };
        let mut body = setting("节点连不上时", desc, controls);
        if !direct && ui.confirm_direct.get() {
            let close = move || ui.confirm_direct.set(false);
            body = body.child(settings_layer("确认允许直连？", "节点连不上时", false,
                warning_box("代理失败时将绕过代理，暴露真实 IP。"),
                row().child(button("取消", false, close))
                    .child(button("确认允许直连", false, move || save(ui, json!({"directFallback":true})))),
                close));
        }
        let hint = if auto {
            format!("当前订阅 · {}（可选择其他节点替换）", string(s, "backupNode"))
        } else {
            "从当前订阅中选择另一个节点，添加后启用自动切换。".into()
        };
        let mut backup = setting("备用节点", hint,
            button(if auto { "替换备用节点" } else { "+ 添加备用节点" }, false, move || {
                ui.backup.set(String::new());
                backup_open.set(true);
            }));
        if backup_open.get() {
            let close = move || backup_open.set(false);
            let mut content = view().child(field(ui.backup, "备用节点完整名称", false));
            if let Some(chips) = node_chips(ui, ui.backup, true) {
                content = content.child(chips);
            }
            let footer = row().child(button("取消", false, close))
                .child(button(if auto { "替换" } else { "添加" }, true, move || {
                    let name = ui.backup.get();
                    if name.trim().is_empty() || name.trim() == string(&ui.status.get(), "selectedNode") {
                        ui.message.set("请填写与当前节点不同的备用节点".into());
                        return;
                    }
                    close();
                    save(ui, json!({"autoSwitch":true,"backupNode":name.trim()}));
                }));
            backup = backup.child(settings_layer(if auto { "替换备用节点" } else { "添加备用节点" },
                "从当前订阅选择与当前节点不同的节点，确认后启用自动切换", false, content, footer, close));
        }
        core_card().child(body).child(backup)
    }));
    let ports_card = group("端口与测速设置", "一般保持默认即可，修改并保存后会自动生效", None)
        .child(setting("本地代理端口", "其他软件想手动填代理地址时用这个端口，平时不用改",
            entry(ui.mixed_port, "7890", 110., false)))
        .child(setting("内部控制端口", "Lumi 界面和后台程序对话用的通道，仅本机可见，建议保持默认",
            entry(ui.api_port, "9091", 110., false)))
        .child(setting("测速用的网址", "用来测试节点快不快、通不通，默认网址响应快且几乎不耗流量",
            entry(ui.delay_url, state::DEFAULT_DELAY_URL, 276., false)))
        .child(setting("测速超时时间", "单位为毫秒，可填写 500–30000", entry(ui.delay_timeout, "5000", 110., false)))
        .child(setting("日志详细程度", "debug / info / warn / error", entry(ui.log_level, "info", 110., false)));
    let ports_save = save_bar("模式与回退即时生效，端口、测速和日志需保存更改", move || ui.reset_settings_draft(), move || {
        match settings_params(&ui.mixed_port.get(), &ui.api_port.get(), &ui.log_level.get(),
            &ui.delay_url.get(), &ui.delay_timeout.get()) {
            Ok(body) => save_params(ui, body),
            Err(msg) => ui.message.set(msg.into()),
        }
    });
    let desktop_card = group("桌面体验与外观", "只在电脑客户端上生效", None)
        .child(dynamic(|| setting("界面主题", "选择清爽的浅色界面，或夜间更护眼的深色界面",
            segments(if dark() { "dark" } else { "light" }, &[("light", "浅色"), ("dark", "深色")], |key| {
                set_color_scheme(if key == "dark" { Appearance::Dark } else { Appearance::Light });
            }))))
        .child(dynamic(move || {
            let enabled = ui.launch_at_login.get();
            setting("开机自动启动", "打开电脑登录后，自动运行 Lumi",
                toggle(enabled, move || desktop_shell::toggle_launch_at_login(ui, !enabled)))
        }))
        .child(dynamic(move || {
            let enabled = ui.notify_enabled.get();
            setting("连接状态提醒", "内核启动或停止时，弹出系统提示通知", toggle(enabled, move || {
                ui.notify_enabled.set(!enabled);
                ui.message.set(if enabled { "状态变更通知已关闭" } else { "状态变更通知已开启" }.into());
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
                toggle(auto, move || updates::sync_preference(ui, Some(!auto)))
            };
            #[cfg(windows)]
            let (startup, policy) = ("启动时检查签名清单，不下载或安装更新。", "Windows 已禁用内置安装，请从官方发布页手动下载安装包。");
            #[cfg(not(windows))]
            let (startup, policy) = ("启动时静默检查。若已授权 NSH 自动安装，可在退出时安装。", "由 NSH 验签并优先通过增量补丁更新完整应用，安装结果请重启后核对版本。");
            let mut card = group("应用更新", format!("当前版本 v{} · {}", updates::current(), status.label()), Some(action))
                .child(setting("自动检查更新", startup, preference))
                .child(setting("签名更新", policy, badge("NSH", Tone::Slate, false)))
                .child(setting("手动获取", "GitHub · xiaoyumuxi/Lumi-release", button("查看官方发布页", false, move || updates::open(ui))));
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
                    toggle(auto && mode != "off", move || {
                        if ui.update_mode.get_untracked() == "off" {
                            ui.message.set("请先选择增量或全量更新".into());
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
    let mut form = card().child(plain_header(editing.map_or_else(|| "新增规则".to_owned(), |i| format!("编辑第 {} 条", i + 1)),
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
            .child(plain_header("活动分流规则",
                "0 条",
                None,
            ))
            .child(dashed_note("未启用分流 · 沿用节点策略"));
    }
    let len = items.len();
    let items = std::rc::Rc::new(items);
    let mut list = card().child(plain_header("活动分流规则",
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

fn plain_header(title: impl Into<String>, subtitle: impl Into<String>, actions: Option<View>) -> View {
    let subtitle = subtitle.into();
    let mut labels = row().child(text(title.into())
        .text_size(px(13.)).font_weight(FontWeight::SEMIBOLD).text_color(|| theme().foreground));
    if !subtitle.is_empty() {
        labels = labels.child(note(subtitle));
    }
    let mut header = row().justify_between().child(labels);
    if let Some(actions) = actions {
        header = header.child(actions);
    }
    header
}

fn disclosure(open: Signal<bool>, label: &'static str) -> View {
    button(if open.get() { "收起" } else { label }, false, move || open.update(|v| *v = !*v))
}

fn split_cards(main: View, side: View) -> View {
    let wide = window().width >= px(1000.);
    view().grid().grid_cols(3u16).gap_4()
        .child(main.min_w(px(0.)).col_span(if wide { 2u16 } else { 3 }))
        .child(side.min_w(px(0.)).col_span(if wide { 1u16 } else { 3 }))
}

fn unavailable(ui: Ui, fallback: &'static str) -> View {
    match ui.status.get()["readError"].as_str() {
        Some(error) => warning_box(error.to_owned()),
        None => dashed_note(fallback),
    }
}

fn rule_match_card(ui: Ui) -> View {
    let options = signal(false);
    card()
        .child(dynamic(move || plain_header("路由命中测试", "输入域名或 IP，查看实际出站线路",
            Some(disclosure(options, "更多选项")))))
        .child(view().flex_row().items_center().gap_2()
            .child(view().flex_1().min_w(px(0.)).child(field(ui.rule_query, "域名、IP 或 host:port", false)))
            .child(button("测试匹配", true, move || {
                let query = ui.rule_query.get();
                let query = query.trim();
                if query.is_empty() {
                    ui.message.set("请输入要测试的域名、IP 或 host:port".into());
                    return;
                }
                let query = query.to_owned();
                let network = ui.rule_match_net.get_untracked();
                ui.rule_match.set(Value::Null);
                ui.request(
                    "/api/v1/rules/match",
                    json!({"query": query, "network": network}),
                    move |result| {
                        ui.rule_match.set(result);
                        ui.message.set(String::new());
                    },
                );
            })))
        .child(dynamic(move || {
            if !options.get() { return view(); }
            let current = ui.rule_match_net.get();
            let mut buttons = row();
            for (key, label) in [("tcp", "TCP"), ("udp", "UDP")] {
                let active = current == key;
                buttons = buttons.child(button(label, active, move || {
                    ui.rule_match_net.set(key.into())
                }));
            }
            buttons.child(note("首条匹配优先，全局或直连模式下规则不参与判定。"))
        }))
        .child(dynamic(move || rule_match_result(ui)))
}

fn rule_match_result(ui: Ui) -> View {
    let result = ui.rule_match.get();
    if !result.is_object() {
        return view();
    }
    let matched = result["matched"] == true;
    let query = string(&result, "query").to_owned();
    let network = string(&result, "network").to_owned();
    let mode = string(&result, "mode").to_owned();
    let rule = string(&result, "rule").to_owned();
    let target = string(&result, "target").to_owned();
    let target_kind = string(&result, "targetKind").to_owned();
    let policy = string(&result, "policy").to_owned();
    let rule_index = result["ruleIndex"].as_u64().map(|i| i + 1);
    let kind_label = match target_kind.as_str() {
        "direct" => "直连",
        "reject" => "拒绝",
        "node" => "走代理",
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
        .child(row()
            .child(view().flex_1().min_w(px(0.)).child(
                text(if matched { format!("命中规则：{rule_text}") } else { "未匹配自定义规则".into() })
                    .text_size(px(13.)).text_color(|| theme().foreground),
            ))
            .child(badge(
                if target.is_empty() || target == kind_label {
                    kind_label.to_owned()
                } else {
                    format!("{kind_label} · {target}")
                },
                target_tone(&target_kind, &target),
                false,
            )))
        .child(note(policy))
}

fn current_selected_rp<'a>(ui: Ui, data: &'a Value) -> (String, Option<&'a Value>) {
    let chosen = ui.selected_rule_profile.get();
    let fallback = data["activeRuleProfileId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("builtin-cn-direct");
    let target_id = if chosen.is_empty() {
        fallback.to_owned()
    } else {
        chosen
    };
    let found = data["ruleProfiles"]
        .as_array()
        .and_then(|list| list.iter().find(|item| string(item, "id") == target_id))
        .or_else(|| {
            data["ruleProfiles"]
                .as_array()
                .and_then(|list| list.first())
        });
    let resolved_id = found
        .map(|item| string(item, "id").to_owned())
        .unwrap_or(target_id);
    (resolved_id, found)
}

fn save_current_rp_rules(ui: Ui, rules: Vec<Value>, done_msg: &'static str) {
    let data = ui.rules.get_untracked();
    let (rp_id, rp_opt) = current_selected_rp(ui, &data);
    if rp_id == "builtin-cn-direct" {
        ui.message.set("内置规则方案为只读，可复制为自定义方案后编辑".into());
        return;
    }
    if rp_id == "global" || rp_opt.is_none() {
        ui.request("/api/v1/rules", json!({ "rules": rules }), move |_res| {
            ui.rule_match.set(Value::Null);
            ui.message.set(done_msg.into());
        });
        return;
    }
    let rp = rp_opt.unwrap();
    let name = string(rp, "name").to_owned();
    let desc = string(rp, "description").to_owned();
    ui.request(
        "/api/v1/rule-profiles",
        json!({
            "id": rp_id,
            "name": name,
            "description": desc,
            "rules": rules,
        }),
        move |_res| {
            ui.rule_match.set(Value::Null);
            ui.message.set(done_msg.into());
        },
    );
}

fn rules_engine_header(ui: Ui, adding: Signal<bool>, creating_rp: Signal<bool>) -> View {
    let status = ui.status.get();
    let rules = ui.rules.get();
    let mode = status_mode(&status).to_owned();
    let (rp_id, rp_opt) = current_selected_rp(ui, &rules);
    let is_builtin = rp_opt.is_some_and(|rp| rp["builtin"] == true);
    let count = rp_opt
        .and_then(|rp| rp["rules"].as_array().map(Vec::len))
        .or_else(|| rules["rules"].as_array().map(Vec::len))
        .unwrap_or(0);
    let mut right = row();
    if mode != "rule" && status["readError"].is_null() && !status.is_null() {
        right = right.child(button("切换到规则模式", false, move || ui.set_mode("rule")));
    }
    right = right.child(button(
        if creating_rp.get() { "取消新建" } else { "+ 新建方案" },
        false,
        move || creating_rp.update(|v| *v = !*v),
    ));
    if !is_builtin {
        right = right.child(button(if adding.get() { "收起" } else { "+ 添加规则" }, true,
            move || adding.update(|v| *v = !*v)));
    }
    let title = rp_opt
        .map(|rp| string(rp, "name"))
        .filter(|s| !s.is_empty())
        .unwrap_or("分流规则方案");
    let subtitle = format!(
        "{count} 条 · 从上到下首条命中 · {}{}",
        mode_label(&mode),
        if rp_id == string(&rules, "activeRuleProfileId") { " · 当前生效" } else { "" }
    );
    plain_header(title, subtitle, Some(right))
}

fn rule_profile_switcher(ui: Ui, creating_rp: Signal<bool>) -> View {
    let data = ui.rules.get();
    let Some(list) = data["ruleProfiles"].as_array() else {
        return view();
    };
    let (selected_id, selected_rp) = current_selected_rp(ui, &data);
    let mut chips = view().flex_row().flex_wrap().gap_1p5();
    for item in list {
        let id = string(item, "id").to_owned();
        let name = string(item, "name").to_owned();
        let is_default = item["isDefault"] == true;
        let is_builtin = item["builtin"] == true;
        let active = id == selected_id;
        let label = match (is_builtin, is_default) {
            (true, true) => format!("{name} · 内置/默认"),
            (true, false) => format!("{name} · 内置"),
            (false, true) => format!("{name} · 默认"),
            (false, false) => name,
        };
        let pick = id.clone();
        chips = chips.child(button(label, active, move || {
            ui.selected_rule_profile.set(pick.clone());
        }));
    }

    let mut meta = view().gap_2();
    meta = meta.child(chips);

    if let Some(rp) = selected_rp {
        let desc = string(rp, "description").to_owned();
        let is_default = rp["isDefault"] == true;
        let is_builtin = rp["builtin"] == true;
        let deletable = rp["deletable"] == true;
        let used_names: Vec<String> = rp["usedBy"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p["name"].as_str().filter(|s| !s.is_empty()).map(str::to_owned))
            .collect();
        let mut bar = row().flex_wrap().gap_1p5();
        if !desc.is_empty() {
            bar = bar.child(note(desc).text_size(px(11.)));
        }
        if !used_names.is_empty() {
            bar = bar.child(badge(
                format!("绑定订阅：{}", used_names.join("、")),
                Tone::Blue,
                false,
            ));
        }
        if !is_default {
            let set_id = selected_id.clone();
            bar = bar.child(button("设为默认方案", false, move || {
                ui.request(
                    "/api/v1/rule-profiles/default",
                    json!({"id": set_id}),
                    move |_| {
                        ui.message.set("已更新默认分流规则方案".into());
                    },
                );
            }));
        }
        if is_builtin {
            bar = bar.child(button("复制为自定义方案", false, move || {
                ui.new_rp_id.set("cn-custom".into());
                ui.new_rp_name.set("中国直连（自定义）".into());
                creating_rp.set(true);
            }));
        }
        if deletable {
            let del_id = selected_id.clone();
            bar = bar.child(button("删除方案", false, move || {
                ui.delete(format!("/api/v1/rule-profiles/{del_id}"), move |_| {
                    ui.selected_rule_profile.set(String::new());
                    ui.message.set("已删除自定义规则方案".into());
                });
            }));
        }
        meta = meta.child(bar);
    }

    if creating_rp.get() {
        meta = meta.child(
            view()
                .gap_2()
                .rounded(px(10.))
                .border(px(1.))
                .border_color(|| theme().border.opacity(0.7))
                .bg(|| token_color("surface").opacity(0.7))
                .p_3()
                .child(note("新建自定义分流规则方案（默认内置「中国直连 · 外部代理」起始规则，可在下方自由增删）").text_size(px(11.)))
                .child(field(ui.new_rp_id, "方案 ID（英文/数字/-/_，如 work、cn-custom）", false))
                .child(field(ui.new_rp_name, "方案名称（如 办公分流、游戏直连）", false))
                .child(row().child(button("创建方案", true, move || {
                    let id = ui.new_rp_id.get_untracked().trim().to_owned();
                    let name = ui.new_rp_name.get_untracked().trim().to_owned();
                    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
                        ui.message.set("方案 ID 仅支持英文、数字、- 和 _".into());
                        return;
                    }
                    if name.is_empty() {
                        ui.message.set("请填写方案名称".into());
                        return;
                    }
                    let select_after = id.clone();
                    ui.request(
                        "/api/v1/rule-profiles",
                        json!({
                            "id": id,
                            "name": name,
                            "description": "自定义分流规则方案",
                            "rules": [
                                {"type": "RULE-SET", "payload": "cn-direct", "target": "DIRECT"},
                                {"type": "MATCH", "payload": "", "target": "GLOBAL"},
                            ],
                        }),
                        move |_| {
                            ui.new_rp_id.set(String::new());
                            ui.new_rp_name.set(String::new());
                            creating_rp.set(false);
                            ui.selected_rule_profile.set(select_after.clone());
                            ui.message.set("已创建自定义规则方案，可在「订阅」页绑定给任意订阅".into());
                        },
                    );
                }))),
        );
    }

    meta
}

fn rule_target_chips(ui: Ui) -> View {
    let current = ui.new_rule_target.get();
    let mut chips = view().flex_row().flex_wrap().gap_1p5();
    for target in ["DIRECT", "REJECT", "GLOBAL", "TAILSCALE"] {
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
    let (_, rp_opt) = current_selected_rp(ui, &data);
    let existing = rp_opt
        .and_then(|rp| rp["rules"].as_array())
        .or_else(|| data["rules"].as_array());
    let Some(existing) = existing else {
        ui.message.set("规则列表尚未加载，请稍后重试".into());
        return;
    };
    let mut next = rule_specs(existing);
    next.push(json!({"type": kind, "payload": payload, "target": target}));
    ui.new_rule_payload.set(String::new());
    save_current_rp_rules(ui, next, "已添加规则并热生效");
}

fn save_rules(ui: Ui, rules: Vec<Value>, done_msg: &'static str) {
    save_current_rp_rules(ui, rules, done_msg);
}

fn rules_editor_list(ui: Ui) -> View {
    let data = ui.rules.get();
    let (_, rp_opt) = current_selected_rp(ui, &data);
    let readonly = rp_opt.is_some_and(|rp| rp["builtin"] == true);
    let list = rp_opt
        .and_then(|rp| rp["rules"].as_array())
        .or_else(|| data["rules"].as_array());
    let Some(list) = list else {
        return unavailable(ui, "暂时无法获取生效规则");
    };
    if list.is_empty() {
        return dashed_note("暂无规则 · 点击「添加规则」新增");
    }
    let items = std::rc::Rc::new(rule_specs(list));
    let len = items.len();
    let mut rows = view().gap_1();
    for (i, item) in items.iter().enumerate() {
        let kind = string(item, "type").to_owned();
        let payload = string(item, "payload").to_owned();
        let target = string(item, "target").to_owned();
        let mut actions = row();
        if !readonly {
            if i > 0 {
                let snapshot = items.clone();
                actions = actions.child(button("↑", false, move || {
                    let mut next = snapshot.as_ref().clone();
                    next.swap(i, i - 1);
                    save_rules(ui, next, "已上移规则并热生效");
                }));
            }
            if i + 1 < len {
                let snapshot = items.clone();
                actions = actions.child(button("↓", false, move || {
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
        }
        rows = rows.child(
            table_line().flex_wrap()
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
                        .flex_wrap()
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

fn protocol_routing_controls(ui: Ui) -> View {
    let data = ui.rules.get();
    if !data["rules"].is_array() { return view(); }
    let mut switches = view().flex_row().flex_wrap().gap_1p5();
    for protocol in ["VLESS", "Hysteria2", "Shadowsocks", "Trojan", "VMess", "WireGuard"] {
        let enabled = data["protocolRouting"][protocol].as_bool().unwrap_or(true);
        let label = format!("{protocol} · {}", if enabled { "分流" } else { "仅代理" });
        switches = switches.child(button(label, enabled, move || {
            #[cfg(target_os = "android")]
            ui.mobile_command(json!({"op":"protocolRouting", "protocol":protocol, "enabled":!enabled}));
            #[cfg(not(target_os = "android"))]
            ui.request("/api/v1/rules", json!({"protocolRouting":{"protocol":protocol,"enabled":!enabled}}), move |_| {
                ui.rule_match.set(Value::Null);
                ui.message.set("已更新协议分流，新连接生效".into());
            });
        }));
    }
    view().gap_2()
        .child(text("按协议分流"))
        .child(note("规则模式下，点选协议切换。仅代理会跳过分流和拒绝规则，新连接走当前节点。适用于所有订阅。"))
        .child(switches)
}

fn rules_engine_card(ui: Ui, adding: Signal<bool>) -> View {
    let creating_rp = signal(false);
    card()
        .child(dynamic(move || rules_engine_header(ui, adding, creating_rp)))
        .child(dynamic(move || protocol_routing_controls(ui)))
        .child(dynamic(move || rule_profile_switcher(ui, creating_rp)))
        .child(dynamic(move || if adding.get() { new_rule_form(ui) } else { view() }))
        .child(dynamic(move || rules_editor_list(ui)))
}

fn new_rule_form(ui: Ui) -> View {
    view().gap_2()
        .child(
            view()
                .gap_2()
                .child(
                    text("添加规则 · 保存后立即生效")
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

fn import_ruleset_url(ui: Ui, name: String, url: String) {
    if !is_desktop() || ui.busy.get_untracked() {
        return;
    }
    let name = name.trim().to_owned();
    let url = url.trim().to_owned();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        ui.message
            .set("规则集名称仅支持英文、数字、- 和 _".into());
        return;
    }
    if !url.starts_with("https://") {
        ui.message.set("请输入有效的 HTTPS 规则集链接".into());
        return;
    }
    let label = name.clone();
    ui.request(
        "/api/v1/rulesets",
        json!({"name": name, "url": url}),
        move |res| {
            let bytes = res["bytes"].as_u64().unwrap_or(0);
            let accepted = res["accepted"].as_u64().unwrap_or(0);
            let skipped = res["skipped"].as_u64().unwrap_or(0);
            ui.new_ruleset_name.set(String::new());
            ui.new_ruleset_url.set(String::new());
            ui.message.set(format!(
                "已自动转换并保存 {label}.rrs · {} · 收录 {accepted} 条{}",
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

const MAINSTREAM_RULESET_PRESETS: &[(&str, &str, &str)] = &[
    (
        "loyalsoldier-direct",
        "Loyalsoldier 中国直连域名 (YAML)",
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt",
    ),
    (
        "loyalsoldier-cncidr",
        "Loyalsoldier 中国 IP 段 (YAML)",
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/cncidr.txt",
    ),
    (
        "loyalsoldier-reject",
        "Loyalsoldier 广告拦截 (YAML)",
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/reject.txt",
    ),
    (
        "loyalsoldier-proxy",
        "Loyalsoldier 代理域名 (YAML)",
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt",
    ),
    (
        "openai",
        "BlackMatrix7 OpenAI / AI (YAML)",
        "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/OpenAI/OpenAI.yaml",
    ),
    (
        "telegram",
        "BlackMatrix7 Telegram (YAML)",
        "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Telegram/Telegram.yaml",
    ),
];

fn rulesets_list(ui: Ui, adding: Signal<bool>) -> View {
    let data = ui.rulesets.get();
    let digest = data.get("ruleSets").unwrap_or(&data);
    let Some(list) = digest.as_array() else {
        return unavailable(ui, "暂时无法获取规则集");
    };
    if list.is_empty() {
        return dashed_note("暂无规则集");
    }
    let rules = ui.rules.get();
    let items = std::rc::Rc::new(list.clone());
    let confirm = ui.confirm_delete_ruleset.get();
    let mut rows = view().gap_2();
    for item in items.iter() {
        let name = string(item, "name").to_owned();
        let is_builtin = item["builtin"] == true;
        let has_url = item["sourceUrl"].as_str().is_some_and(|u| !u.is_empty());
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
        for rule in rules["rules"].as_array().into_iter().flatten().filter(|r| {
            r["type"] == "RULE-SET" && string(r, "payload") == name
        }).take(1) {
            let target = string(rule, "target");
            actions = actions.child(badge(target.to_owned(), target_tone("", target), false));
        }
        {
            let fill = name.clone();
            actions = actions.child(button("引用", false, move || {
                adding.set(true);
                ui.new_rule_type.set("RULE-SET".into());
                ui.new_rule_payload.set(fill.clone());
                ui.message.set(format!(
                    "已填入 RULE-SET 规则 · {fill}，设置目标动作后点击「添加规则」"
                ));
            }));
        }
        if has_url {
            let upd_name = name.clone();
            let upd_label = name.clone();
            actions = actions.child(button("更新", false, move || {
                let path = format!("/api/v1/rulesets/{}/update", upd_name);
                let label = upd_label.clone();
                ui.request(path, json!({}), move |res| {
                    let bytes = res["bytes"].as_u64().unwrap_or(0);
                    let accepted = res["accepted"].as_u64().unwrap_or(0);
                    ui.message.set(format!(
                        "已更新规则集 {label} · {} · 收录 {accepted} 条",
                        fmt_bytes(bytes)
                    ));
                });
            }));
        }
        if !is_builtin {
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
        }
        let mut header_row = view()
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
            );
        if is_builtin {
            header_row = header_row.child(badge("内置", Tone::Blue, false));
        }
        header_row = header_row.child(badge(
            format!("{} 项 · {}", exact + suffix + keyword + v4 + v6 + ports, fmt_bytes(bytes)),
            Tone::Violet,
            false,
        ));
        rows = rows.child(
            view()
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
                        .gap_1()
                        .child(header_row)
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

fn rulesets_card(ui: Ui, adding: Signal<bool>) -> View {
    let compiling = signal(false);
    let source_tab = signal(0u8);
    card()
        .child(plain_header(
            "二进制规则集 (.rrs)",
            "自动将 Clash YAML / sing-box / Surge / QX / v2fly / AdGuard 转为压缩 .rrs",
            Some(button("刷新列表", false, move || ui.refresh())),
        ))
        .child(dynamic(move || rulesets_list(ui, adding)))
        .child(dynamic(move || disclosure(compiling, "+ 添加 / 自动转换规则集")))
        .child(dynamic(move || {
            if compiling.get() {
                ruleset_form(ui, source_tab)
            } else {
                view()
            }
        }))
}

fn ruleset_form(ui: Ui, source_tab: Signal<u8>) -> View {
    let tab = source_tab.get();
    let mut tabs = segment_bar();
    for (id, label) in [(0u8, "远程链接转换"), (1, "主流预设"), (2, "粘贴内容")] {
        tabs = tabs.child(segment(label, tab == id, move || source_tab.set(id)));
    }
    let body = match tab {
        0 => view()
            .gap_2()
            .child(note(
                "输入 Clash YAML / Loyalsoldier / BlackMatrix7 / Surge / QX / sing-box JSON / v2fly / AdGuard / hosts 的 HTTPS 链接，自动下载并编译为精简 .rrs。",
            ))
            .child(field(
                ui.new_ruleset_name,
                "规则集名称（如 cn-full、ads，仅英文/数字/-/_）",
                false,
            ))
            .child(field(
                ui.new_ruleset_url,
                "https://...（支持 YAML / TXT / LIST / JSON / .rrs）",
                false,
            ))
            .child(row().child(button("下载并自动转换为 .rrs", true, move || {
                import_ruleset_url(
                    ui,
                    ui.new_ruleset_name.get_untracked(),
                    ui.new_ruleset_url.get_untracked(),
                )
            }))),
        1 => {
            let mut list = view().gap_1p5().child(note(
                "点击即可自动拉取对应主流规则集并压缩编译为本地 .rrs，之后可在任意规则方案中引用。",
            ));
            for &(name, label, url) in MAINSTREAM_RULESET_PRESETS {
                list = list.child(
                    row()
                        .justify_between()
                        .child(note(label).text_size(px(12.)))
                        .child(button("一键转换", false, move || {
                            import_ruleset_url(ui, name.to_owned(), url.to_owned())
                        })),
                );
            }
            list
        }
        _ => view()
            .gap_2()
            .child(note(
                "粘贴 Clash 文本/YAML、Surge、Quantumult X、sing-box JSON、v2fly geosite、AdGuard 或 hosts 内容，自动编译为精简 .rrs。",
            ))
            .child(field(
                ui.new_ruleset_name,
                "规则集名称（如 cn、ads，仅英文/数字/-/_）",
                false,
            ))
            .child(field(
                ui.new_ruleset_source,
                "粘贴规则集源内容，自动编译为精简 .rrs",
                true,
            ))
            .child(row().child(button("编译并保存 .rrs", true, move || {
                compile_ruleset(ui)
            }))),
    };
    view().gap_2().child(tabs).child(body)
}

fn routes(ui: Ui) -> View {
    let adding = signal(false);
    view().gap_4()
        .child(rule_match_card(ui))
        .child(split_cards(rules_engine_card(ui, adding), rulesets_card(ui, adding)))
}

fn valid_tail_link(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !host.is_empty()
        && !host.contains('@')
        && !rest.contains('\\')
        && nsh_core::open_url::check_url(url).is_ok()
}

fn request_tail_login(ui: Ui, was_running: bool) {
    ui.request_notice(
        "/api/v1/tailscale/login",
        json!({}),
        "正在获取 Tailscale 登录链接…",
        move |v| {
            let error = string(&v, "error");
            if !error.is_empty() {
                ui.message.set(format!("登录失败 · {error}"));
                return;
            }
            let auth = string(&v, "authUrl").to_owned();
            let logged_in = v["loggedIn"] == true || v["backendState"] == "Running";
            if v.is_object() {
                ui.tail.set(v);
            }
            if !auth.is_empty() && !logged_in {
                // Only this explicit user request may launch a browser, never a status refresh.
                if cfg!(windows) && valid_tail_link(&auth) {
                    ui.open_link(auth);
                } else if cfg!(windows) {
                    ui.message.set("登录链接无效，请重试".into());
                } else {
                    ui.message
                        .set("已获取 Tailscale 登录链接，请打开浏览器完成授权".into());
                }
            } else if logged_in {
                ui.message.set(
                    if was_running {
                        "Tailscale 已在线"
                    } else {
                        "Tailscale 已登录"
                    }
                    .into(),
                );
            } else {
                ui.message
                    .set("暂未获取登录链接，请检查网络后刷新或重试".into());
            }
        },
    );
}

fn tailnet(ui: Ui) -> View {
    let search = signal(false);
    let measurements = signal(json!({}));
    view()
        .gap_4()
        .child(dynamic(move || {
            let t = ui.tail.get();
            if t.is_null() || t["readError"].is_string() {
                let info = match t["readError"].as_str() {
                    Some(error) => warning_box(error.to_owned()),
                    None => unavailable(ui, "暂时无法获取 Tailscale 状态"),
                };
                return split_cards(
                    card().child(plain_header("Tailscale", "内置小核 (tsnet)",
                        Some(button("刷新设备", false, move || ui.refresh())))).child(info),
                    card().child(plain_header("出口与路由", "", None)).child(note("暂无路由信息")),
                );
            }
            let enabled = t["enabled"] == true;
            let available = t["available"] == true;
            let backend_state = string(&t, "backendState").to_owned();
            let running = backend_state == "Running";
            let auth_url = string(&t, "authUrl");
            let invalid_link = cfg!(windows) && !auth_url.is_empty() && !valid_tail_link(auth_url);
            let auth_url = if invalid_link { "" } else { auth_url }.to_owned();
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
                } else if !hostname.is_empty() {
                    hostname.clone()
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
            } else if enabled && available {
                actions = actions.child(button(
                    if running { "重新登录" } else { "登录 Tailscale" },
                    !running,
                    move || request_tail_login(ui, running),
                ));
            }
            let live_status = ui.status.get();
            let tailscale_only = live_status["tailscaleOnly"] == true;
            if !tailscale_only {
                actions = actions.child(button("仅 Tailscale 模式", false, move || {
                    ui.request(
                        "/api/v1/profiles/tailscale",
                        json!({"activate": true}),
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
                .child(plain_header(if enabled && available && running { "已连接 Tailnet" } else { "Tailscale" },
                    "内置小核 (tsnet)",
                    Some(row()
                        .child(badge(state_label, tone, false))
                        .child(button("刷新设备", false, move || ui.refresh()))),
                ))
                .child(headline(title));
            if enabled {
                let mut facts = row();
                if !ips.is_empty() {
                    facts = facts.child(badge(ips, Tone::Sky, false));
                }
                if !socks.is_empty() {
                    facts = facts.child(badge(format!("SOCKS5 {socks}"), Tone::Slate, false));
                }
                if !magic_suffix.is_empty() {
                    facts = facts.child(badge(format!("MagicDNS · {magic_suffix}"), Tone::Violet, false));
                }
                c = c.child(facts);
            }
            if !enabled && let Some(error) = t["error"].as_str() {
                c = c.child(warning_box(error.to_owned()));
            } else if enabled && !running && invalid_link {
                c = c.child(warning_box("登录链接无效，请重新登录。"));
            } else if enabled && !available {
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
                    "当前为「仅 Tailscale」模式：内置小核已选择出口节点，普通流量按运行模式与路由规则经出口节点或直连，订阅节点不参与。到「订阅」页把其他配置设为当前即可切回代理模式并自动停用小核。"
                } else {
                    "当前为「仅 Tailscale」模式：未选择出口节点时，只有 Tailscale 网段与 *.ts.net 走内置小核，其余流量直连。在下方设备列表把带「出口」能力的设备设为出口节点后，普通流量即可按运行模式与路由规则经出口节点；到「订阅」页把其他配置设为当前即可切回代理模式并自动停用小核。"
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
            if !enabled {
                return split_cards(c, card().child(plain_header("出口与路由", "", None))
                    .child(note("开启内置小核后可配置出口节点和子网路由。")));
            }
            let mut controls = row().child(badge("tsnet", Tone::Sky, false));
            if !exit_node.is_empty() || exit_label != "未设置" {
                controls = controls.child(button("清除出口节点", false, move || {
                    update_tail_route(ui, json!({"exitNode": ""}));
                }));
            }
            let routes = card()
                .child(plain_header("出口与路由", "", Some(controls)))
                .child(detail_row("当前出口节点", exit_label))
                .child(row().justify_between()
                    .child(note("接收子网路由"))
                    .child(button(if accept_routes { "已开启 · 关闭" } else { "已关闭 · 开启" }, accept_routes, move || {
                        update_tail_route(ui, json!({"acceptRoutes": !accept_routes}));
                    })))
                .child(detail_row("通告子网", if advertised.is_empty() { "—".into() } else { advertised }))
                .child(note("自动分流：100.64.0.0/10 · fd7a:115c:a1e0::/48 · *.ts.net"));
            split_cards(c, routes)
        }))
        .child(card()
        .child(dynamic(move || {
            if search.get() && ui.tail.get()["backendState"] == "Running" {
                view().child(field(ui.devices, "搜索设备、系统或地址", false))
            } else {
                view()
            }
        }))
        .child(dynamic(move || {
            let t = ui.tail.get();
            let narrow = window().width < px(900.);
            let mut list = view().gap_2();
            if t.is_null() || t["readError"].is_string() {
                return list.child(plain_header("Tailnet 设备", "", None)).child(note("暂无设备数据"));
            }
            let auth_pending = t["enabled"] == true
                && !string(&t, "authUrl").is_empty()
                && t["backendState"] != "Running";
            if t["enabled"] != true || t["backendState"] != "Running" {
                return list.child(plain_header("Tailnet 设备", "", None)).child(dashed_note(
                    if auth_pending || (t["enabled"] == true && t["backendState"] == "NeedsLogin") {
                        "完成登录授权后可查看 Tailnet 设备。"
                    } else {
                        "开启内置 Tailscale 小核并完成登录后，可在此搜索、复制地址与测试设备。"
                    },
                ));
            }
            let q = if search.get() { ui.devices.get().trim().to_lowercase() } else { String::new() };
            let measured = measurements.get();
            let mut count = 0;
            let local = t.get("self").filter(|p| p.is_object());
            let mut peers: Vec<_> = local.into_iter()
                .chain(t["peers"].as_array().into_iter().flatten().filter(|p| {
                    p["self"] != true && (string(p, "ip").is_empty() || p["ip"] != t["self"]["ip"])
                })).collect();
            peers.sort_by_key(|p| (p["self"] != true, p["online"] != true, p["exitNode"] != true));
            let online_count = peers.iter().filter(|p| p["online"] == true).count();
            list = list.child(plain_header("Tailnet 设备",
                format!("{online_count} 台在线 · 共 {} 台", peers.len()), Some(disclosure(search, "搜索设备"))));
            if !narrow {
                list = list.child(table_line()
                    .child(table_cell("设备名 / 角色", ""))
                    .child(table_cell("Tailscale IP / 系统", ""))
                    .child(view().w(px(96.)).child(note("连接方式")))
                    .child(view().w(px(210.)).child(note("出口节点 / 操作"))));
            }
            for p in peers {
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
                let selected = p["exitNode"] == true;
                let mut role = if own {
                    format!("本机 · {}", string(p, "fqdn"))
                } else if selected {
                    "当前出口".to_owned()
                } else if p["exitNodeOption"] == true {
                    "支持 Exit Node".to_owned()
                } else {
                    string(p, "fqdn").to_owned()
                };
                for subnet in p["subnets"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                    role.push_str(&format!(" · {subnet}"));
                }
                let path = if own { "本机" } else if !online { "离线" }
                    else if !string(p, "curAddr").is_empty() { "直连" }
                    else if p["active"] == true && !string(p, "relay").is_empty() { "DERP" }
                    else { "在线" };
                let mut connection = view().w(px(96.)).gap_1()
                    .child(badge(path, if online { Tone::Green } else { Tone::Slate }, false));
                if online && !own {
                    if let Some(last) = measured[address.as_str()].as_str() {
                        connection = connection.child(note(last.to_owned()));
                    }
                }
                let device = table_line()
                    .bg(move || if selected { tone_bg(Tone::Sky).opacity(0.10) } else { token_color("surface") })
                    .child(table_cell(&name, &role))
                    .child(table_cell(&address, string(p, "os")))
                    .child(connection);
                let mut actions = row();
                if !address.is_empty() {
                    let address = address.clone();
                    actions = actions.child(button("复制", false, move || {
                        ui.copy(address.clone())
                    }));
                }
                if !own && online && (!ip.is_empty() || !ipv6.is_empty()) {
                    let target = if ip.is_empty() { ipv6 } else { ip };
                    let label_ip = target.clone();
                    actions = actions.child(button("测试", false, move || {
                        let ip = target.clone();
                        let label = label_ip.clone();
                        ui.request(
                            "/api/v1/tailscale/ping",
                            json!({"target": ip, "ip": ip}),
                            move |v| {
                                let latency = v["latencyMs"].as_f64().filter(|_| v["ok"] != false);
                                if let Some(mut values) = measurements.try_get() {
                                    values[label.as_str()] = match latency {
                                        Some(ms) => json!(format!("上次 {ms:.1} ms")),
                                        None => json!("测试失败"),
                                    };
                                    measurements.try_set(values);
                                }
                                ui.message.set(match latency {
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
                if !own && (selected || (online && p["exitNodeOption"] == true && !exit_ip.is_empty())) {
                    actions = actions.child(button(if selected { "取消出口" } else { "设为出口" }, selected, move || {
                        let value = if selected { "" } else { exit_ip.as_str() };
                        update_tail_route(ui, json!({"exitNode": value}));
                    }));
                }
                list = if narrow {
                    list.child(device).child(actions)
                } else {
                    list.child(device.child(actions.w(px(210.))))
                };
            }
            if count == 0 {
                list.child(dashed_note("未找到设备"))
            } else {
                list
            }
        })))
}

fn update_tail_route(ui: Ui, change: Value) {
    ui.request("/api/v1/tailscale/config", change, move |v| {
        let error = string(&v, "error");
        if error.is_empty() {
            ui.tail.set(v);
            ui.message.set("已更新出口与路由".into());
        } else {
            ui.message.set(format!("更新失败 · {error}"));
        }
    });
}

fn table_line() -> View {
    view().flex_row().items_center().gap_2().px_2().py_2()
        .border_b(px(1.)).border_b_color(|| theme().border.opacity(0.6))
}

fn table_cell(title: &str, subtitle: &str) -> View {
    let mut cell = view().flex_1().min_w(px(0.)).gap_1().child(
        text(if title.is_empty() { "—" } else { title }.to_owned())
            .text_size(px(12.)).font_weight(FontWeight::MEDIUM)
            .text_color(|| theme().foreground).truncate(),
    );
    if !subtitle.is_empty() {
        cell = cell.child(note(subtitle.to_owned()).truncate());
    }
    cell
}

fn connections(ui: Ui) -> View {
    let tools = signal(false);
    card()
        .child(dynamic(move || {
            let data = ui.connections.get();
            let count = data["connections"].as_array().map(|items| format!("{} 条", items.len())).unwrap_or_default();
            let label = if ui.conn_filter.get().trim().is_empty() { "工具" } else { "工具 · 已筛选" };
            plain_header("实时活动连接", count, Some(row()
                .child(disclosure(tools, label))
                .child(button("断开全部", false, move || ui.confirm_close_conns.set(true)))))
        }))
        .child(dynamic(move || if tools.get() { connection_tools(ui) } else { view() }))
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
        }))
        .child(dynamic(move || {
            let status = ui.status.get();
            if let Some(error) = status["readError"].as_str() {
                return warning_box(error.to_owned());
            }
            if status.is_null() || (status["coreState"] == "running" && ui.connections.get().is_null()) {
                return dashed_note("暂无连接数据");
            }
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
            let total = all.len();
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
            let expanded = tools.get();
            let mut list = view().gap_1();
            if expanded || filtered.len() != total {
                list = list.child(note(format!("显示 {} / {total} 条", filtered.len())));
            }
            for conn in filtered {
                let id = conn["id"].as_u64();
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
                let line = table_line()
                    .child(table_cell(&target, if expanded { &source } else { "" }))
                    .child(table_cell(&outbound, if expanded { &rule } else { "" }))
                    .child(net_badge);
                list = list.child(line);
                if expanded {
                    let mut details = row().justify_between().child(note(format!("↑ {} · ↓ {}",
                        fmt_bytes(upload), fmt_bytes(download))));
                    if let Some(id) = id {
                        details = details.child(button("断开", false, move || ui.close_connection(id)));
                    }
                    list = list.child(details);
                }
            }
            list
        }))
}

fn connection_tools(ui: Ui) -> View {
    view().gap_2().child(note("每 6 秒刷新 · 按连接建立时间倒序"))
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
            if status.is_null() || status["readError"].is_string() || (conns.is_null() && status["coreState"] == "running") {
                return dashed_note("暂无连接统计");
            }
            table_line()
                .child(table_cell(&format!("{active} 条"), &format!("活动连接 · {shards} 分片")))
                .child(table_cell(&format!("↑ {}/s", fmt_bytes(up_speed)),
                    &format!("累计上传 {}", fmt_bytes(up_total))))
                .child(table_cell(&format!("↓ {}/s", fmt_bytes(down_speed)),
                    &format!("累计下载 {}", fmt_bytes(down_total))))
        }))
        .child(field(ui.conn_filter, "筛选目标、来源、出站、规则或协议", false))
        .child(row()
            .child(button("清除筛选", false, move || ui.conn_filter.set(String::new())))
            .child(button("刷新", false, move || ui.refresh_connections())))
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
                    || string(entry, "source").to_lowercase().contains(&needle)
                    || string(entry, "message").to_lowercase().contains(&needle))
        })
        .collect();
    entries.reverse();
    entries.truncate(200);
    entries
}

fn log_clock(entry: &Value) -> String {
    let Some(ms) = entry["ts"].as_u64() else { return "--:--:--".into() };
    let s = ms / 1000;
    format!("{:02}:{:02}:{:02}", s / 3600 % 24, s / 60 % 60, s % 60)
}

fn logs(ui: Ui) -> View {
    // The daemon returns the oldest entries first. Fetch the tail only if
    // the regular 200-entry poll stops short of the advertised last ID.
    let tail = signal((0_u64, Value::Null));
    effect(move || {
        let snapshot = ui.logs.get();
        let last = snapshot["lastId"].as_u64().unwrap_or(0);
        let end = snapshot["entries"].as_array().and_then(|a| a.last())
            .and_then(|e| e["id"].as_u64());
        if end.is_some_and(|id| id < last) {
            spawn(async move {
                let path = format!("/api/v1/logs?after={}&limit=200", last.saturating_sub(200));
                if let Ok(data) = backend::get(&path).await {
                    if ui.logs.get_untracked()["lastId"] == last && !ui.logs_paused.get_untracked() {
                        tail.try_set((last, data));
                    }
                }
            });
        }
    });
    let current = move || {
        let snapshot = ui.logs.get();
        let (for_id, recent) = tail.get();
        if snapshot["lastId"] == for_id && recent.is_object() && snapshot["entries"].as_array().is_some_and(|a| !a.is_empty()) {
            recent
        } else {
            snapshot
        }
    };
    let tools = signal(false);
    card()
        .child(dynamic(move || {
            let paused = ui.logs_paused.get();
            let filtered = ui.logs_level.get() != "all" || !ui.logs_query.get().trim().is_empty();
            let state = if paused { "已暂停拉取" } else if ui.status.get()["readError"].is_string() { "未连接" } else { "实时输出" };
            plain_header("内核日志", state, Some(disclosure(tools, if filtered { "工具 · 已筛选" } else { "工具" })))
        }))
        .child(dynamic(move || {
            if !tools.get() { return view(); }
            view().gap_2().child(note("每 6 秒刷新 · UTC · 最新在上"))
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
            .child(field(ui.logs_query, "搜索来源或日志内容", false))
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
                    .child(button("复制筛选结果", false, move || {
                        let entries = filtered_logs(
                            &current(),
                            &ui.logs_level.get_untracked(),
                            &ui.logs_query.get_untracked(),
                        );
                        let text = entries
                            .iter()
                            .map(|entry| {
                                format!(
                                    "[{} UTC] {} {}: {}",
                                    log_clock(entry),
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
            )
        }))
        .child(dynamic(move || {
            let logs = current();
            let entries = filtered_logs(&logs, &ui.logs_level.get(), &ui.logs_query.get());
            let mut panel = view().rounded(px(10.)).bg(|| theme().muted).p_3().gap_2();
            if let Some(error) = ui.status.get()["readError"].as_str() {
                panel = panel.child(warning_box(error.to_owned()));
            }
            if entries.is_empty() {
                return panel.child(note(if logs.is_null() { "暂无日志数据" } else { "暂无匹配日志" }));
            }
            let mut list = view().gap_1();
            let long = entries.len() > 16;
            for entry in entries {
                let line = format!("[{}] {:5} {}  {}", log_clock(&entry),
                    string(&entry, "level").to_uppercase(), string(&entry, "source"), string(&entry, "message"));
                list = list.child(text(line).font_family("Menlo, Consolas, monospace")
                    .text_size(px(12.)).text_color(|| theme().foreground));
            }
            if long {
                panel.child(scroll().key("kernel-logs").h(px(410.)).child(list))
            } else {
                panel.child(list)
            }
        }))
}

fn connectivity(ui: Ui) -> View {
    let custom = signal(false);
    view()
        .gap_4()
        .child(dynamic(move || {
            let status = ui.status.get();
            if let Some(error) = status["readError"].as_str() {
                warning_box(error.to_owned())
            } else if status["coreState"] == "running" || status.is_null() {
                view()
            } else {
                warning_box("核心未运行：此时测试会返回「核心未运行」，请先在仪表盘启动核心。")
            }
        }))
        .child(dynamic(move || {
            let targets = ui.conn_targets.get();
            let results = ui.conn_results.get();
            let busy = ui.conn_busy.get();
            let list = targets["targets"].as_array().map(Vec::as_slice).unwrap_or_default();
            let measured = list.iter().filter(|t| {
                !matches!(string(&results[string(t, "id")], "status"), "" | "testing")
            }).count();
            let c = card().child(plain_header("HTTP 连通性测试",
                format!("已测 {measured} / {} · 经当前代理", list.len()),
                Some(button(if busy { "测试中…" } else { "重新测试" }, true, move || {
                    if ui.conn_busy.get_untracked() { return; }
                    let targets = ui.conn_targets.get_untracked();
                    let results = ui.conn_results.get_untracked();
                    let ids = targets["targets"].as_array().into_iter().flatten()
                        .filter_map(|t| t["id"].as_str()).collect::<Vec<_>>();
                    if ids.iter().any(|id| results[*id]["status"] == "testing") {
                        ui.message.set("请等待单项测试完成".into());
                        return;
                    }
                    ui.conn_results.update(|map| {
                        for id in ids { map[id] = Value::Null; }
                    });
                    ui.probe_connectivity_all();
                })),
            ));
            if list.is_empty() {
                return c.child(dashed_note(if targets.is_null() { "暂时无法获取测试目标" } else { "暂无测试目标" }));
            }
            let mut rows = view().gap_1();
            for target in list {
                let id = string(target, "id").to_owned();
                let result = &results[id.as_str()];
                let status = string(result, "status");
                let label = match status {
                    "testing" => "测试中…",
                    "" if busy => "等待结果",
                    _ => conn_status_label(status),
                };
                let mut detail = String::new();
                if let Some(code) = result["httpStatus"].as_u64().filter(|n| *n > 0) {
                    detail = format!("HTTP {code}");
                }
                if let Some(ms) = result["latencyMs"].as_u64().filter(|n| *n > 0 || !detail.is_empty()) {
                    if !detail.is_empty() { detail.push_str(" · "); }
                    detail.push_str(&format!("{ms} ms"));
                }
                let mut line = table_line()
                    .child(table_cell(string(target, "url"), string(target, "name")))
                    .child(table_cell(&detail, string(result, "detail")))
                    .child(badge(label, conn_status_tone(status), false));
                if !busy && status != "testing" && !id.is_empty() {
                    line = line.child(button(if status.is_empty() { "测试" } else { "重测" }, false, move || {
                        if ui.conn_busy.get_untracked() || ui.conn_results.get_untracked()[id.as_str()]["status"] == "testing" {
                            return;
                        }
                        ui.conn_results.update(|map| map[id.as_str()] = json!({"status": "testing"}));
                        ui.probe_connectivity_one(id.clone(), json!({"id": id}));
                    }));
                }
                rows = rows.child(line);
            }
            c.child(rows)
        }))
        .child(row().child(dynamic(move || disclosure(custom, "自定义 HTTPS 测试"))))
        .child(dynamic(move || if custom.get() { custom_probe(ui) } else { view() }))
}

fn custom_probe(ui: Ui) -> View {
    card().child(note("经当前代理请求"))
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
                        if ui.conn_results.get_untracked()["custom"]["status"] == "testing" {
                            return;
                        }
                        ui.conn_results.update(|map| {
                            map["custom"] = json!({"status": "testing", "url": url});
                        });
                        ui.probe_connectivity_one("custom".into(), json!({"url": url}));
                    })),
            )
            .child(dynamic(move || {
                let results = ui.conn_results.get();
                let result = &results["custom"];
                if !result.is_object() || string(result, "status").is_empty() {
                    return dashed_note("输入 HTTPS 地址后点击「测试此地址」查看连通性与耗时");
                }
                if result["status"] == "testing" {
                    return dashed_note(format!("正在测试 {}", string(result, "url")));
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
            }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_login_only_accepts_web_links_without_credentials() {
        assert!(valid_tail_link("https://login.tailscale.com/a/abc?x=1&y=2"));
        assert!(valid_tail_link("http://127.0.0.1:8080/login"));
        for bad in [
            "",
            "file:///test",
            "javascript:alert(1)",
            "https:///a",
            "https://me@example.com/",
            "https://example.com/\n",
            "https://example.com:bad/",
        ] {
            assert!(!valid_tail_link(bad));
        }
    }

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
