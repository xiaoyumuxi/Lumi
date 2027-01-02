//! Overview page.
use super::*;

pub(super) fn dashboard(ui: Ui) -> View {
    let status = ui.status.get();
    if is_desktop() && let Some(error) = &status.read_error {
        let hint = if cfg!(windows) {
            "暂时无法读取订阅和节点，无需重新导入。请从开始菜单打开 Lumi，或运行 Lumi.exe 后重试。"
        } else {
            "暂时无法读取订阅和节点，无需重新导入。请重新打开 Lumi 后重试。"
        };
        let panel = card().p(px(24.)).gap_3()
            .child(headline("无法读取 Lumi 后台状态"))
            .child(note(hint))
            .child(warning_box(error.clone()))
            .child(row().child(button("重新连接", true, move || ui.refresh())));
        return with_network_health(panel, ui, &status);
    }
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
        .child(overview::egress(ui).col_span(span(6,12)))
        .child(quick_nodes_card(ui, &status, span(6, 12)))
        .child(tailscale_card(ui, &tail, 12))
}

pub(super) fn dashboard_header(title: &str, subtitle: impl Into<String>, actions: View) -> View {
    let subtitle = subtitle.into();
    let mut heading = view().flex_row().items_center().gap_2().flex_1().min_w(px(0.))
        .child(headline(title).text_size(px(13.)).truncate());
    if !subtitle.is_empty() {
        heading = heading.child(note(subtitle).text_size(px(11.)).truncate());
    }
    view().flex_row().items_center().gap_2().child(heading).child(actions)
}

pub(super) fn dashboard_link(label: &str, click: impl Fn() + 'static) -> View {
    view().px_1().py(px(2.)).hover(|s| s.opacity(0.8)).active(|s| s.opacity(0.6))
        .on_press(click).child(note(label).font_weight(FontWeight::MEDIUM))
}

pub(super) fn active_strip(ui: Ui, status: &Core, span: u16) -> View {
    let state = status.core_state;
    let running = status.running();
    let name = status.selected_node.as_str();
    let read_error = text_of(&status.read_error);
    let last_error = text_of(&status.last_error);
    let settings = status.settings();
    let (state_label, state_tone) = match state {
        _ if !read_error.is_empty() => ("读取失败", Tone::Red),
        CoreState::Running => ("运行中", Tone::Green),
        CoreState::Stopped => ("未运行", Tone::Slate),
        CoreState::Error => ("连接异常", Tone::Red),
        CoreState::Restarting => ("重启中", Tone::Amber),
        _ if status.loading() => ("读取中", Tone::Slate),
        _ => ("服务不可用", Tone::Amber),
    };
    let started = status.started_at.unwrap_or(0);
    let uptime = fmt_uptime(running, started);
    let port = settings.mixed_port
        .map(|p| format!("127.0.0.1:{p}"))
        .unwrap_or_else(|| "—".into());
    let mode_key = status.mode().to_owned();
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
    let action_btn = if status.loading() || !read_error.is_empty() {
        button("刷新状态", true, move || ui.refresh())
    } else if running {
        button("断开", true, move || ui.toggle_core()).bg(|| tone_bg(Tone::Red))
    } else if matches!(state, CoreState::Stopped | CoreState::Error) {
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
    with_network_health(card_view, ui, status)
}

// NSH treats an unknown route as online. A definite loss of the default
// route is independent of the last worker snapshot and notification settings.
pub(super) fn home_network_warning(online: bool, status: &Status) -> Option<&'static str> {
    let offline = "网络已断开，请重新连接，或切换 Wi-Fi、手机热点";
    if !online {
        return Some(offline);
    }
    if !status.running() || status.busy {
        return None;
    }
    let health = status.network_health.as_ref()?;
    match health.state.as_str() {
        "local_offline" => Some(offline),
        "unknown" | "exit_unknown" if health.direct_ms.is_none() && health.vpn_ms.is_none() => {
            Some("直连和代理检测均未收到响应，可切换 Wi-Fi 或手机热点后重试")
        }
        _ => None,
    }
}

pub(super) fn with_network_health(card: View, ui: Ui, status: &Core) -> View {
    let online = nsh_core::element::network().online();
    let hint = home_network_warning(online, status);
    if !online || !status.running() || status.busy || status.loading()
        || !text_of(&status.read_error).is_empty() || !text_of(&status.last_error).is_empty()
    {
        if let Some(message) = hint {
            return card.child(warning_box(message).role(AccessibilityRole::Alert).label(message));
        }
        return card;
    }
    let mut card = card;
    if is_desktop() && status.tailscale_exit_node
        && let Some(msg) = ui.tail.with(|t| state::exit_warning(t).map(str::to_owned))
    {
        card = card.child(warning_box(format!("{msg}  ›"))
            .role(AccessibilityRole::Button).label(msg).on_press(move || ui.navigate(3)));
    }
    let Some(health) = &status.network_health else { return card };
    if let Some(message) = hint.or_else(|| health.warning()) {
        let tab = match health.state.as_str() {
            "vpn_down" | "vpn_slow" => 1,
            "exit_down" | "exit_slow" | "forwarding_error" => 3,
            _ => 7,
        };
        card = card.child(
            warning_box(format!("{message}  ›"))
                .role(AccessibilityRole::Button)
                .label(message)
                .on_press(move || ui.navigate(tab)),
        );
    }
    if let Some(times) = first_response_label(health) {
        card = card.child(note(times));
    }
    card
}

// Both home screens also show the manual, warmed-up node test separately.
pub(super) fn first_response_label(health: &lumi_types::NetworkHealth) -> Option<String> {
    match health.state.as_str() {
        "exit_healthy" | "exit_slow" => Some(format!(
            "首次响应 · 直连 {} ms · Tailscale 出口 {} ms",
            health.direct_ms?, health.vpn_ms?
        )),
        "healthy" | "local_slow" | "vpn_slow" => Some(format!(
            "首次响应 · 直连 {} ms · VPN {} ms",
            health.direct_ms?, health.vpn_ms?
        )),
        _ => None,
    }
}

pub(super) fn sub_card(ui: Ui, status: &Core, profiles: &Profiles, span: u16) -> View {
    let active_id = status.active_profile_id.as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| profiles.active_profile_id.as_deref())
        .unwrap_or("");
    let profile = active_profile(profiles, active_id);
    let format = profile
        .map(|p| p.format.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("—")
        .to_owned();
    let tailscale_only = status.tailscale_only;
    let is_ts_profile = profile.is_some_and(|p| p.is_tailscale());
    let name = if tailscale_only || is_ts_profile {
        if status.tailscale_exit_node {
            "仅 Tailscale · 出口节点".to_owned()
        } else {
            "仅 Tailscale · 直连".to_owned()
        }
    } else {
        profile
            .map(|p| p.name.as_str())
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
            .child(note("只连接 Tailscale 网络，不使用代理节点。"))
            .child(row().justify_between()
                .child(badge("Tailscale", Tone::Blue, false))
                .child(button("选择出口节点", false, move || ui.navigate(3))));
    } else if let Some(p) = profile {
        c = c.child(profile_usage(p));
        let mut footer = row().justify_between();
        if let Some((label, tone)) = expire_status(p.expire.unwrap_or_default()) {
            footer = footer.child(badge(label, tone, false));
        } else {
            footer = footer.child(note(if p.has_url { "可手动更新" } else { "本地配置" }));
        }
        c = c.child(footer.child(badge(format, Tone::Blue, false)));
    } else if !tailscale_only {
        c = c.child(note("导入并启用订阅后可查看用量。"));
    }
    c
}

pub(super) fn profile_usage(p: &Profile) -> View {
    let used = p.used;
    let total = p.total.filter(|v| *v > 0);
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

pub(super) fn traffic_card(ui: Ui, status: &Core, span: u16) -> View {
    let history = ui.traffic_history.get();
    let running = status.running();
    let valid = running && status.download_speed.is_some() && status.upload_speed.is_some();
    let recent = &history[history.len().saturating_sub(24)..];
    // Inactive polls also produce (0, 0); keep idle samples only after traffic starts.
    let first = recent.iter().position(|&sample| sample != (0, 0)).unwrap_or(recent.len());
    let samples = if valid { &recent[first..] } else { &[] };
    let peak = samples.iter().map(|&(up, down)| up.max(down)).max().unwrap_or(1);
    let mut chart = String::from(r#"<svg xmlns="http://www.w3.org/2000/svg" width="552" height="112" viewBox="0 0 552 112" preserveAspectRatio="none">"#);
    chart.push_str(r##"<path d="M0 27H552 M0 65H552" fill="none" stroke="#94a3b8" stroke-opacity="0.22" stroke-dasharray="3 4"/><path d="M0 103H552" stroke="#94a3b8" stroke-opacity="0.2"/>"##);
    let mut legend = row();

    for (down, label, token) in [
        (true, "下行", "down"),
        (false, "上行", "up"),
    ] {
        let color = match (down, dark()) {
            (true, false) => "#2563eb",
            (true, true) => "#4f8cff",
            (false, false) => "#64748b",
            (false, true) => "#94a3b8",
        };
        legend = legend.child(view().size(px(7.)).rounded(px(4.)).bg(move || token_color(token)))
            .child(note(label));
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
        .child(svg(nsh_core::element::ImageSrc::svg_markup(&chart)).w_full().h(px(112.)))
        .child(overview::metrics(ui,status,false))
}

pub(super) fn status_row_card(ui: Ui, status: &Core) -> View {
    let expanded = ui.status_open.get();
    let version = status.version.as_str();
    let engine = match status.engine.as_str() {
        "rill" => "Rill (Rust)",
        "" => "—",
        other => other,
    };
    let dns = match status.fake_ip.or(status.settings().fake_ip) {
        Some(true) => match status.settings().dns.as_ref().map_or("", |dns| text_of(&dns.fake_ip_range)) {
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
    let count = |n: Option<u64>| n.map(|v| v.to_string()).unwrap_or_else(|| "—".into());
    fn network_row(label: &str, value: impl Into<String>) -> View {
        detail_row(label, value).min_h(px(34.)).border_b(px(1.))
            .border_b_color(|| theme().border.opacity(0.7))
    }
    let connections = status.active_connections.map(|v| format!("{v} 条"))
        .unwrap_or_else(|| "—".into());
    let mut c = card().p(px(19.)).min_h(px(270.)).gap(px(0.))
        .child(dashboard_header("内核与网络", "", row()
            .child(note(if version.is_empty() { "—".into() } else { format!("v{version}") }))
            .child(icon(if expanded { Icon::ChevronDown } else { Icon::ChevronRight }, 14., || theme().muted_foreground))).pb_2()
            .on_press(move || ui.status_open.update(|v| *v = !*v)))
        .child(network_row("内核引擎", engine))
        .child(network_row("活动连接", connections).on_press(move || ui.navigate(5)))
        .child(network_row("DNS 模式", dns))
        .child(network_row("Tailscale", online).on_press(move || ui.navigate(3)))
        .child(network_row("内存占用", status.memory_bytes.map(fmt_bytes).unwrap_or_else(|| "—".into()))
            .border_b(px(if expanded { 1. } else { 0. })));
    if expanded {
        c = c.child(network_row("任务 / 分片 / PID", format!("{} / {} / {}",
            count(status.active_inbound_tasks), count(status.shards), count(status.worker_pid.map(u64::from)))))
            .child(network_row("守护重启", count(status.restart_count.map(u64::from))))
            .child(network_row("混合端口", status.settings().mixed_port
                .map(|v| format!("127.0.0.1:{v}")).unwrap_or_else(|| "—".into())))
            .child(detail_row("运行时长", fmt_uptime(status.running(),
                status.started_at.unwrap_or_default())).min_h(px(34.)));
    }
    c
}

pub(super) fn tailscale_card(ui: Ui, t: &Value, span: u16) -> View {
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
        c = c.child(note("正在读取 Tailscale 状态…"));
    } else if let Some(e) = t["readError"].as_str().or_else(|| t["error"].as_str()) {
        c = c.child(warning_box(e.to_owned()));
    } else if !enabled {
        c = c.child(dashed_note(
            "未开启。开启后不用另装客户端，就能访问你的 Tailscale 设备，其他流量照常走代理。",
        ));
    } else if !available {
        let msg = t["error"]
            .as_str()
            .or_else(|| t["message"].as_str())
            .unwrap_or("未找到内置的 Tailscale 组件");
        c = c.child(warning_box(msg.to_owned()));
    } else if needs_login || (!auth_url.is_empty() && !running) {
        c = c.child(warning_box(
            "需要登录 Tailscale，请到 Tailscale 页完成登录。",
        ));
    } else if running {
        let mut peers: Vec<_> = t["self"].as_object().map(|_| &t["self"]).into_iter()
            .chain(t["peers"].as_array().into_iter().flatten()).collect();
        if peers.is_empty() { peers.extend(t["devices"].as_array().into_iter().flatten()); }
        peers.sort_by_key(|p| (p["self"] != true, p["exitNode"] != true, p["online"] != true));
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
            } else if peer["exitNode"] == true && !string(peer, "curAddr").is_empty() {
                ("出口直连", Tone::Green)
            } else if peer["relayed"] == true {
                (if peer["exitNode"] == true { "出口中继" } else { "中继" }, Tone::Amber)
            } else if peer["exitNode"] == true {
                ("出口", Tone::Sky)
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
            "正在启动，可到 Tailscale 页查看详情。",
        ));
    }
    c
}

pub(super) fn conn_status_tone(status: &str) -> Tone {
    match status {
        "ok" => Tone::Green,
        "http_error" => Tone::Amber,
        "timeout" | "failed" => Tone::Red,
        _ => Tone::Slate,
    }
}

pub(super) fn conn_status_label(status: &str) -> &'static str {
    match status {
        "ok" => "连通",
        "http_error" => "HTTP 异常",
        "timeout" => "超时",
        "failed" => "失败",
        "stopped" => "未连接",
        _ => "待测",
    }
}

pub(super) fn conn_result_summary(result: &Value) -> String {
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

pub(super) fn delay_result_badge(delay: &Value) -> Option<View> {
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

pub(super) fn delay_badge(delay: &Value, node: &str) -> Option<View> {
    if node.is_empty() || !delay.is_object() || string(delay, "node") != node {
        return None;
    }
    delay_result_badge(delay)
}

pub(super) fn node_delay_result<'a>(node_delays: &'a Value, node: &str) -> Option<&'a Value> {
    if node.is_empty() {
        return None;
    }
    node_delays.get(node).filter(|v| v.is_object())
}

pub(super) fn node_delay_badge(node_delays: &Value, node: &str) -> Option<View> {
    node_delay_result(node_delays, node).and_then(delay_result_badge)
}

pub(super) fn quick_nodes_card(ui: Ui, status: &Core, span: u16) -> View {
    let data = ui.nodes.get();
    let mut nodes: Vec<Value> = data["nodes"].as_array().cloned().unwrap_or_default();
    let selected = {
        let from_status = status.selected_node.as_str();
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
    if status.tailscale_only {
        return card().col_span(span).p(px(19.)).gap_2()
            .child(headline("仅 Tailscale"))
            .child(note("此模式不使用普通代理节点，可在 Tailscale 中管理设备与出口。"))
            .child(row().child(button("管理设备与出口", false, move || ui.navigate(3))));
    }
    if nodes.is_empty() {
        c = c.child(dashed_note(if status.loading() || !data["nodes"].is_array() {
            "暂未读取到节点列表。"
        } else { "还没有节点，请先在「订阅」页添加订阅。" }));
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
                    actions = actions.child(note("—"));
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
