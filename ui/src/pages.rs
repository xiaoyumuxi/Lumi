use super::*;

mod activity;
mod connectivity;
mod dashboard;
mod mobile;
mod nodes;
mod overview;
mod profile_dialogs;
mod rules;
mod settings;
mod subscription;
mod tailnet;

use activity::*;
use connectivity::*;
use dashboard::*;
use nodes::*;
use profile_dialogs::profile_layer;
use settings::*;
use subscription::*;
use tailnet::*;
use state::ProfileLayer;
pub(crate) use mobile::toggle_vpn;
pub(crate) use profile_dialogs::valid_profile_id;
pub(crate) use subscription::injection_choice;


fn string<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

/// Applies a `{ok, tunService, status}` service install/uninstall response and
/// reports the outcome in the status bar.
fn apply_tun_service_result(ui: Ui, data: Value, ok_message: &'static str) {
    ui.tun_service.set(read(data["tunService"].clone()));
    ui.set_status(data["status"].clone());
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


/// Zero-downtime mode switch buttons shared by the dashboard and settings.
/// Mode switch for windows too narrow for the one in the top bar.
fn mode_switch_row(ui: Ui, current: &str) -> View {
    let mut bar = segment_bar();
    for (key, label) in [("rule", "规则"), ("global", "全局"), ("direct", "直连")] {
        bar = bar.child(segment(label, current == key, move || ui.set_mode(key)));
    }
    row().child(bar)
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
        4 => rules::page(ui),
        5 => connections(ui),
        6 => logs(ui),
        7 => connectivity(ui),
        _ => settings(ui),
    }
}

fn mobile(ui: Ui, tab: usize) -> View {
    mobile::screen(ui, tab)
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
    match ui.status.get().read_error.as_deref() {
        Some(error) => warning_box(error.to_owned()),
        None => dashed_note(fallback),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_shows_first_response_only_for_comparable_measurements() {
        let mut health = lumi_types::NetworkHealth {
            state: "vpn_slow".into(),
            direct_ms: Some(40),
            vpn_ms: Some(1290),
        };
        assert_eq!(first_response_label(&health).as_deref(), Some("首次响应 · 直连 40 ms · VPN 1290 ms"));
        health.state = "exit_slow".into();
        assert_eq!(first_response_label(&health).as_deref(), Some("首次响应 · 直连 40 ms · Tailscale 出口 1290 ms"));
        health.state = "unknown".into();
        assert_eq!(first_response_label(&health), None);
        health.state = "local_slow".into();
        health.vpn_ms = None;
        assert_eq!(first_response_label(&health), None);
    }

    #[test]
    fn home_network_hint_follows_the_route_even_without_a_worker() {
        let mut status = Status::default();
        assert!(home_network_warning(false, &status).unwrap().contains("切换"));
        assert_eq!(home_network_warning(true, &status), None);
        status = read(json!({"coreState":"running", "networkHealth":{"state":"vpn_down","directMs":40}}));
        assert_eq!(home_network_warning(true, &status), None);
        assert!(status.network_health.as_ref().unwrap().warning().unwrap().contains("切换节点"));
        status.busy = true;
        assert!(home_network_warning(false, &status).unwrap().contains("手机热点"));
        status.busy = false;
        for state in ["local_offline", "unknown", "exit_unknown"] {
            status.network_health = Some(read(json!({"state":state})));
            assert!(home_network_warning(true, &status).unwrap().contains("Wi-Fi"));
        }
        for state in ["healthy", "vpn_down", "exit_down", "forwarding_error", "unknown"] {
            status.network_health = Some(read(json!({"state":state,"directMs":30})));
            assert_eq!(home_network_warning(true, &status), None);
        }
    }

    #[test]
    fn network_alert_prioritizes_confirmed_failure_and_clears_on_recovery() {
        let mut status: Status = read(json!({"coreState":"running", "tailscaleExitNode":true}));
        let mut tail = json!({"directWarning":"peer address", "exitWarning":"出口离线"});
        assert_eq!(state::network_alert(&status, &tail), "出口离线");
        tail["exitWarning"] = Value::Null;
        let alert = state::network_alert(&status, &tail);
        assert!(alert.contains("中继") && !alert.contains("peer address"));
        status.network_health = Some(read(json!({"state":"forwarding_error"})));
        assert!(state::network_alert(&status, &tail).contains("转发服务"));
        status.network_health = None;
        status.tailscale_exit_node = false;
        assert!(state::network_alert(&status, &tail).is_empty());
        assert!(state::network_alert(&Status::default(), &tail).is_empty());
    }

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
        assert_eq!(settings_params("7890", "9090", "TRACE", "", "5000").unwrap()["logLevel"], "trace");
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
            ("7890", "9090", "verbose", "https://example.com", "5000"),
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
