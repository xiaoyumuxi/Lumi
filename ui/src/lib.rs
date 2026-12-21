mod backend;
mod desktop_shell;
mod icons;
mod pages;
mod state;
mod windows_tun;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod updates;

use icons::{Icon, brand, icon};
use nsh_base::theme;
use nsh_core::Checked;
use nsh_core::element::{desktop::window as app_window, input};
use nsh_core::prelude::*;
use serde_json::{Value, json};
use state::Ui;

#[native_module("lumi/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
}

const TABS: [&str; 9] = [
    "仪表",
    "节点",
    "订阅",
    "Tailscale",
    "规则",
    "连接",
    "日志",
    "测试",
    "设置",
];

const PAGE_SUB: [&str; 9] = [
    "实时流量、内核与网络概览",
    "策略组选择、排序与批量测速",
    "订阅链接导入、管理与用量概览",
    "Tailnet 设备、出口节点与路由控制",
    "分流规则列表与路由命中测试",
    "当前转发连接与进程明细",
    "内核实时日志输出",
    "HTTP 状态与响应延迟",
    "内核、网络栈、桌面体验与备份",
];

const NAV_ICONS: [Icon; 9] = [
    Icon::Dashboard,
    Icon::Layers,
    Icon::Link,
    Icon::Tailscale,
    Icon::Route,
    Icon::Globe,
    Icon::Logs,
    Icon::Activity,
    Icon::Sliders,
];

const NAV_GROUPS: [(&str, &[usize]); 3] = [
    ("工作台", &[0, 1, 2, 3]),
    ("洞察", &[4, 5, 6, 7]),
    ("系统", &[8]),
];

const MORE_NAV: [(usize, &str, &str, Icon); 5] = [
    (4, "规则", "分流策略与域名匹配测试", Icon::Route),
    (5, "连接", "实时活动连接与流量明细", Icon::Globe),
    (6, "日志", "内核实时输出与过滤", Icon::Logs),
    (7, "测试", "HTTP 连通性与响应延迟", Icon::Activity),
    (8, "设置", "内核切换、TUN 与外观", Icon::Sliders),
];

const MOBILE_TABS: [(usize, &str, Icon); 5] = [
    (0, "仪表", Icon::Dashboard),
    (1, "节点", Icon::Layers),
    (2, "订阅", Icon::Link),
    (3, "Tailscale", Icon::Tailscale),
    (usize::MAX, "更多", Icon::More),
];

#[component]
pub fn App() -> impl IntoElement {
    // A user close takes the window out of the tree; the app keeps running
    // (explicit quit mode), so the dock icon, tray and shortcut reopen it by
    // setting this back to open.
    let window_open = signal(true);
    if is_desktop() {
        desktop_shell::bind_main_window(window_open);
    }
    app_window()
        .id("main")
        .open(window_open)
        .on_open_change(move |change| window_open.set(change.open))
        .content(|| {
            let ui = Ui::new();
            if is_desktop() {
                desktop_shell::install(ui);
                desktop_shell::load_launch_at_login(ui);
                #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
                updates::sync_preference(ui, None);
            }
            view()
                .flex_1()
                .pt(|| nsh_core::element::desktop::title_bar().top)
                .tabular_nums()
                .bg(|| theme().background)
                .text_color(|| theme().foreground)
                .child(
                    view()
                        .flex_1()
                        .p_safe_area()
                        .child(dynamic(move || shell(ui))),
                )
        })
}

fn compact() -> bool {
    !is_desktop() || window().width < px(760.)
}

fn shell(ui: Ui) -> View {
    if compact() {
        view()
            .flex_1()
            .flex_col()
            .bg(|| theme().background)
            .child(mobile_top_bar(ui))
            .child(message_bar(ui))
            .child(if ui.more_open.get() {
                more_page(ui)
            } else {
                page_body(ui)
            })
            .child(mobile_tab_bar(ui))
    } else {
        view()
            .flex_1()
            .flex_row()
            .bg(|| theme().background)
            .child(dynamic(move || sidebar(ui)))
            .child(
                view()
                    .flex_1()
                    .min_w(px(0.))
                    .flex_col()
                    .overflow_hidden()
                    .child(desktop_top_bar(ui))
                    .child(message_bar(ui))
                    .child(page_body(ui)),
            )
    }
}

fn page_body(ui: Ui) -> View {
    view().flex_1().min_h(px(0.)).overflow_hidden().child(dynamic(move || {
        let tab = ui.tab.get();
        let content = if compact() {
            view().p(px(14.)).pb(px(28.))
        } else {
            view().pt(px(20.)).px(px(22.)).pb(px(24.))
        };
        scroll()
            .key(TABS[tab])
            .flex_1()
            .min_h(px(0.))
            .child(content.min_w(px(0.)).child(pages::page(ui, tab)))
    }))
}

fn desktop_top_bar(ui: Ui) -> View {
    view()
        .h(px(52.))
        .flex_shrink_0()
        .flex_row()
        .items_center()
        .gap_3()
        .px(px(22.))
        .border_b(px(1.))
        .border_b_color(|| theme().border)
        .bg(|| theme().background)
        .window_drag(true)
        .child(
            view()
                .flex_1()
                .min_w(px(0.))
                .flex_row()
                .items_baseline()
                .gap_2p5()
                .overflow_hidden()
                .child(
                    text(move || TABS[ui.tab.get()].to_string())
                        .flex_shrink_0()
                        .text_size(px(15.))
                        .font_weight(FontWeight(650))
                        .letter_spacing(px(-0.225))
                        .text_color(|| theme().foreground),
                )
                .child(
                    text(move || PAGE_SUB[ui.tab.get()].to_string())
                        .min_w(px(0.))
                        .text_size(px(12.))
                        .text_color(|| token_color("text-3"))
                        .truncate(),
                ),
        )
        .child(
            view()
                .flex_shrink_0()
                .flex_row()
                .items_center()
                .gap_2()
                .child(desktop_toggles(ui))
                .child(icon_button(Icon::Refresh, "刷新", move || ui.refresh()))
                .child(theme_button()),
        )
}

fn desktop_toggles(ui: Ui) -> View {
    let tun = move || ui.status.with(|s| s["tunActive"] == true || s["settings"]["tunMode"] == true);
    let proxy = move || ui.status.with(|s| s["systemProxyActive"] == true || s["settings"]["systemProxy"] == true);
    let mut mode_seg = view()
        .flex_row()
        .items_center()
        .gap(px(1.))
        .rounded(px(8.))
        .bg(|| token_color("surface"))
        .p(px(2.5));
    for (key, label) in [("rule", "规则"), ("global", "全局"), ("direct", "直连")] {
        let active = move || ui.status.with(|s| {
            s["mode"].as_str().filter(|mode| !mode.is_empty())
                .or_else(|| s["settings"]["mode"].as_str()) == Some(key)
        });
        mode_seg = mode_seg.child(
            view()
                .role(AccessibilityRole::Tab)
                .accessibility_state(move || AccessibilityState {
                    selected: active(),
                    ..Default::default()
                })
                .h(px(23.))
                .items_center()
                .justify_center()
                .rounded(px(6.))
                .px_2p5()
                .font_weight(FontWeight::MEDIUM)
                .text_color(|| theme().muted_foreground)
                .transition_colors()
                .duration(140.)
                .selected(|s| {
                    s.bg(|| theme().card)
                        .text_color(|| theme().foreground)
                        .font_weight(FontWeight::SEMIBOLD)
                        .shadow([BoxShadow {
                            offset_y: px(1.),
                            blur: px(2.),
                            color: rgba(0x0f172a14).into(),
                            ..Default::default()
                        }])
                })
                .active(|s| s.opacity(0.7))
                .on_press(move || {
                    ui.request("/api/v1/settings", json!({"mode": key}), move |settings| {
                        if settings.is_object() {
                            ui.status.update(|v| {
                                v["settings"] = settings;
                                v["mode"] = json!(key);
                            });
                        } else {
                            ui.status.update(|v| v["mode"] = json!(key));
                        }
                        ui.message.set(format!("已切换运行模式 · {label}模式"));
                    });
                })
                .child(text(label).text_size(px(11.5))),
        );
    }
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(mode_seg)
        .child(top_chip(move || {
            if cfg!(windows) {
                ui.status.with(|s| windows_tun::feedback(s).0)
            } else {
                "TUN"
            }
        }, move || {
            if cfg!(windows) {
                ui.status.with(|s| matches!(windows_tun::feedback(s).1, Tone::Green))
            } else {
                tun()
            }
        }, move || {
            if cfg!(windows) {
                return windows_tun::toggle(ui);
            }
            if tun() {
                ui.request(
                    "/api/v1/settings",
                    json!({"tunMode": false}),
                    move |settings| {
                        if settings.is_object() {
                            ui.status.update(|v| v["settings"] = settings);
                        }
                        ui.message.set("已关闭 TUN 模式".into());
                    },
                );
                return;
            }
            let status = ui.status.get_untracked();
            let tun_service = &status["tunService"];
            let service_running = tun_service["running"] == true;
            let can_one_click = tun_service["canOneClickInstall"] == true;
            if !service_running && can_one_click {
                ui.request_notice(
                    "/api/v1/tun/service/install",
                    json!({"enableTun": true}),
                    "正在请求系统管理员授权以安装并开启 TUN...",
                    move |data| {
                        if data["tunService"].is_object() {
                            ui.tun_service.set(data["tunService"].clone());
                        }
                        if data["status"].is_object() {
                            ui.status.set(data["status"].clone());
                        }
                        ui.message.set("已安装提权服务并开启 TUN + FakeIP".into());
                    },
                );
            } else {
                ui.request(
                    "/api/v1/settings",
                    json!({"tunMode": true, "fakeIp": true}),
                    move |settings| {
                        if settings.is_object() {
                            ui.status.update(|v| v["settings"] = settings);
                        }
                        ui.message.set("已开启 TUN + FakeIP".into());
                    },
                );
            }
        }))
        .child(top_chip("系统代理", proxy, move || {
            let next = !proxy();
            ui.request(
                "/api/v1/settings",
                json!({"systemProxy": next}),
                move |settings| {
                    if settings.is_object() {
                        ui.status.update(|v| v["settings"] = settings);
                    }
                    ui.message.set(
                        if next {
                            "已开启系统代理"
                        } else {
                            "已关闭系统代理"
                        }
                        .into(),
                    );
                },
            );
        }))
}

fn top_chip(
    label: impl nsh_core::element::IntoReactive<SharedString>,
    active: impl Fn() -> bool + Copy + 'static,
    click: impl Fn() + 'static,
) -> View {
    view()
        .role(AccessibilityRole::Button)
        .accessibility_state(move || AccessibilityState {
            pressed: Some(if active() { Checked::True } else { Checked::False }),
            ..Default::default()
        })
        .h(px(28.))
        .flex_row()
        .items_center()
        .gap_1p5()
        .rounded(px(7.))
        .bg(|| token_color("surface"))
        .font_weight(FontWeight::MEDIUM)
        .text_color(|| theme().muted_foreground)
        .transition_colors()
        .duration(140.)
        .aria_pressed(|s| {
            s.bg(|| theme().accent)
                .text_color(|| theme().accent_foreground)
                .font_weight(FontWeight::SEMIBOLD)
        })
        .px_2p5()
        .active(|s| s.opacity(0.65))
        .on_press(click)
        .child(view().size(px(6.)).rounded(px(999.)).bg(move || {
            if active() {
                theme().primary
            } else {
                token_color("text-3").opacity(0.5)
            }
        }))
        .child(text(label).text_size(px(11.5)))
}

fn mobile_top_bar(ui: Ui) -> View {
    view().h(px(48.)).flex_shrink_0().flex_row().items_center()
        .justify_between().gap_2().px(px(16.))
        .border_b(px(1.)).border_b_color(|| theme().border)
        .bg(|| theme().background).window_drag(true)
        .child(dynamic(move || {
            let tab = ui.tab.get();
            let more = ui.more_open.get();
            let detail = !is_desktop() && tab == 2 && ui.edit_profile_id.get().is_some();
            let title = if more { "更多" } else if detail { "订阅详情" } else { TABS[tab] };
            let leading = if !more && (detail || tab >= 4) {
                view().size(px(32.)).items_center().justify_center().rounded(px(9.))
                    .active(|s| s.opacity(0.6))
                    .on_press(move || {
                        if detail {
                            ui.navigate(2);
                        } else {
                            ui.more_open.set(true);
                            ui.message.set(String::new());
                        }
                    })
                    .child(text("‹").text_size(px(26.)).text_color(|| theme().foreground))
            } else {
                view().size(px(26.)).child(brand(26.))
            };
            view().flex_1().min_w(px(0.)).flex_row().items_center().gap(px(9.))
                .child(leading)
                .child(text(title).text_size(px(16.)).font_weight(FontWeight::SEMIBOLD).truncate())
        }))
        .child(view().flex_row().items_center().gap_1()
            .child(if is_desktop() {
                service_pill(ui, false)
            } else {
                view().on_press(move || ui.open("lumi://vpn/setup"))
                    .child(dynamic(move || {
                        let s = ui.status.get();
                        let on = s["supervisor"] == "lumi-android-rust" && s["coreState"] == "running";
                        badge("●  VPN", if on { Tone::Green } else { Tone::Slate }, false)
                    }))
            })
            .child(theme_button()))
}

fn service_pill(ui: Ui, icon_only: bool) -> View {
    let state = move || ui.status.with(|s| match s["coreState"].as_str() {
        Some("running") => ("运行中", Tone::Green),
        Some("restarting") => ("重启中…", Tone::Amber),
        _ => ("未运行", Tone::Slate),
    });
    let pill = view()
        .h(px(28.))
        .flex_row()
        .items_center()
        .justify_center()
        .gap_1p5()
        .rounded(px(7.))
        .bg(|| token_color("surface"))
        .active(|s| s.opacity(0.65))
        .on_press(move || ui.toggle_core());
    if icon_only {
        return pill
            .w(px(28.))
            .label(move || format!("内核{}，点击切换", state().0))
            .tooltip(shell_hint(move || format!("内核{}，点击切换", state().0)))
            .child(dynamic(move || {
                let (_, tone) = state();
                let glyph = if matches!(tone, Tone::Green) { Icon::Stop } else { Icon::Play };
                icon(glyph, 15., move || tone_bg(tone))
            }));
    }
    pill.px_2p5()
        .child(view().size(px(6.)).rounded(px(999.)).bg(move || tone_bg(state().1)))
        .child(
            text(move || state().0.to_owned())
                .text_size(px(11.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(|| theme().foreground),
        )
}

fn shell_hint(label: impl nsh_core::element::IntoReactive<SharedString>) -> View {
    view()
        .px_2()
        .py_1()
        .rounded(px(6.))
        .bg(|| theme().popover)
        .shadow_sm()
        .child(text(label).text_size(px(11.)).text_color(|| theme().popover_foreground))
}

fn theme_button() -> View {
    view().child(dynamic(|| {
        icon_button(if dark() { Icon::Sun } else { Icon::Moon }, "切换深浅色", || {
            set_color_scheme(if dark() { Appearance::Light } else { Appearance::Dark })
        })
    }))
}

fn icon_button(icon_name: Icon, label: &'static str, click: impl Fn() + 'static) -> View {
    view()
        .size(px(28.))
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .rounded(px(7.))
        .group()
        .label(label)
        .tooltip(shell_hint(label))
        .transition_colors()
        .duration(140.)
        .hover(|s| s.bg(|| token_color("surface")))
        .active(|s| s.opacity(0.6))
        .on_press(click)
        .child(icon(icon_name, 15., || theme().muted_foreground)
            .group_hover(|s| s.text_color(|| theme().foreground)))
}

fn message_bar(ui: Ui) -> View {
    let mobile = compact();
    view().absolute().z_index(60)
        .right(px(if mobile { 14. } else { 20. }))
        .bottom(px(if mobile { 76. } else { 20. }))
        .max_w(px(if mobile { 280. } else { 440. }))
        .child(dynamic(move || {
            let msg = ui.message.get();
            if msg.is_empty() {
                return view();
            }
            if !ui.busy.get() {
                let shown = msg.clone();
                let delay = std::time::Duration::from_millis(if mobile { 2000 } else { 2200 });
                set_timeout(delay, move || {
                    if !ui.busy.get_untracked() && ui.message.get_untracked() == shown {
                        ui.message.set(String::new());
                    }
                });
            }
            view().flex_row().items_center().gap(px(8.))
                .rounded(px(9.)).px(px(14.)).py(px(9.))
                .bg(|| theme().foreground).shadow_lg()
                .on_press(move || ui.message.set(String::new()))
                .child(view().flex_shrink_0().w(px(6.)).h(px(6.)).rounded(px(3.))
                    .bg(|| token_color("good")))
                .child(text(msg).text_size(px(12.)).font_weight(FontWeight::MEDIUM)
                    .text_color(|| theme().card))
        }))
}

fn mobile_tab_bar(ui: Ui) -> View {
    let mut bar = view().h(px(62.)).flex_shrink_0().flex_row().items_center()
        .px(px(6.)).pt(px(4.)).pb(px(8.))
        .border_t(px(1.)).border_t_color(|| theme().border).bg(|| theme().card);
    for (id, label, glyph) in MOBILE_TABS {
        let more = id == usize::MAX;
        let color = move || {
            let active = if more {
                ui.more_open.get() || ui.tab.get() >= 4
            } else {
                !ui.more_open.get() && ui.tab.get() == id
            };
            if active { theme().primary } else { theme().muted_foreground }
        };
        bar = bar.child(
            view().flex_1().items_center().justify_center().gap(px(3.)).py_1()
                .active(|s| s.opacity(0.6))
                .on_press(move || {
                    if more {
                        ui.message.set(String::new());
                        ui.more_open.set(true);
                    } else {
                        ui.navigate(id);
                    }
                })
                .child(icon(glyph, 19., color))
                .child(text(label).text_size(px(10.)).font_weight(FontWeight::MEDIUM).text_color(color)),
        );
    }
    bar
}

fn more_page(ui: Ui) -> View {
    let mut groups = view().p(px(14.)).gap_3().child(dynamic(move || {
        let s = ui.status.get();
        let engine = s["engine"].as_str().unwrap_or("系统 VPN");
        let version = s["version"].as_str().unwrap_or("版本未知");
        let (state, tone) = match s["coreState"].as_str() {
            Some("running") => ("运行中", Tone::Green),
            Some("error") => ("异常", Tone::Red),
            Some(_) => ("未运行", Tone::Slate),
            None => ("未连接核心", Tone::Slate),
        };
        card().flex_row().items_center().child(brand(36.))
            .child(view().flex_1().min_w(px(0.)).gap_1()
                .child(text(format!("Lumi · {engine}")).font_weight(FontWeight::SEMIBOLD).truncate())
                .child(note(version)))
            .child(badge(state, tone, false))
    }));
    for (heading, items) in [("网络与洞察", &MORE_NAV[..4]), ("系统与偏好", &MORE_NAV[4..])] {
        let mut rows = card().p(px(0.)).gap(px(0.)).overflow_hidden();
        for (idx, &(id, label, desc, glyph)) in items.iter().enumerate() {
            let desc = if id == 8 && !is_desktop() { "连接方式、VPN、DNS 与更新" } else { desc };
            let mut item = view().flex_row().items_center().gap_3().px_4().py_3()
                .active(|s| s.opacity(0.65)).on_press(move || ui.navigate(id))
                .child(view().size(px(32.)).rounded(px(10.)).items_center().justify_center()
                    .bg(tint).child(icon(glyph, 17., ink)))
                .child(view().flex_1().min_w(px(0.)).gap_0p5()
                    .child(text(label).text_size(px(14.)).font_weight(FontWeight::MEDIUM))
                    .child(note(desc).truncate()));
            if idx > 0 {
                item = item.border_t(px(1.)).border_t_color(|| theme().border);
            }
            if id == 5 {
                item = item.child(dynamic(move || {
                    match ui.connections.get()["connections"].as_array() {
                        Some(list) => badge(list.len().to_string(), Tone::Blue, false),
                        None => view(),
                    }
                }));
            }
            rows = rows.child(item.child(icon(Icon::ChevronRight, 14., || theme().muted_foreground)));
        }
        groups = groups.child(note(heading).px_1()).child(rows);
    }
    view().flex_1().min_h(px(0.)).child(scroll().flex_1().child(groups))
}

fn sidebar(ui: Ui) -> View {
    let collapsed = ui.sidebar_collapsed.get();
    let mut sb = view()
        .w(px(if collapsed { 64. } else { 212. }))
        .flex_shrink_0()
        .flex_col()
        .overflow_hidden()
        .border_r(px(1.))
        .border_r_color(|| theme().sidebar_border)
        .bg(|| theme().sidebar);

    let mut head = view()
        .h(px(54.))
        .flex_shrink_0()
        .flex_row()
        .items_center()
        .gap_2()
        .px(px(if collapsed { 10. } else { 18. }))
        .window_drag(true);
    if !collapsed {
        head = head
            .child(
                view()
                    .size(px(26.))
                    .overflow_hidden()
                    .rounded(px(7.))
                    .child(brand(26.)),
            )
            .child(
                text("Lumi")
                    .text_size(px(14.))
                    .font_weight(FontWeight(650))
                    .letter_spacing(px(-0.28))
                    .text_color(|| theme().foreground),
            )
            .child(view().flex_1())
            .child(
                text(app_info().and_then(|info| info.version).unwrap_or_default())
                    .text_size(px(10.))
                    .text_color(|| token_color("text-3")),
            );
    } else {
        head = head.justify_center();
    }
    head = head.child(
        view()
            .size(px(32.))
            .items_center()
            .justify_center()
            .rounded(px(16.))
            .hover(|s| s.bg(|| theme().sidebar_accent))
            .active(|s| s.opacity(0.6))
            .on_press(move || ui.sidebar_collapsed.update(|v| *v = !*v))
            .child(icon(Icon::Sidebar, 15., || {
                theme().sidebar_foreground.opacity(0.7)
            })),
    );

    let mut nav = view().flex_col().px_2p5().pb_3();
    for (group, ids) in NAV_GROUPS {
        if !collapsed {
            nav = nav.child(
                text(group)
                    .text_size(px(10.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .letter_spacing(px(0.21))
                    .text_color(|| token_color("text-3"))
                    .px_2p5()
                    .pt_3()
                    .pb(px(5.)),
            );
        }
        for id in ids {
            nav = nav.child(nav_item(ui, *id, collapsed));
        }
    }
    sb = sb
        .child(head)
        .child(scroll().flex_1().min_h(px(0.)).child(nav));
    if !collapsed {
        sb = sb.child(sidebar_footer(ui));
    }
    sb
}

fn nav_item(ui: Ui, id: usize, collapsed: bool) -> View {
    let label = TABS[id];
    let icon_name = NAV_ICONS[id];
    let active = move || ui.tab.get() == id;
    let mut item = view()
        .h(px(34.))
        .w_full()
        .flex_row()
        .items_center()
        .gap(px(9.))
        .rounded(px(8.))
        .px(px(if collapsed { 0. } else { 10. }))
        .relative();
    item = if collapsed {
        item.justify_center()
    } else {
        item.justify_start()
    };
    item = item
        .bg(move || {
            if active() {
                theme().sidebar_accent
            } else {
                theme().sidebar
            }
        })
        .text_color(move || {
            if active() {
                theme().sidebar_accent_foreground
            } else {
                theme().sidebar_foreground
            }
        })
        .hover(move |s| {
            if active() {
                s
            } else {
                s.bg(|| theme().secondary).text_color(|| theme().foreground)
            }
        })
        .active(|s| s.opacity(0.7))
        .on_press(move || ui.navigate(id));
    item = item.child(
        view()
            .absolute()
            .left(px(2.))
            .top(px(9.))
            .w(px(2.5))
            .h(px(16.))
            .rounded(px(99.))
            .bg(move || {
                theme()
                    .sidebar_primary
                    .opacity(if active() { 1. } else { 0. })
            }),
    );
    item = item.child(icon(icon_name, 15., move || {
        if active() {
            theme().sidebar_primary
        } else {
            theme().sidebar_foreground.opacity(0.85)
        }
    }));
    if !collapsed {
        item = item.child(view().flex_1().min_w(px(0.)).child(dynamic(move || {
            let selected = active();
            text(label)
                .text_size(px(13.))
                .font_weight(if selected {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::MEDIUM
                })
                .truncate()
        })));
        if id == 1 || id == 5 {
            item = item.child(
                text(move || {
                    if id == 1 {
                        ui.nodes.with(|data| {
                            data["nodes"].as_array().map(|list| list.len().to_string())
                        })
                    } else {
                        ui.status
                            .with(|s| s["activeConnections"].as_u64().map(|n| n.to_string()))
                    }
                    .unwrap_or_else(|| "—".into())
                })
                .text_size(px(11.))
                .text_color(|| token_color("text-3")),
            );
        }
        if id == 3 {
            item = item.child(
                view()
                    .flex_row()
                    .items_center()
                    .gap(px(5.))
                    .child(view().size(px(6.)).rounded(px(999.)).bg(move || {
                        let t = ui.tail.get();
                        if t["enabled"] == true && t["backendState"] == "Running" {
                            token_color("ts")
                        } else {
                            theme().sidebar_foreground.opacity(0.3)
                        }
                    }))
                    .child(
                        text(move || {
                            let t = ui.tail.get();
                            let online = t["peers"]
                                .as_array()
                                .map(|a| a.iter().filter(|p| p["online"] == true).count())
                                .unwrap_or(0);
                            online.to_string()
                        })
                        .text_size(px(11.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(|| token_color("text-3")),
                    ),
            );
        }
    }
    item
}

fn sidebar_footer(ui: Ui) -> View {
    view()
        .flex_shrink_0()
        .mx_2p5()
        .mb_3()
        .gap_2()
        .rounded(px(10.))
        .bg(|| token_color("surface"))
        .p_2p5()
        .hover(|s| s.bg(|| theme().secondary))
        .active(|s| s.opacity(0.75))
        .on_press(move || ui.navigate(2))
        .child(dynamic(move || sidebar_footer_body(ui)))
}

fn sidebar_footer_body(ui: Ui) -> View {
    let status = ui.status.get();
    let profiles = ui.profiles.get();
    let active_id = status["activeProfileId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| profiles["activeProfileId"].as_str())
        .unwrap_or("");
    let profile = active_profile(&profiles, active_id);
    let live = !status.is_null() && status.get("readError").is_none();
    let connected = live && status["coreState"] == "running";
    let name = profile
        .and_then(|p| p["name"].as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(if status["tailscaleOnly"] == true {
            if status["tailscaleExitNode"] == true {
                "仅 Tailscale · 出口节点"
            } else {
                "仅 Tailscale · 直连"
            }
        } else if active_id.is_empty() {
            "未选择订阅"
        } else {
            "配置摘要不可用"
        });
    let nodes = profile.and_then(|p| p["nodes"].as_u64()).unwrap_or(0);
    let used = profile.and_then(|p| p["used"].as_u64()).unwrap_or(0);
    let total = profile.and_then(|p| p["total"].as_u64()).unwrap_or(0);
    let expire = profile.and_then(|p| p["expire"].as_u64()).unwrap_or(0);
    let now = nsh_core::time::unix_ms().max(0.) as u64;
    let remaining = match expire {
        0 => String::new(),
        t if t <= now => "已过期".into(),
        t if t - now < 86_400_000 => "今日到期".into(),
        t => format!("剩 {} 天", (t - now) / 86_400_000),
    };
    let mut body = view().gap_1p5().child(
        view()
            .flex_row()
            .items_center()
            .gap_1p5()
            .child(
                view().flex_1().min_w(px(0.)).child(
                    text(name.to_owned())
                        .text_size(px(12.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(|| theme().foreground)
                        .truncate(),
                ),
            )
            .child(view().size(px(6.)).rounded(px(99.)).bg(move || {
                if !live || (expire > 0 && expire <= now) || (total > 0 && used >= total) {
                    tone_bg(Tone::Red)
                } else if connected {
                    tone_bg(Tone::Green)
                } else {
                    tone_bg(Tone::Amber)
                }
            })),
    );
    if total > 0 {
        let ratio = (used as f32 / total as f32).min(1.);
        body = body
            .child(
                view()
                    .h(px(3.))
                    .w_full()
                    .rounded(px(99.))
                    .overflow_hidden()
                    .bg(|| token_color("border-strong"))
                    .child(
                        view()
                            .h(px(3.))
                            .w(relative(ratio))
                            .rounded(px(99.))
                            .bg(|| theme().sidebar_primary),
                    ),
            )
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .text_size(px(10.5))
                    .text_color(|| token_color("text-3"))
                    .child(view().flex_1().min_w(px(0.)).child(
                        text(format!("{} / {}", fmt_bytes(used), fmt_bytes(total))).truncate(),
                    ))
                    .child(text(remaining)),
            );
    } else if profile.is_some() {
        body = body.child(
            text(format!("本地配置 · {nodes} 节点"))
                .text_size(px(11.))
                .text_color(|| token_color("text-3")),
        );
    } else if !active_id.is_empty() {
        body = body.child(
            text("未读取到订阅摘要")
                .text_size(px(11.))
                .text_color(|| token_color("text-3")),
        );
    }
    body
}

#[derive(Clone, Copy)]
pub(crate) enum Tone {
    Blue,
    Green,
    Amber,
    Red,
    Sky,
    Violet,
    Slate,
}

pub(crate) fn token_color(name: &str) -> AdaptiveColor {
    theme()
        .color(name)
        .unwrap_or_else(|| theme().muted_foreground)
}

fn tone_bg(tone: Tone) -> AdaptiveColor {
    match tone {
        Tone::Blue => theme().primary,
        Tone::Green => token_color("good"),
        Tone::Amber => token_color("warn"),
        Tone::Red => token_color("bad"),
        Tone::Sky => theme().chart_5,
        Tone::Violet => theme().chart_4,
        Tone::Slate => theme().muted_foreground,
    }
}

fn tone_on(tone: Tone) -> AdaptiveColor {
    match tone {
        Tone::Slate => theme().background,
        _ => theme().primary_foreground,
    }
}

fn tint() -> AdaptiveColor {
    theme().primary.opacity(0.14)
}

fn ink() -> AdaptiveColor {
    theme().primary
}

pub(crate) fn active_profile<'a>(profiles: &'a Value, active: &str) -> Option<&'a Value> {
    if active.is_empty() {
        return None;
    }
    profiles["profiles"]
        .as_array()?
        .iter()
        .find(|p| p["id"].as_str() == Some(active))
}

pub(crate) fn fmt_bytes(n: u64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let units = ["KB", "MB", "GB", "TB"];
    let mut value = n as f64 / 1024.;
    let mut unit = 0;
    while value >= 1024. && unit + 1 < units.len() {
        value /= 1024.;
        unit += 1;
    }
    format!("{value:.1} {}", units[unit])
}

pub(crate) fn badge(label: impl Into<String>, tone: Tone, solid: bool) -> View {
    let label = label.into();
    view()
        .rounded(px(6.))
        .px_2()
        .py_0p5()
        .bg(move || {
            if solid {
                tone_bg(tone)
            } else {
                tone_bg(tone).opacity(0.12)
            }
        })
        .child(
            text(label)
                .text_size(px(11.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || if solid { tone_on(tone) } else { tone_bg(tone) }),
        )
}

pub(crate) fn section_header(
    icon_name: Icon,
    tone: Tone,
    title: impl Into<String>,
    subtitle: impl Into<String>,
    right: Option<View>,
) -> View {
    let subtitle = subtitle.into();
    let mut title_row = view()
        .flex_row()
        .items_center()
        .gap_2()
        .min_w(px(0.))
        .flex_1()
        .child(
            text(title.into())
                .text_size(px(13.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(|| theme().foreground)
                .truncate(),
        );
    if !subtitle.is_empty() {
        title_row = title_row.child(
            text(subtitle)
                .text_size(px(11.))
                .text_color(|| theme().muted_foreground)
                .truncate(),
        );
    }
    let mut row = view()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            view()
                .flex_1()
                .min_w(px(0.))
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
                        .child(icon(icon_name, 14., move || tone_bg(tone))),
                )
                .child(title_row),
        );
    if let Some(right) = right {
        row = row.child(right);
    }
    row
}

pub(crate) fn card() -> View {
    view()
        .rounded(px(14.))
        .p_4()
        .gap_3()
        .border(px(1.))
        .border_color(|| theme().border)
        .bg(|| theme().card)
        .shadow_xs()
}

pub(crate) fn note(label: impl Into<String>) -> Text {
    text(label.into())
        .text_size(px(12.))
        .text_color(|| theme().muted_foreground)
}

pub(crate) fn row() -> View {
    view().flex_row().flex_wrap().gap_2().items_center()
}

pub(crate) fn button(label: impl Into<String>, primary: bool, click: impl Fn() + 'static) -> View {
    let label = label.into();
    let mut b = view()
        .px_3()
        .py_2()
        .items_center()
        .justify_center()
        .rounded(px(9.))
        .active(|s| s.opacity(0.65))
        .on_press(click);
    if primary {
        b = b.bg(|| theme().primary);
    } else {
        b = b
            .border(px(1.))
            .border_color(|| theme().border)
            .bg(|| theme().card)
            .hover(|s| s.bg(|| theme().secondary));
    }
    b.child(
        text(label)
            .text_size(px(12.))
            .font_weight(FontWeight::MEDIUM)
            .text_color(move || {
                if primary {
                    theme().primary_foreground
                } else {
                    theme().foreground
                }
            }),
    )
}

pub(crate) fn field(value: Signal<String>, hint: &'static str, multi: bool) -> Input {
    input()
        .value(move || value.get())
        .placeholder(hint)
        .placeholder_color(|| Hsla::from(rgb(if dark() { 0x8aa0bd } else { 0x64748b })))
        .multiline(multi)
        .h(px(if multi { 112. } else { 38. }))
        .rounded(px(10.))
        .px_3()
        .py_2()
        .border(px(1.))
        .border_color(|| theme().input)
        .bg(|| token_color("surface"))
        .text_color(|| theme().foreground)
        .on_change(move |s: &str| value.set(s.to_owned()))
}
