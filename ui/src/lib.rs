mod backend;
mod desktop_shell;
mod icons;
mod pages;
mod state;

use icons::{Icon, brand, icon};
use nsh_base::theme;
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
    "订阅链接导入、编辑与 Tailscale 注入",
    "Tailnet 设备、出口节点与路由控制",
    "分流规则列表与路由命中测试",
    "当前转发连接与进程明细",
    "内核实时日志输出",
    "HTTP 状态与响应延迟",
    "内核、网络栈与外观偏好",
];

const NAV_ITEMS: [(usize, &str, Icon); 9] = [
    (0, "仪表", Icon::Dashboard),
    (1, "节点", Icon::Layers),
    (2, "订阅", Icon::Link),
    (3, "Tailscale", Icon::Tailscale),
    (4, "规则", Icon::Route),
    (5, "连接", Icon::Globe),
    (6, "日志", Icon::Logs),
    (7, "测试", Icon::Activity),
    (8, "设置", Icon::Sliders),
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
            }
            view()
                .flex_1()
                .pt(|| nsh_core::element::desktop::title_bar().top)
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
        let mut root = view()
            .flex_1()
            .flex_col()
            .relative()
            .bg(|| theme().background)
            .child(mobile_top_bar(ui))
            .child(message_bar(ui))
            .child(page_body(ui))
            .child(mobile_tab_bar(ui));
        if ui.more_open.get() {
            root = root.child(more_sheet(ui));
        }
        root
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
    view().flex_1().min_h(px(0.)).child(dynamic(move || {
        let tab = ui.tab.get();
        let pad = if compact() { 14. } else { 20. };
        scroll().flex_1().child(
            view()
                .p(px(pad))
                .pb(px(28.))
                .gap_3()
                .child(pages::page(ui, tab)),
        )
    }))
}

fn desktop_top_bar(ui: Ui) -> View {
    view()
        .h(px(54.))
        .flex_shrink_0()
        .flex_row()
        .items_center()
        .gap_3()
        .px_5()
        .border_b(px(1.))
        .border_b_color(|| theme().border)
        .bg(|| theme().card)
        .window_drag(true)
        .child(service_pill(ui, false))
        .child(
            view()
                .flex_1()
                .min_w(px(0.))
                .flex_row()
                .items_center()
                .gap_2()
                .pl_1()
                .child(
                    text(move || TABS[ui.tab.get()].to_string())
                        .text_size(px(16.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(|| theme().foreground),
                )
                .child(dynamic(move || {
                    if window().width >= px(1000.) {
                        view()
                            .min_w(px(0.))
                            .child(
                                text(PAGE_SUB[ui.tab.get()])
                                    .text_size(px(12.))
                                    .text_color(|| theme().muted_foreground)
                                    .truncate(),
                            )
                            .into_element()
                    } else {
                        view().into_element()
                    }
                })),
        )
        .child(dynamic(move || {
            if window().width >= px(980.) {
                desktop_toggles(ui).into_element()
            } else {
                view().into_element()
            }
        }))
        .child(icon_button(Icon::Refresh, move || ui.refresh(), true))
        .child(theme_button())
}

fn desktop_toggles(ui: Ui) -> View {
    let mode_key = move || {
        let status = ui.status.get();
        let top = status["mode"].as_str().unwrap_or_default();
        if top.is_empty() {
            status["settings"]["mode"]
                .as_str()
                .unwrap_or("global")
                .to_owned()
        } else {
            top.to_owned()
        }
    };
    let mode_label = move || {
        match mode_key().as_str() {
            "rule" => "规则",
            "direct" => "直连",
            _ => "全局",
        }
        .to_owned()
    };
    let tun = move || {
        let status = ui.status.get();
        status["tunActive"] == true || status["settings"]["tunMode"] == true
    };
    let proxy = move || {
        let status = ui.status.get();
        status["systemProxyActive"] == true || status["settings"]["systemProxy"] == true
    };
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(top_chip(
            mode_label,
            || true,
            move || {
                let current = mode_key();
                let (next, label) = match current.as_str() {
                    "rule" => ("global", "全局模式"),
                    "global" => ("direct", "直连模式"),
                    _ => ("rule", "规则模式"),
                };
                ui.request("/api/v1/settings", json!({"mode": next}), move |settings| {
                    if settings.is_object() {
                        ui.status.update(|v| {
                            v["settings"] = settings;
                            v["mode"] = json!(next);
                        });
                    } else {
                        ui.status.update(|v| v["mode"] = json!(next));
                    }
                    ui.message.set(format!("已切换运行模式 · {label}"));
                });
            },
        ))
        .child(top_chip(|| "TUN".to_owned(), tun, move || {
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
        .child(top_chip(|| "系统代理".to_owned(), proxy, move || {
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
    label: impl Fn() -> String + 'static,
    active: impl Fn() -> bool + 'static,
    click: impl Fn() + 'static,
) -> View {
    view()
        .h(px(36.))
        .flex_row()
        .items_center()
        .gap_1p5()
        .rounded(px(999.))
        .border(px(1.))
        .border_color(|| theme().border)
        .bg(|| theme().card)
        .px_3()
        .active(|s| s.opacity(0.65))
        .on_press(click)
        .child(view().size(px(6.)).rounded(px(999.)).bg(move || {
            if active() {
                theme().primary
            } else {
                theme().muted_foreground.opacity(0.4)
            }
        }))
        .child(
            text(label)
                .text_size(px(12.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(|| theme().foreground),
        )
}

fn mobile_top_bar(ui: Ui) -> View {
    view()
        .h(px(48.))
        .flex_shrink_0()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .px(px(14.))
        .border_b(px(1.))
        .border_b_color(|| theme().border)
        .bg(|| theme().card)
        .window_drag(true)
        .child(
            view()
                .min_w(px(0.))
                .flex_1()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    view()
                        .size(px(28.))
                        .flex_shrink_0()
                        .items_center()
                        .justify_center()
                        .rounded(px(16.))
                        .bg_linear_to_br()
                        .gradient_from(|| theme().primary)
                        .gradient_to(|| theme().chart_5)
                        .child(icon(Icon::Zap, 14., || theme().primary_foreground)),
                )
                .child(
                    text(move || TABS[ui.tab.get()].to_string())
                        .text_size(px(15.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(|| theme().foreground)
                        .truncate(),
                ),
        )
        .child(
            view()
                .flex_shrink_0()
                .flex_row()
                .items_center()
                .gap_2()
                .child(service_pill(ui, true))
                .child(theme_button()),
        )
}

fn service_pill(ui: Ui, compact: bool) -> View {
    let running = move || ui.status.get()["coreState"] == "running";
    let busy = move || ui.status.get()["coreState"] == "restarting";
    view()
        .h(px(36.))
        .flex_row()
        .items_center()
        .gap_2()
        .rounded(px(999.))
        .border(px(1.))
        .border_color(|| theme().border)
        .bg(|| token_color("surface"))
        .px_2p5()
        .active(|s| s.opacity(0.65))
        .on_press(move || ui.toggle_core())
        .child(view().size(px(8.)).rounded(px(999.)).bg(move || {
            if running() {
                tone_bg(Tone::Green)
            } else if busy() {
                tone_bg(Tone::Amber)
            } else {
                theme().muted_foreground.opacity(0.45)
            }
        }))
        .child(
            text(move || {
                if busy() {
                    "重启中…".to_owned()
                } else if running() {
                    if compact {
                        "运行中".to_owned()
                    } else {
                        "运行中".to_owned()
                    }
                } else {
                    "未运行".to_owned()
                }
            })
            .text_size(px(12.))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(|| theme().foreground),
        )
        .child(
            view()
                .size(px(24.))
                .items_center()
                .justify_center()
                .rounded(px(999.))
                .bg(move || {
                    if running() {
                        theme().secondary
                    } else if busy() {
                        theme().muted
                    } else {
                        theme().primary
                    }
                })
                .child(dynamic(move || {
                    icon(
                        if running() { Icon::Stop } else { Icon::Play },
                        11.,
                        move || {
                            if running() {
                                theme().foreground
                            } else if busy() {
                                theme().muted_foreground
                            } else {
                                theme().primary_foreground
                            }
                        },
                    )
                })),
        )
}

fn theme_button() -> View {
    view()
        .size(px(36.))
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .rounded(px(999.))
        .border(px(1.))
        .border_color(|| theme().border)
        .bg(|| theme().card)
        .active(|s| s.opacity(0.6))
        .on_press(move || {
            set_color_scheme(if dark() {
                Appearance::Light
            } else {
                Appearance::Dark
            })
        })
        .child(dynamic(move || {
            icon(if dark() { Icon::Sun } else { Icon::Moon }, 15., || {
                theme().muted_foreground
            })
        }))
}

fn icon_button(icon_name: Icon, click: impl Fn() + 'static, bordered: bool) -> View {
    let mut b = view()
        .size(px(34.))
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .rounded(px(999.))
        .active(|s| s.opacity(0.6))
        .on_press(click);
    if bordered {
        b = b
            .border(px(1.))
            .border_color(|| theme().border)
            .bg(|| theme().card);
    }
    b.child(icon(icon_name, 15., || theme().muted_foreground))
}

fn message_bar(ui: Ui) -> View {
    view().child(dynamic(move || {
        let msg = ui.message.get();
        if msg.is_empty() {
            return view();
        }
        view()
            .mx(px(16.))
            .my(px(8.))
            .rounded(px(12.))
            .border(px(1.))
            .border_color(|| theme().primary.opacity(0.3))
            .bg(|| tint())
            .px_3()
            .py_2p5()
            .on_press(move || ui.message.set(String::new()))
            .child(text(msg).text_size(px(12.)).text_color(|| ink()))
    }))
}

fn mobile_tab_bar(ui: Ui) -> View {
    let mut bar = view()
        .h(px(60.))
        .flex_shrink_0()
        .flex_row()
        .items_center()
        .gap_1()
        .px_1p5()
        .border_t(px(1.))
        .border_t_color(|| theme().border)
        .bg(|| theme().card);
    for (id, label, icon_name) in MOBILE_TABS {
        let more = id == usize::MAX;
        let active = move || {
            if more {
                ui.tab.get() >= 4
            } else {
                ui.tab.get() == id
            }
        };
        bar = bar.child(
            view()
                .flex_1()
                .items_center()
                .justify_center()
                .gap_0p5()
                .py_1()
                .active(|s| s.opacity(0.6))
                .on_press(move || {
                    if more {
                        ui.more_open.set(true);
                    } else {
                        ui.navigate(id);
                    }
                })
                .child(
                    view()
                        .size(px(36.))
                        .items_center()
                        .justify_center()
                        .rounded(px(16.))
                        .bg(move || {
                            if active() {
                                theme().primary.opacity(0.1)
                            } else {
                                theme().card
                            }
                        })
                        .child(icon(icon_name, 18., move || {
                            if active() {
                                theme().primary
                            } else {
                                theme().muted_foreground
                            }
                        })),
                )
                .child(
                    text(label)
                        .text_size(px(10.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(move || {
                            if active() {
                                theme().primary
                            } else {
                                theme().muted_foreground
                            }
                        }),
                ),
        );
    }
    bar
}

fn more_sheet(ui: Ui) -> View {
    let mut rows = view()
        .overflow_hidden()
        .rounded(px(16.))
        .border(px(1.))
        .border_color(|| theme().border)
        .bg(|| theme().card);
    for (id, label, desc, icon_name) in MORE_NAV {
        let active = move || ui.tab.get() == id;
        rows = rows.child(
            view()
                .flex_row()
                .items_center()
                .gap_3()
                .px_4()
                .py_3()
                .border_b(px(1.))
                .border_b_color(|| theme().border.opacity(0.7))
                .bg(move || {
                    if active() {
                        theme().primary.opacity(0.05)
                    } else {
                        theme().card
                    }
                })
                .active(|s| s.opacity(0.65))
                .on_press(move || {
                    ui.navigate(id);
                    ui.more_open.set(false);
                })
                .child(icon(icon_name, 17., move || {
                    if active() {
                        theme().primary
                    } else {
                        theme().muted_foreground
                    }
                }))
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.))
                        .gap_0p5()
                        .child(
                            text(label)
                                .text_size(px(14.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(|| theme().foreground),
                        )
                        .child(
                            text(desc)
                                .text_size(px(12.))
                                .text_color(|| theme().muted_foreground)
                                .truncate(),
                        ),
                )
                .child(icon(Icon::ChevronRight, 14., || theme().muted_foreground)),
        );
    }
    view()
        .absolute()
        .inset(px(0.))
        .child(
            view()
                .absolute()
                .inset(px(0.))
                .bg(|| AdaptiveColor::rgb(0x000000, 0x000000).opacity(0.55))
                .on_press(move || ui.more_open.set(false)),
        )
        .child(
            view()
                .absolute()
                .left(px(0.))
                .right(px(0.))
                .bottom(px(0.))
                .rounded_t(px(20.))
                .border_t(px(1.))
                .border_t_color(|| theme().border)
                .bg(|| theme().card)
                .p_4()
                .gap_3()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            view()
                                .gap_0p5()
                                .child(
                                    text("更多功能")
                                        .text_size(px(16.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(|| theme().foreground),
                                )
                                .child(
                                    text("功能入口与系统设置")
                                        .text_size(px(11.))
                                        .text_color(|| theme().muted_foreground),
                                ),
                        )
                        .child(icon_button(Icon::X, move || ui.more_open.set(false), false)),
                )
                .child(rows),
        )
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
        .pl(px(if collapsed { 12. } else { 14. }))
        .pr(px(10.))
        .window_drag(true);
    if !collapsed {
        head = head.justify_between().child(
            view()
                .flex_row()
                .items_center()
                .gap_2p5()
                .child(
                    view()
                        .size(px(32.))
                        .items_center()
                        .justify_center()
                        .overflow_hidden()
                        .rounded(px(16.))
                        .border(px(1.))
                        .border_color(|| theme().sidebar_border)
                        .bg(|| theme().sidebar_accent)
                        .child(brand(26.)),
                )
                .child(
                    view()
                        .gap_0p5()
                        .child(
                            text("Lumi")
                                .text_size(px(14.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(|| theme().sidebar_foreground),
                        )
                        .child(
                            text("Dawn Proxy")
                                .text_size(px(9.))
                                .font_weight(FontWeight::MEDIUM)
                                .letter_spacing(px(1.2))
                                .uppercase()
                                .text_color(|| theme().sidebar_foreground.opacity(0.45)),
                        ),
                ),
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

    let mut nav = view().flex_col().gap_0p5().px_2p5().pt_1().pb_3();
    for (group, ids) in NAV_GROUPS {
        if !collapsed {
            nav = nav.child(
                text(group)
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .letter_spacing(px(1.4))
                    .uppercase()
                    .text_color(|| theme().sidebar_foreground.opacity(0.38))
                    .px_3()
                    .pt_3()
                    .pb_1(),
            );
        }
        for id in ids {
            nav = nav.child(nav_item(ui, *id, collapsed));
        }
    }
    sb = sb.child(head).child(scroll().flex_1().child(nav));
    if !collapsed {
        sb = sb.child(sidebar_footer(ui));
    }
    sb
}

fn nav_item(ui: Ui, id: usize, collapsed: bool) -> View {
    let (_, label, icon_name) = NAV_ITEMS[id];
    let mut item = view()
        .h(px(36.))
        .w_full()
        .flex_row()
        .items_center()
        .gap_2p5()
        .rounded(px(16.))
        .px(px(if collapsed { 0. } else { 12. }));
    item = if collapsed {
        item.justify_center()
    } else {
        item.justify_start()
    };
    item = item
        .bg_linear_to_r()
        .gradient_from(move || {
            if ui.tab.get() == id {
                theme().sidebar_primary
            } else {
                theme().sidebar
            }
        })
        .gradient_to(move || {
            if ui.tab.get() == id {
                theme().chart_5
            } else {
                theme().sidebar
            }
        })
        .hover(move |s| {
            if ui.tab.get() == id {
                s
            } else {
                s.bg(|| theme().sidebar_accent)
            }
        })
        .active(|s| s.opacity(0.65))
        .on_press(move || ui.navigate(id))
        .child(icon(
            icon_name,
            if id == 3 { 16. } else { 15. },
            move || {
                if ui.tab.get() == id {
                    theme().sidebar_primary_foreground
                } else {
                    theme().sidebar_foreground
                }
            },
        ));
    if !collapsed {
        item = item.child(
            view().flex_1().min_w(px(0.)).child(
                text(label)
                    .text_size(px(13.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(move || {
                        if ui.tab.get() == id {
                            theme().sidebar_primary_foreground
                        } else {
                            theme().sidebar_foreground
                        }
                    })
                    .truncate(),
            ),
        );
        if id == 3 {
            item = item
                .child(view().size(px(6.)).rounded(px(999.)).bg(move || {
                    let t = ui.tail.get();
                    if t["enabled"] == true && t["backendState"] == "Running" {
                        theme().sidebar_primary_foreground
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
                    .text_color(move || {
                        if ui.tab.get() == id {
                            theme().sidebar_primary_foreground
                        } else {
                            theme().sidebar_foreground.opacity(0.75)
                        }
                    }),
                );
        }
        if id == 5 {
            item = item.child(
                view()
                    .h(px(16.))
                    .min_w(px(16.))
                    .items_center()
                    .justify_center()
                    .rounded(px(6.))
                    .px_1()
                    .bg(move || {
                        if ui.tab.get() == id {
                            theme().sidebar_primary_foreground.opacity(0.2)
                        } else {
                            theme().sidebar_accent
                        }
                    })
                    .child(
                        text("—")
                            .text_size(px(10.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(move || {
                                if ui.tab.get() == id {
                                    theme().sidebar_primary_foreground
                                } else {
                                    theme().sidebar_foreground.opacity(0.65)
                                }
                            }),
                    ),
            );
        }
    }
    item
}

fn sidebar_footer(ui: Ui) -> View {
    view()
        .mx_2p5()
        .mb_3()
        .gap_2p5()
        .rounded(px(16.))
        .border(px(1.))
        .border_color(|| theme().sidebar_border)
        .bg(|| theme().sidebar_accent)
        .p_3()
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
    let pid = status["workerPid"].as_u64().unwrap_or(0);
    let status_line = if live {
        if pid > 0 {
            format!("实时内核 · PID {pid}")
        } else {
            "实时内核".to_owned()
        }
    } else {
        "未连接核心".to_owned()
    };
    let format = profile
        .and_then(|p| p["format"].as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("—");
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
    let mut body = view()
        .gap_2p5()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_1()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_1p5()
                        .child(view().size(px(6.)).rounded(px(999.)).bg(move || {
                            if !live {
                                tone_bg(Tone::Red)
                            } else if connected {
                                tone_bg(Tone::Green)
                            } else {
                                tone_bg(Tone::Amber)
                            }
                        }))
                        .child(
                            text(status_line)
                                .text_size(px(11.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(|| theme().sidebar_foreground.opacity(0.7)),
                        ),
                )
                .child(
                    text(format.to_owned())
                        .text_size(px(10.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(|| theme().sidebar_foreground.opacity(0.45)),
                ),
        )
        .child(
            text(name.to_owned())
                .text_size(px(13.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(|| theme().sidebar_foreground)
                .truncate(),
        );
    if total > 0 {
        let pct = ((used as f32 / total as f32) * 100.).clamp(0., 100.);
        body = body.child(
            view()
                .gap_1p5()
                .child(
                    view()
                        .h(px(6.))
                        .w_full()
                        .overflow_hidden()
                        .rounded(px(999.))
                        .bg(|| theme().sidebar_foreground.opacity(0.12))
                        .child(
                            view()
                                .h(px(6.))
                                .w(relative(pct / 100.))
                                .rounded(px(999.))
                                .bg_linear_to_r()
                                .gradient_from(|| theme().chart_5)
                                .gradient_to(|| token_color("warn")),
                        ),
                )
                .child(
                    text(format!("{} / {}", fmt_bytes(used), fmt_bytes(total)))
                        .text_size(px(11.))
                        .text_color(|| theme().sidebar_foreground.opacity(0.6)),
                ),
        );
    } else if profile.is_some() {
        body = body.child(
            text(format!("本地配置 · {nodes} 节点"))
                .text_size(px(11.))
                .text_color(|| theme().sidebar_foreground.opacity(0.55)),
        );
    } else if !active_id.is_empty() {
        body = body.child(
            text("未读取到订阅摘要")
                .text_size(px(11.))
                .text_color(|| theme().sidebar_foreground.opacity(0.55)),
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
        .rounded(px(999.))
        .px_2p5()
        .py_0p5()
        .bg(move || {
            if solid {
                tone_bg(tone)
            } else {
                tone_bg(tone).opacity(0.14)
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
        .rounded(px(16.))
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
        .rounded(px(10.))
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
