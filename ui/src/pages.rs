use super::*;

fn string<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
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
                "系统客户端",
                None,
            ))
            .child(note(
                "Android 同一用户只能运行一个 VPN。打开应用不会切换出口，连接 Tailscale 会替换当前 VPN。",
            ))
            .child(button("打开 Tailscale", true, move || {
                ui.open("lumi://vpn/tailscale")
            }))
            .child(button("获取官方客户端", false, move || {
                ui.open("https://tailscale.com/download")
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
        .child(traffic_card(span(8, 12)))
        .child(
            view()
                .gap_4()
                .col_span(span(4, 12))
                .child(status_row_card(ui, &status))
                .child(conn_row_card(ui)),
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
    let mode = match string(settings, "mode") {
        "rule" => "规则模式",
        "direct" => "直连模式",
        _ => "全局模式",
    };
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
            view()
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
                )),
        )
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
    let name = profile
        .and_then(|p| p["name"].as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(if active_id.is_empty() {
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
    c.child(row().child(button("管理订阅", false, move || ui.navigate(2))))
}

fn traffic_card(span: u16) -> View {
    card()
        .col_span(span)
        .child(section_header(
            Icon::Activity,
            Tone::Sky,
            "实时流量",
            "",
            Some(badge("不可用", Tone::Slate, false)),
        ))
        .child(
            view()
                .items_center()
                .justify_center()
                .gap_2()
                .rounded(px(14.))
                .border(px(1.))
                .border_color(|| theme().border.opacity(0.7))
                .bg(|| token_color("surface").opacity(0.6))
                .p_4()
                .child(icon(Icon::Activity, 20., || theme().muted_foreground))
                .child(
                    text("当前核心未提供实时流量接口")
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(|| theme().foreground),
                )
                .child(
                    text("Rill 暂不提供上传/下载速率、累计流量与曲线采样；此处不展示估算或模拟数据。")
                        .text_size(px(11.))
                        .text_color(|| theme().muted_foreground),
                ),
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
    let goroutines = status["goroutines"]
        .as_u64()
        .map(|n| n.to_string())
        .unwrap_or_else(|| "—".into());
    let pid = status["workerPid"].as_u64().unwrap_or(0);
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
                                        format!("{memory} · {goroutines} 协程 · {uptime}")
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
                .child(detail_row(
                    "Goroutines / PID",
                    if pid > 0 {
                        format!("{goroutines} · #{pid}")
                    } else {
                        goroutines
                    },
                ))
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

fn conn_row_card(ui: Ui) -> View {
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
                                        .child(badge("不可用", Tone::Slate, false)),
                                )
                                .child(
                                    text("当前核心未提供活动连接统计与明细接口")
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
    let needs_login = enabled && t["backendState"] == "NeedsLogin";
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
    } else if needs_login {
        ("待登录", Tone::Amber)
    } else if running {
        ("运行中", Tone::Green)
    } else if !available {
        ("不可用", Tone::Red)
    } else {
        ("已停止", Tone::Slate)
    };
    let subtitle = if t.is_null() {
        "正在读取系统客户端…".to_owned()
    } else if !enabled {
        "Lumi 联动未开启".to_owned()
    } else if !available {
        "无法读取系统客户端".to_owned()
    } else {
        let network = string(t, "networkName");
        format!(
            "{} · {} 在线",
            if network.is_empty() {
                "Tailnet"
            } else {
                network
            },
            online
        )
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
                .child(badge(label, tone, false))
                .child(button("管理", false, move || ui.navigate(3))),
        ),
    ));
    if t.is_null() {
        c = c.child(note("正在读取 Tailscale 状态…"));
    } else if let Some(e) = t["readError"].as_str() {
        c = c.child(warning_box(e.to_owned()));
    } else if !enabled {
        c = c.child(dashed_note(
            "Lumi 联动未开启。系统 Tailscale 不受影响，可在 Tailscale 页开启联动或打开官方客户端。",
        ));
    } else if !available {
        let msg = t["error"]
            .as_str()
            .or_else(|| t["message"].as_str())
            .unwrap_or("无法读取系统客户端");
        c = c.child(warning_box(msg.to_owned()));
    } else if needs_login {
        c = c.child(warning_box(
            "需要登录 Tailscale 完成授权，可在 Tailscale 页复制登录链接。",
        ));
    } else if online_peers.is_empty() {
        c = c.child(dashed_note(if t["backendState"] == "Running" {
            "暂无在线对端设备。"
        } else {
            "开启联动并连接 Tailscale 后，在此显示在线设备。"
        }));
    } else {
        let mut list = view().flex_row().flex_wrap().gap_2();
        for p in online_peers.into_iter().take(6) {
            let name = string(p, "name");
            let ip = string(p, "ip").to_owned();
            let exit = p["exitNode"] == true;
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
                    .on_press(move || ui.copy(ip.clone()))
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
                                text(string(p, "ip").to_owned())
                                    .text_size(px(11.))
                                    .text_color(|| theme().muted_foreground),
                            ),
                    ),
            );
        }
        c = c.child(list);
    }
    c
}

fn quick_nodes_card(ui: Ui, status: &Value, span: u16) -> View {
    let name = string(status, "selectedNode").to_owned();
    let mut c = card().col_span(span).child(section_header(
        Icon::Gauge,
        Tone::Amber,
        "快捷节点",
        "",
        Some(button("测速不可用", false, move || {
            ui.message.set("当前核心未提供节点测速接口".into())
        })),
    ));
    if name.is_empty() {
        c = c.child(dashed_note("暂无节点，请先导入订阅并在节点页选择节点。"));
    } else {
        c = c.child(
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
                        .gap_2p5()
                        .child(
                            view()
                                .size(px(14.))
                                .rounded(px(999.))
                                .border(px(2.))
                                .border_color(|| theme().primary)
                                .bg(|| theme().primary)
                                .items_center()
                                .justify_center()
                                .child(
                                    view()
                                        .size(px(5.))
                                        .rounded(px(999.))
                                        .bg(|| theme().primary_foreground),
                                ),
                        )
                        .child(
                            text(name)
                                .text_size(px(13.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(|| theme().foreground)
                                .truncate(),
                        ),
                )
                .child(badge("当前", Tone::Blue, false)),
        );
    }
    c.child(note(
        "当前核心未提供节点列表、延迟测速与批量排序接口；此处仅展示状态中的当前节点。",
    ))
    .child(button("打开节点页", false, move || ui.navigate(1)))
}

fn nodes(ui: Ui) -> View {
    view()
        .gap_4()
        .child(dynamic(move || {
            let current = ui.status.get();
            let name = string(&current, "selectedNode");
            let version = string(&current, "version");
            let mut c = card().child(section_header(
                Icon::Layers,
                Tone::Blue,
                "当前节点",
                if version.is_empty() {
                    "".to_owned()
                } else {
                    format!("v{version}")
                },
                Some(button("测速不可用", false, move || {
                    ui.message.set("当前核心未提供节点测速接口".into())
                })),
            ));
            if name.is_empty() {
                c = c.child(dashed_note("未选择节点，请导入订阅并选择要连接的节点。"));
            } else {
                c = c.child(headline(name.to_owned())).child(note(format!(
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
        .child(dynamic(move || {
            let data = ui.preview.get();
            let Some(names) = data["names"].as_array() else {
                return card()
                    .child(section_header(
                        Icon::Layers,
                        Tone::Blue,
                        "订阅预览",
                        "会话内列表",
                        None,
                    ))
                    .child(dashed_note(
                        "导入订阅后，在这里选择节点。预览列表仅保留在本次会话。",
                    ));
            };
            let names: Vec<String> = names
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            card()
                .child(section_header(
                    Icon::Layers,
                    Tone::Blue,
                    "订阅预览",
                    format!("{} 个节点", names.len()),
                    None,
                ))
                .child(field(ui.query, "搜索节点", false))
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
                                    ui.request(
                                        "/api/v1/subscription/select",
                                        json!({"payload":preview["payload"],"name":name}),
                                        move |status| {
                                            ui.status.set(status);
                                            ui.backup.set(String::new());
                                            if ui.tab.get() == 1 {
                                                ui.navigate(0);
                                            }
                                        },
                                    );
                                })),
                        );
                    }
                    if found {
                        list
                    } else {
                        list.child(dashed_note("没有匹配的节点"))
                    }
                }))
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
                .child(row().child(button("解析并预览", true, move || {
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
                }))),
        )
        .child(dynamic(move || {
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
                        let id = string(p, "id").to_owned();
                        let name = string(p, "name").to_owned();
                        let format = string(p, "format").to_owned();
                        let kind = string(p, "kind").to_owned();
                        let nodes = p["nodes"].as_u64().unwrap_or(0);
                        let is_active = !id.is_empty() && id == active_id;
                        let meta = format!(
                            "{} · {} · {} 个节点",
                            if kind == "remote" {
                                "远程订阅"
                            } else {
                                "本地配置"
                            },
                            if format.is_empty() { "—" } else { &format },
                            nodes
                        );
                        let mut rule_view = view()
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
                                view()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .gap_0p5()
                                    .child(
                                        text(if name.is_empty() {
                                            "未命名配置".to_owned()
                                        } else {
                                            name
                                        })
                                        .text_size(px(13.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(|| theme().foreground)
                                        .truncate(),
                                    )
                                    .child(
                                        text(meta)
                                            .text_size(px(11.))
                                            .text_color(|| theme().muted_foreground)
                                            .truncate(),
                                    ),
                            );
                        if is_active {
                            rule_view = rule_view.child(badge("当前", Tone::Blue, false));
                        } else if !id.is_empty() {
                            let id = id.clone();
                            rule_view = rule_view.child(button("设为当前", false, move || {
                                ui.activate_profile(id.clone())
                            }));
                        }
                        rows = rows.child(rule_view);
                    }
                    c = c.child(rows);
                }
            }
            c
        }))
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
                    "TUN / 系统代理",
                    if s["tunMode"] == true || s["systemProxy"] == true {
                        "已开启（当前核心不支持）"
                    } else {
                        "关闭 · Rill 预览不支持"
                    },
                ))
                .child(detail_row(
                    "局域网共享 / FakeIP",
                    if s["allowLan"] == true || s["fakeIp"] == true {
                        "已开启（当前核心不支持）"
                    } else {
                        "关闭"
                    },
                ))
                .child(detail_row(
                    "日志级别",
                    if log.is_empty() { "—".to_owned() } else { log.to_owned() },
                ));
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
                "Rill 预览固定为全局 Mixed 回环模式；TUN、系统代理、局域网共享与 FakeIP 在本版本不可用。",
            ))
        }))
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
                .child(field(ui.backup, "备用节点完整名称", false))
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
        form.child(field(ui.exit_node, "当前订阅中的精确节点名", false))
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

fn routes(ui: Ui) -> View {
    view()
        .gap_4()
        .child(
            card()
                .child(section_header(
                    Icon::Activity,
                    Tone::Violet,
                    "规则命中测试",
                    "",
                    Some(badge("不可用", Tone::Slate, false)),
                ))
                .child(dashed_note(
                    "当前核心未提供规则列表与命中测试接口，无法验证某域名或 IP 最终命中的规则；此处不展示模拟结果。",
                ))
                .child(note(
                    "仅支持桌面 TCP，首条匹配优先。命中后只走指定出口，失败即断开，不降级；未命中沿用节点策略。启用后阻断所有 UDP。保存、排序和删除会重启转发。",
                )),
        )
        .child(dynamic(move || {
            if ui.busy.get() {
                return card().child(note("处理中…"));
            }
            view()
                .gap_4()
                .child(dynamic(move || route_editor(ui)))
                .child(dynamic(move || route_rows(ui)))
        }))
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
                        "系统客户端",
                        None,
                    ))
                    .child(dashed_note("读取系统客户端…"));
            }
            if let Some(e) = t["readError"].as_str() {
                return card()
                    .child(section_header(
                        Icon::Tailscale,
                        Tone::Green,
                        "Tailscale",
                        "系统客户端",
                        None,
                    ))
                    .child(warning_box(e.to_owned()));
            }
            let enabled = t["enabled"] == true;
            let available = t["available"] == true;
            let title = match string(&t, "backendState") {
                _ if !enabled => "查看你的设备".to_owned(),
                _ if !available => "客户端不可用".to_owned(),
                "Running" => t["networkName"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("已连接 Tailnet")
                    .to_owned(),
                "NeedsLogin" => "请登录 Tailscale".to_owned(),
                "NeedsMachineAuth" => "等待管理员批准".to_owned(),
                _ => "请在客户端连接网络".to_owned(),
            };
            let state_label = if !enabled {
                "已关闭"
            } else if !available {
                "不可用"
            } else {
                match string(&t, "backendState") {
                    "Running" => "运行中",
                    "NeedsLogin" => "待登录",
                    _ => "已停止",
                }
            };
            let tone = match state_label {
                "运行中" => Tone::Green,
                "待登录" => Tone::Amber,
                "不可用" => Tone::Red,
                _ => Tone::Slate,
            };
            let mut actions = row().child(button(
                if enabled {
                    "关闭联动"
                } else {
                    "开启联动"
                },
                !enabled,
                move || {
                    ui.request(
                        "/api/v1/tailscale/config",
                        json!({"enabled":!enabled}),
                        move |v| ui.tail.set(v),
                    );
                },
            ));
            if enabled {
                actions = actions.child(button("打开 Tailscale", true, move || {
                    ui.request("/api/v1/tailscale/login", json!({}), move |v| {
                        if v["opened"] != true {
                            ui.message.set("请手动打开系统 Tailscale 客户端".into())
                        }
                    });
                }));
            }
            if !available || !enabled {
                actions = actions.child(button("下载客户端", false, move || {
                    ui.open("https://tailscale.com/download")
                }));
            }
            let mut c = card()
                .child(section_header(
                    Icon::Tailscale,
                    Tone::Green,
                    "Tailscale",
                    if enabled {
                        "系统客户端"
                    } else {
                        "Lumi 联动未开启"
                    },
                    Some(badge(state_label, tone, false)),
                ))
                .child(headline(title))
                .child(note(
                    "由官方客户端管理登录、连接和出口。关闭联动不会断开系统 VPN。",
                ));
            if enabled && !available {
                let msg = t["error"]
                    .as_str()
                    .or_else(|| t["message"].as_str())
                    .unwrap_or("无法读取 Tailscale 状态");
                c = c.child(warning_box(msg.to_owned()));
            } else if enabled && string(&t, "backendState") == "NeedsLogin" {
                c = c.child(warning_box(
                    "需要在系统中完成 Tailscale 登录授权；Lumi 只读取状态，不管理登录。",
                ));
            }
            c.child(actions)
        }))
        .child(field(ui.devices, "搜索设备、系统或地址", false))
        .child(dynamic(move || {
            let t = ui.tail.get();
            let mut list = view().gap_3();
            if t["enabled"] != true || t["backendState"] != "Running" {
                return list.child(dashed_note(
                    if t["enabled"] == true && t["backendState"] == "NeedsLogin" {
                        "完成登录授权后可查看 Tailnet 设备。"
                    } else {
                        "开启 Lumi Tailscale 联动并连接后，可在此搜索、复制地址与测试设备。"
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
                        "{} · {address}",
                        if online { "在线" } else { "离线" }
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
                            json!({"target":ip,"ip":ip}),
                            move |v| {
                                ui.message.set(match v["latencyMs"].as_f64() {
                                    Some(ms) => {
                                        format!("{label} · {ms:.1} ms · {}", string(&v, "path"))
                                    }
                                    None => format!("{label} 测试失败"),
                                });
                            },
                        );
                    }));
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

fn unavailable_page(
    icon_name: Icon,
    tone: Tone,
    title: &'static str,
    desc: &'static str,
    points: &[&'static str],
) -> View {
    let mut c = card()
        .child(section_header(
            icon_name,
            tone,
            title,
            "接口不可用",
            Some(badge("不可用", Tone::Slate, false)),
        ))
        .child(
            view()
                .items_center()
                .justify_center()
                .gap_2()
                .rounded(px(14.))
                .border(px(1.))
                .border_color(|| theme().border.opacity(0.8))
                .bg(|| token_color("surface").opacity(0.6))
                .p_5()
                .child(icon(Icon::Shield, 22., || theme().muted_foreground))
                .child(
                    text("当前核心未提供此接口")
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(|| theme().foreground),
                )
                .child(
                    text(desc)
                        .text_size(px(12.))
                        .text_color(|| theme().muted_foreground),
                ),
        );
    for point in points {
        c = c.child(note(*point));
    }
    c.child(note("页面入口保留，不展示估算或模拟数据。"))
}

fn connections(ui: Ui) -> View {
    unavailable_page(
        Icon::Globe,
        Tone::Sky,
        "连接",
        "当前核心未提供活动连接、入站/出站、进程与流量明细接口。",
        &[
            "不显示估算连接数、伪造进程信息或流量拆分。",
            "Tailscale 设备的延迟测试仍可在 Tailscale 页使用。",
        ],
    )
    .child(button("打开 Tailscale", false, move || ui.navigate(3)))
}

fn logs(ui: Ui) -> View {
    unavailable_page(
        Icon::Logs,
        Tone::Amber,
        "日志",
        "当前核心未提供日志流、历史日志或级别过滤接口。",
        &[
            "无法订阅内核实时输出，也不缓存或伪造日志行。",
            "内核错误与最近错误仍显示在仪表和页头状态中。",
        ],
    )
    .child(button("刷新内核状态", false, move || ui.refresh()))
}

fn connectivity(ui: Ui) -> View {
    unavailable_page(
        Icon::Activity,
        Tone::Green,
        "测试",
        "当前核心未提供 HTTP 连通性测试、响应延迟或回退诊断接口。",
        &[
            "不生成模拟延迟、丢包或连通性结果。",
            "Tailscale ping 可在 Tailscale 页对在线设备使用。",
        ],
    )
    .child(button("打开 Tailscale", false, move || ui.navigate(3)))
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
}
