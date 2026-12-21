use super::*;
use nsh_core::element::ImageSrc;

pub(super) fn screen(ui: Ui, tab: usize) -> View {
    match tab {
        0 => view().child(dynamic(move || home(ui))),
        1 => node_page(ui),
        2 => view().child(dynamic(move || subscriptions(ui))),
        3 => tailscale(ui),
        4 => view().child(dynamic(move || rules_page(ui))),
        5 => view().child(dynamic(move || connections_page(ui))),
        6 => logs_page(ui),
        7 => view().child(dynamic(move || tests(ui))),
        _ => view().child(dynamic(move || preferences(ui))),
    }
}

fn command(ui: Ui, req: Value) {
    #[cfg(target_os = "android")]
    ui.mobile_command(req);
    #[cfg(not(target_os = "android"))]
    {
        let _ = req;
        ui.message.set("仅 Android 原生核心支持此操作".into());
    }
}

fn panel() -> View {
    card().px(px(15.)).py(px(14.)).gap(px(11.))
}

fn line() -> View {
    view()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .min_w(px(0.))
}

fn title(label: impl Into<String>) -> Text {
    text(label.into())
        .text_size(px(14.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(|| theme().foreground)
        .truncate()
}

fn setup(ui: Ui, label: &'static str) -> View {
    button(label, false, move || ui.open("lumi://vpn/setup"))
}

fn value<'a>(v: &'a Value, key: &str, fallback: &'a str) -> &'a str {
    v[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
}

fn segment(label: &'static str, active: bool) -> View {
    view()
        .flex_1()
        .items_center()
        .py(px(6.))
        .rounded(px(8.))
        .bg(move || if active { theme().card } else { theme().muted })
        .child(
            text(label)
                .text_size(px(12.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || {
                    if active {
                        theme().primary
                    } else {
                        theme().muted_foreground
                    }
                }),
        )
}

fn home(ui: Ui) -> View {
    let s = ui.status.get();
    let android = s["supervisor"] == "lumi-android-rust";
    let running = android && s["coreState"] == "running";
    let failed = android && s["coreState"] == "error";
    let started = s["startedAt"].as_u64().unwrap_or(0);
    let state = if running && started > 0 {
        format!("●  运行中 · {}", fmt_uptime(true, started))
    } else if running {
        "●  运行中".to_owned()
    } else if failed {
        "●  隧道异常 · 请先断开".to_owned()
    } else {
        "●  未连接核心".to_owned()
    };
    let selected = string(&s, "selectedNode");
    let tailscale_only = s["tailscaleOnly"] == true;
    let ts_exit = s["tailscaleExitNode"] == true;
    let tail = ui.tail.get();
    let ts_exit_label = {
        let cur = string(&tail, "exitNode");
        tail["peers"]
            .as_array()
            .and_then(|peers| {
                peers.iter().find(|p| {
                    p["exitNode"] == true
                        || (!cur.is_empty()
                            && (string(p, "id") == cur
                                || p["ips"]
                                    .as_array()
                                    .is_some_and(|ips| ips.iter().any(|ip| ip == cur))))
                })
            })
            .and_then(|p| p["name"].as_str())
            .filter(|name| !name.is_empty())
            .unwrap_or(cur)
            .to_owned()
    };
    let nodes = node_data(ui);
    let current = nodes.iter().find(|n| string(n, "name") == selected);
    let protocol = current
        .map(|n| value(n, "protocol", "系统 VPN"))
        .unwrap_or("系统 VPN");
    let delays = ui.node_delays.get();
    let delay = node_delay_result(&delays, selected)
        .filter(|d| d["ok"] == true)
        .and_then(|d| d["delayMs"].as_u64())
        .map(|ms| format!("{ms} ms"))
        .unwrap_or_else(|| "—".into());
    let hero_title = if tailscale_only {
        if ts_exit {
            "仅 Tailscale · 出口节点".to_owned()
        } else {
            "仅 Tailscale · 直连".to_owned()
        }
    } else {
        value(&s, "selectedNode", "系统 VPN").to_owned()
    };
    let hero_sub = if tailscale_only {
        if ts_exit {
            if ts_exit_label.is_empty() {
                "Tailscale Exit Node · 按上方模式分流".to_owned()
            } else {
                format!("Exit Node · {ts_exit_label}")
            }
        } else {
            "未选择出口节点 · 仅 Tailnet 走小核".to_owned()
        }
    } else {
        format!("{protocol} · 延迟 {delay}")
    };
    let mode = status_mode(&s);
    let power = view().size(px(44.)).flex_shrink_0().rounded(px(14.))
        .items_center().justify_center().active(|a| a.opacity(0.65))
        .bg(move || if running { theme().primary } else { theme().muted })
        .on_press(move || ui.open(if running || failed { "lumi://vpn/stop" } else { "lumi://vpn/start" }))
        .child(svg(ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 2v10M6 5.5a9 9 0 1 0 12 0"/></svg>"#))
            .size(px(22.)).text_color(move || if running { theme().primary_foreground } else { theme().muted_foreground }));
    let mut hero = panel()
        .child(
            line()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.))
                        .gap_1()
                        .child(note(state).text_color(move || {
                            if running {
                                tone_bg(Tone::Green)
                            } else {
                                theme().muted_foreground
                            }
                        }))
                        .child(title(hero_title).text_size(px(18.)))
                        .child(note(hero_sub)),
                )
                .child(power),
        )
        .child(
            line()
                .p(px(3.))
                .rounded(px(10.))
                .bg(|| theme().muted)
                .child(
                    segment("规则", mode == "rule")
                        .on_press(move || command(ui, json!({"op":"mode","mode":"rule"}))),
                )
                .child(
                    segment("全局", mode == "global")
                        .on_press(move || command(ui, json!({"op":"mode","mode":"global"}))),
                )
                .child(
                    segment("直连", mode == "direct")
                        .on_press(move || command(ui, json!({"op":"mode","mode":"direct"}))),
                ),
        )
        .child(note(if tailscale_only && !ts_exit {
            "未选择出口节点时仅 Tailnet 走小核，其余直连；选择出口节点后按上方模式分流"
        } else {
            "切换模式影响新连接 · 直连将绕过代理"
        }))
        .child(note(
            "仅接管 IPv4。支持 TCP、DNS 和直连 UDP；其他代理 UDP 暂不转发。",
        ));
    if !running {
        hero = hero.child(setup(ui, "打开 VPN 配置"));
    }
    let profiles = ui.profiles.get();
    let active = value(&s, "activeProfileId", string(&profiles, "activeProfileId"));
    let sub = match active_profile(&profiles, active) {
        Some(p) => profile_summary(p, true, true),
        None => panel()
            .child(title("未选择订阅"))
            .child(note("前往订阅导入或查看配置 →")),
    };
    let quick = if tailscale_only {
        let exit_options: Vec<_> = tail["peers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["exitNodeOption"] == true)
            .cloned()
            .collect();
        let current_exit = string(&tail, "exitNode").to_owned();
        let mut p = panel().gap_1p5().child(
            line().child(title("出口节点（Exit Node）")).child(
                view()
                    .on_press(move || ui.navigate(3))
                    .child(note("Tailscale →").text_color(ink)),
            ),
        );
        if exit_options.is_empty() && current_exit.is_empty() {
            p = p.child(note("暂无可选出口节点，请先在 Tailscale 页登录并刷新设备"));
        } else {
            p = p.child(button("不使用出口节点", current_exit.is_empty(), move || {
                command(ui, json!({"op": "tailscale_config", "exitNode": ""}));
            }));
            for peer in exit_options.into_iter().take(4) {
                let name = string(&peer, "name").to_owned();
                let target_ip = peer["ips"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned();
                let target = if target_ip.is_empty() {
                    string(&peer, "id").to_owned()
                } else {
                    target_ip.clone()
                };
                let selected_exit = !current_exit.is_empty()
                    && (current_exit == target || peer["exitNode"] == true);
                let label = if target_ip.is_empty() {
                    name
                } else {
                    format!("{name} · {target_ip}")
                };
                p = p.child(button(label, selected_exit, move || {
                    command(ui, json!({"op": "tailscale_config", "exitNode": target}));
                }));
            }
        }
        p
    } else {
        panel()
            .gap_1p5()
            .child(
                line().child(title("快捷切换")).child(
                    view()
                        .on_press(move || ui.navigate(1))
                        .child(note("全部 →").text_color(ink)),
                ),
            )
            .child(node_rows(ui, nodes, "", true))
    };
    view()
        .gap_3()
        .child(hero)
        .child(traffic(ui, &s))
        .child(sub.on_press(move || ui.navigate(2)))
        .child(quick)
}

fn traffic(_ui: Ui, s: &Value) -> View {
    let mut metrics = line();
    for (label, key) in [("下行速率", "downloadSpeed"), ("上行速率", "uploadSpeed")] {
        let rate = s[key]
            .as_u64()
            .map(|n| format!("{}/s", fmt_bytes(n)))
            .unwrap_or_else(|| "—".into());
        metrics = metrics.child(
            view()
                .flex_1()
                .rounded(px(10.))
                .bg(|| theme().muted)
                .px_3()
                .py(px(10.))
                .gap_0p5()
                .child(note(label))
                .child(title(rate).text_size(px(17.))),
        );
    }
    let mut result = panel()
        .child(line().child(title("实时流量")).child(note("最近 24 组")))
        .child(metrics);
    if let (Some(up), Some(down)) = (s["uploadTotal"].as_u64(), s["downloadTotal"].as_u64()) {
        result = result.child(note(format!(
            "本次 TUN  ↓ {}   ↑ {}",
            fmt_bytes(down),
            fmt_bytes(up)
        )));
    } else {
        return result.child(note("连接 VPN 后开始采样"));
    }
    let samples: Vec<(u64, u64)> = serde_json::from_value(s["samples"].clone()).unwrap_or_default();
    if samples.len() < 2 {
        return result.child(note("等待下一组采样…"));
    }
    let peak = samples
        .iter()
        .map(|&(u, d)| u.max(d))
        .max()
        .unwrap_or(0)
        .max(1) as f64;
    let mut chart = String::from(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="320" height="72" viewBox="0 0 320 72" preserveAspectRatio="none">"#,
    );
    for (down, color) in [(true, "#3982f6"), (false, "#14b8a6")] {
        let points = samples
            .iter()
            .enumerate()
            .map(|(i, &(u, d))| {
                let x = 320. * i as f64 / (samples.len() - 1) as f64;
                let y = 68. - 64. * (if down { d } else { u }) as f64 / peak;
                format!("{x:.1},{y:.1}")
            })
            .collect::<Vec<_>>()
            .join(" ");
        if down {
            chart.push_str(&format!(
                r#"<polygon points="0,68 {points} 320,68" fill="{color}" opacity="0.12"/>"#
            ));
        }
        chart.push_str(&format!(
            r#"<polyline points="{points}" fill="none" stroke="{color}" stroke-width="2"/>"#
        ));
    }
    chart.push_str("</svg>");
    result = result.child(svg(ImageSrc::svg_markup(&chart)).h(px(72.)).w_full());
    result
}

fn node_data(ui: Ui) -> Vec<Value> {
    ui.nodes.get()["nodes"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn node_rows(ui: Ui, mut nodes: Vec<Value>, query: &str, quick: bool) -> View {
    if nodes.is_empty() {
        return dashed_note("暂无节点，请先在 VPN 配置中导入订阅");
    }
    let s = ui.status.get();
    let data = ui.nodes.get();
    let selected = value(&s, "selectedNode", string(&data, "selectedNode"));
    let q = query.trim().to_lowercase();
    nodes.retain(|n| {
        ["name", "protocol", "region"]
            .iter()
            .any(|k| string(n, k).to_lowercase().contains(&q))
    });
    if nodes.is_empty() {
        return dashed_note("没有匹配的节点");
    }
    let delays = ui.node_delays.get();
    if quick {
        nodes.sort_by_key(|n| n["name"] != selected);
        nodes.truncate(2);
    } else if ui.node_sort_mode.get() == 1 {
        nodes.sort_by_key(|n| {
            let name = string(n, "name");
            match node_delay_result(&delays, name) {
                Some(d) if d["ok"] == true => (0u8, d["delayMs"].as_u64().unwrap_or(u64::MAX)),
                Some(_) => (1u8, u64::MAX),
                None => (2u8, u64::MAX),
            }
        });
    }
    let mut rows = view().gap_1();
    for n in nodes {
        let name = string(&n, "name");
        let active = !name.is_empty() && selected == name;
        let mut body = view().flex_1().min_w(px(0.)).gap_0p5().child(title(name));
        if !quick {
            body = body.child(note(value(&n, "protocol", "协议未提供")).truncate());
        }
        let select = name.to_owned();
        let probe = select.clone();
        let mut item = line()
            .rounded(px(10.))
            .px_2()
            .py(px(9.))
            .bg(move || if active { tint() } else { theme().card })
            .child(
                line()
                    .flex_1()
                    .min_w(px(0.))
                    .active(|a| a.opacity(0.65))
                    .on_press(move || command(ui, json!({"op":"select","name":select})))
                    .child(icon(
                        if active { Icon::Check } else { Icon::Globe },
                        16.,
                        ink,
                    ))
                    .child(body),
            );
        if let Some(badge) = node_delay_badge(&delays, name) {
            item = item.child(badge);
        }
        item = item.child(button("测速", false, move || {
            command(ui, json!({"op":"probe","target":"Google","name":probe}))
        }));
        rows = rows.child(item);
    }
    rows
}

fn node_page(ui: Ui) -> View {
    view()
        .gap_3()
        .child(
            line()
                .child(title("代理节点"))
                .child(
                    line()
                        .child(button("全量测速", true, move || {
                            command(ui, json!({"op": "probe_all"}));
                        }))
                        .child(dynamic(move || {
                            let by_delay = ui.node_sort_mode.get() == 1;
                            button(
                                if by_delay { "按延迟 ✓" } else { "延迟排序" },
                                false,
                                move || {
                                    ui.node_sort_mode.set(if by_delay { 0 } else { 1 });
                                },
                            )
                        })),
                ),
        )
        .child(field(ui.node_query, "搜索节点名称或协议", false))
        .child(panel().p_2().child(dynamic(move || {
            node_rows(ui, node_data(ui), &ui.node_query.get(), false)
        })))
        .child(note(
            "点选节点切换新连接。测速通过该节点请求 Google 204，不经过当前分流规则。",
        ))
        .child(setup(ui, "导入新配置"))
}

fn profile_summary(p: &Value, active: bool, compact: bool) -> View {
    if p["format"] == "Tailscale" {
        let mut header = line().child(view().flex_1().min_w(px(0.)).child(title(value(
            p,
            "name",
            "Tailscale",
        ))));
        header = if compact {
            header.child(badge("内置小核", Tone::Blue, false))
        } else if active {
            header.child(badge("使用中", Tone::Green, false))
        } else {
            header.child(badge("Tailscale", Tone::Blue, false))
        };
        return panel()
            .gap_2()
            .child(header)
            .child(note("仅使用内置 Tailscale 规则分流与 Exit Node · 切回其他订阅时自动停用小核"));
    }
    let expiry = expire_status(p["expire"].as_u64().unwrap_or(0))
        .map(|(label, _)| label)
        .unwrap_or_else(|| "未提供到期时间".into());
    let count = p["nodes"]
        .as_u64()
        .map(|n| format!("{n} 个节点"))
        .unwrap_or_else(|| "节点数未知".into());
    let mut header = line().child(view().flex_1().min_w(px(0.)).child(title(value(
        p,
        "name",
        "未命名配置",
    ))));
    header = if compact {
        header.child(note(expiry.clone()))
    } else if active {
        header.child(badge("使用中", Tone::Green, false))
    } else {
        header.child(badge(value(p, "format", "配置"), Tone::Slate, false))
    };
    let mut summary = panel().gap_2().child(header);
    let usage = match (p["used"].as_u64(), p["total"].as_u64()) {
        (Some(used), Some(total)) if total > 0 => {
            let ratio = (used as f32 / total as f32).min(1.);
            summary = summary.child(
                view()
                    .h(px(5.))
                    .rounded(px(5.))
                    .bg(|| theme().muted)
                    .child(view().h(px(5.)).rounded(px(5.)).w(relative(ratio)).bg(ink)),
            );
            format!("{} / {}", fmt_bytes(used), fmt_bytes(total))
        }
        _ => "未提供流量额度".into(),
    };
    summary = summary.child(line().child(note(usage)).child(note(count)));
    if !compact {
        summary = summary.child(note(expiry));
    }
    summary
}

fn subscriptions(ui: Ui) -> View {
    let profiles = ui.profiles.get();
    let s = ui.status.get();
    let active = value(&s, "activeProfileId", string(&profiles, "activeProfileId"));
    if let Some(id) = ui.edit_profile_id.get() {
        let Some(p) = active_profile(&profiles, &id) else {
            return panel().child(button("返回订阅列表", false, move || {
                ui.edit_profile_id.set(None)
            }));
        };
        let current = id == active;
        let is_ts = p["format"] == "Tailscale";
        let mut included = panel().child(title("包含节点"));
        if current {
            included = included.child(node_rows(ui, node_data(ui), "", false));
        } else if let Some(items) = p["items"].as_array() {
            for n in items {
                included = included.child(detail_row(string(n, "name"), string(n, "protocol")));
            }
        }
        let mut actions = profile_summary(p, current, false)
            .child(detail_row("格式", string(p, "format")))
            .child(note(if is_ts {
                "激活后将按需拉起内置 Tailscale 小核；切换配置前请先断开 VPN".to_owned()
            } else {
                format!(
                    "上次导入跳过 {} 项 · 管理配置前请断开 VPN",
                    p["skipped"]
                )
            }));
        if !current {
            let key = id.clone();
            actions = actions.child(button("激活", true, move || {
                command(ui, json!({"op":"activate","id":key}))
            }));
        }
        if is_ts {
            actions = actions.child(button("前往配置 Exit Node →", false, move || {
                ui.edit_profile_id.set(None);
                ui.navigate(3);
            }));
        } else if p["hasUrl"] == true {
            let key = id.clone();
            actions = actions.child(button("从原 HTTPS 地址更新", false, move || {
                command(ui, json!({"op":"update","id":key}))
            }));
        } else {
            actions = actions.child(note("本地配置 · 内容变更请重新导入"));
        }
        let confirm = ui.confirm_delete_ruleset.get().as_deref() == Some(id.as_str());
        actions = actions.child(button(
            if confirm {
                "确认删除此配置"
            } else {
                "删除配置"
            },
            false,
            move || {
                if confirm {
                    ui.confirm_delete_ruleset.set(None);
                    command(ui, json!({"op":"delete","id":id}));
                } else {
                    ui.confirm_delete_ruleset.set(Some(id.clone()));
                }
            },
        ));
        let mut detail = view()
            .gap_3()
            .child(button("返回列表", false, move || {
                ui.confirm_delete_ruleset.set(None);
                ui.edit_profile_id.set(None);
            }))
            .child(actions);
        if !is_ts {
            detail = detail.child(included);
        }
        return detail;
    }
    let has_ts_profile = profiles["profiles"]
        .as_array()
        .is_some_and(|a| a.iter().any(|p| p["format"] == "Tailscale"));
    let mut list = view().gap_3().child(
        line()
            .child(setup(ui, "导入文件").flex_1())
            .child(button("拉取订阅", true, move || ui.open("lumi://vpn/setup")).flex_1()),
    );
    if !has_ts_profile {
        list = list.child(button("添加 Tailscale 模式", false, move || {
            command(ui, json!({"op": "add_tailscale_profile"}))
        }));
    }
    let Some(items) = profiles["profiles"].as_array().filter(|a| !a.is_empty()) else {
        return list.child(panel().child(dashed_note("暂无订阅，请导入配置")));
    };
    for p in items {
        let id = string(p, "id").to_owned();
        let mut item = profile_summary(p, !id.is_empty() && id == active, false);
        if !id.is_empty() {
            item = item
                .child(note("详情 ›").text_color(ink))
                .active(|a| a.opacity(0.7))
                .on_press(move || ui.edit_profile_id.set(Some(id.clone())));
        }
        list = list.child(item);
    }
    list
}

fn flag(v: &Value) -> &'static str {
    match v.as_bool() {
        Some(true) => "已开启",
        Some(false) => "已关闭",
        None => "未提供",
    }
}

fn format_mb(bytes: u64) -> String {
    if bytes == 0 {
        return "0 MB".into();
    }
    format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
}

fn preferences(ui: Ui) -> View {
    let s = ui.status.get();
    let settings = &s["settings"];
    let dns = &settings["dns"];
    let upd = ui.mobile_update.get();
    let cur_ver = value(&s, "version", "未知");
    let has_update = upd["hasUpdate"] == true;
    let ready = upd["readyToInstall"] == true;
    let latest_ver = string(&upd, "latestVersion").to_owned();
    let upd_mode = string(&upd, "mode").to_owned();
    let dl_size = upd["downloadSize"].as_u64().unwrap_or(0);
    let full_size = upd["fullSize"].as_u64().unwrap_or(0);
    let release_url = {
        let u = string(&upd, "releaseUrl");
        if u.is_empty() {
            "https://github.com/xiaoyumuxi/Lumi-release/releases".to_owned()
        } else {
            u.to_owned()
        }
    };

    let mut update_panel = panel().child(
        line()
            .child(title("应用更新"))
            .child(badge(format!("v{cur_ver}"), Tone::Slate, false)),
    );
    if upd.is_null() {
        update_panel = update_panel
            .child(note("支持应用内检查更新，优先通过 BSDIFF 增量补丁下载，校验通过后由系统安装器安装。"))
            .child(button("检查更新", true, move || {
                command(ui, json!({"op":"update_check"}))
            }));
    } else if !has_update {
        update_panel = update_panel
            .child(detail_row("检查结果", format!("已是最新版本（v{cur_ver}）")))
            .child(button("重新检查", false, move || {
                command(ui, json!({"op":"update_check"}))
            }));
    } else {
        let mode_label = match upd_mode.as_str() {
            "delta" => format!("增量补丁 · {}（完整包 {}）", format_mb(dl_size), format_mb(full_size)),
            "cached" => "已下载并校验完成".into(),
            _ => format!("完整安装包 · {}", format_mb(if dl_size > 0 { dl_size } else { full_size })),
        };
        let upd_notes = string(&upd, "notes").to_owned();
        update_panel = update_panel
            .child(detail_row("发现新版本", format!("v{latest_ver}")))
            .child(detail_row("更新方式", mode_label));
        if !upd_notes.is_empty() {
            update_panel = update_panel.child(dashed_note(upd_notes));
        }
        if ready {
            update_panel = update_panel.child(
                view()
                    .flex_row()
                    .gap_2()
                    .child(button("立即安装", true, move || {
                        ui.open("lumi://update/install")
                    }))
                    .child(button("重新检查", false, move || {
                        command(ui, json!({"op":"update_check"}))
                    })),
            );
        } else {
            let dl_label = if upd_mode == "delta" {
                format!("增量更新（{}）", format_mb(dl_size))
            } else {
                format!("下载更新（{}）", format_mb(if dl_size > 0 { dl_size } else { full_size }))
            };
            update_panel = update_panel.child(
                view()
                    .flex_row()
                    .gap_2()
                    .child(button(dl_label, true, move || {
                        command(ui, json!({"op":"update_download"}))
                    }))
                    .child(button("重新检查", false, move || {
                        command(ui, json!({"op":"update_check"}))
                    })),
            );
        }
    }
    update_panel = update_panel.child(button("查看官方发布页", false, move || {
        ui.open(&release_url)
    }));

    view().gap_3()
        .child(panel().child(title("连接与 VPN"))
            .child(detail_row("当前模式",status_mode(&s)))
            .child(button("前往首页切换模式",false,move ||ui.navigate(0)))
            .child(setup(ui,"打开 VPN 配置")))
        .child(panel().child(title("网络与 DNS"))
            .child(note("直连 DNS · IP:端口")).child(field(ui.dns_direct,"223.5.5.5:53",false))
            .child(note("远程 DNS · IP:端口")).child(field(ui.dns_remote,"1.1.1.1:53",false))
            .child(note("FakeIP IPv4 网段")).child(field(ui.dns_fake_range,"198.18.0.0/15",false))
            .child(detail_row("FakeIP",flag(&dns["fakeIp"])))
            .child(button("断开后保存 DNS",true,move ||command(ui,json!({"op":"dns","dns":{"fakeIp":true,"fakeIpRange":ui.dns_fake_range.get_untracked(),"directServer":ui.dns_direct.get_untracked(),"remoteServer":ui.dns_remote.get_untracked()}})))))
        .child(panel().child(title("系统偏好"))
            .child(detail_row("开机自动启动", "由系统管理"))
            .child(detail_row("连接状态提醒", "由系统管理"))
            .child(line().child(note("切换主题")).child(theme_button())))
        .child(panel().child(title("备份与恢复"))
            .child(note("导出当前订阅、路由规则与 DNS 配置为 JSON，或粘贴备份后恢复（恢复前需断开 VPN）。"))
            .child(field(ui.backup, "点击「导出备份」生成，或在此粘贴备份 JSON", false))
            .child(view().flex_row().gap_2()
                .child(button("导出备份", false, move || command(ui, json!({"op":"backup_export"}))))
                .child(button("复制备份", false, move || {
                    let raw = ui.backup.get_untracked();
                    if raw.trim().is_empty() {
                        ui.message.set("请先导出备份".into());
                    } else {
                        ui.copy(raw);
                    }
                }))
                .child(button("恢复备份", true, move || {
                    let raw = ui.backup.get_untracked();
                    command(ui, json!({"op":"backup_import","raw":raw}))
                }))))
        .child(update_panel)
}

fn tailscale(ui: Ui) -> View {
    view().child(dynamic(move || {
        let tail = ui.tail.get();
        let s = ui.status.get();
        let installed = tail["installed"].as_bool().unwrap_or(true);
        let enabled = tail["enabled"] == true;
        let running = tail["running"] == true;
        let logged_in = tail["loggedIn"] == true;
        let state = value(&tail, "backendState", string(&s, "tailscaleState"));
        let auth_url = string(&tail, "authUrl").to_owned();
        let err_text = string(&tail, "error").to_owned();
        let accept_routes = tail["acceptRoutes"] == true;
        let current_exit = string(&tail, "exitNode").to_owned();
        let ips: Vec<String> = tail["tailscaleIPs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect();
        let ip_display = if ips.is_empty() {
            "未分配".to_owned()
        } else {
            ips.join(" · ")
        };

        let mut card = panel()
            .child(line().child(title("内置 Tailscale 小核")).child(match state {
                "Running" => badge("已连接", Tone::Green, false),
                "NeedsLogin" => badge("待登录", Tone::Amber, false),
                "Starting" => badge("启动中", Tone::Slate, false),
                "Stopped" => badge("已停止", Tone::Slate, false),
                _ => badge("未连接", Tone::Slate, false),
            }))
            .child(detail_row("节点名称", value(&tail, "hostname", "lumi-android")))
            .child(detail_row("Tailnet", value(&tail, "tailnet", "未登录")))
            .child(detail_row("本机 IP", ip_display))
            .child(detail_row(
                "出口节点",
                if current_exit.is_empty() {
                    "未使用"
                } else {
                    current_exit.as_str()
                },
            ))
            .child(detail_row("接收子网路由", flag(&tail["acceptRoutes"])));

        if !installed {
            card = card.child(dashed_note(
                "未找到内置 Tailscale 小核（liblumi_tailscale.so），请重新安装完整 APK。",
            ));
        }
        if !err_text.is_empty() {
            card = card.child(dashed_note(err_text));
        }

        let mut actions = line().child(button(
            if enabled { "停用小核" } else { "启用内置 Tailscale" },
            !enabled,
            move || {
                command(ui, json!({"op": "tailscale_config", "enabled": !enabled}));
            },
        ));
        if enabled {
            if logged_in {
                actions = actions.child(button("退出登录", false, move || {
                    command(ui, json!({"op": "tailscale_logout"}));
                }));
            } else {
                actions = actions.child(button("登录 Tailnet", true, move || {
                    command(ui, json!({"op": "tailscale_login"}));
                }));
            }
            actions = actions.child(button(
                if accept_routes {
                    "关闭子网路由"
                } else {
                    "接收子网路由"
                },
                false,
                move || {
                    command(
                        ui,
                        json!({"op": "tailscale_config", "acceptRoutes": !accept_routes}),
                    );
                },
            ));
        }
        card = card.child(actions);

        let tailscale_only = s["tailscaleOnly"] == true;
        if !tailscale_only {
            card = card.child(button("切到仅 Tailscale 模式", false, move || {
                command(ui, json!({"op": "add_tailscale_profile"}));
            }));
        } else {
            let exit_ready = s["tailscaleExitNode"] == true || !current_exit.is_empty();
            card = card.child(note(if exit_ready {
                "当前为「仅 Tailscale」模式：普通流量按「规则 / 全局 / 直连」经出口节点或直连；到「订阅」页激活其他订阅即可切回代理并自动停用小核。"
            } else {
                "当前为「仅 Tailscale」模式：未选择出口节点时仅 Tailnet 走内置小核，其余直连。在下方选择出口节点后即可按规则分流。"
            }));
        }

        if !auth_url.is_empty() && !logged_in {
            let link = auth_url.clone();
            card = card.child(button("打开登录授权链接", true, move || ui.open(link.clone())));
        }
        if enabled && running {
            card = card.child(note(
                "开启 Lumi VPN 后，100.64.0.0/10、*.ts.net 及子网路由自动分流至内置小核，无需官方客户端。",
            ));
        }

        let peer_list = tail["peers"].as_array().cloned().unwrap_or_default();
        let exit_options: Vec<_> = peer_list
            .iter()
            .filter(|p| p["exitNodeOption"] == true)
            .cloned()
            .collect();

        let mut root = view().gap_3().child(card);

        if enabled && (!exit_options.is_empty() || !current_exit.is_empty()) {
            let mut exit_panel = panel()
                .child(title("出口节点（Exit Node）"))
                .child(button("不使用出口节点", current_exit.is_empty(), move || {
                    command(ui, json!({"op": "tailscale_config", "exitNode": ""}));
                }));
            for p in exit_options {
                let name = string(&p, "name").to_owned();
                let target_ip = p["ips"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned();
                let target = if target_ip.is_empty() {
                    string(&p, "id").to_owned()
                } else {
                    target_ip.clone()
                };
                let selected = !current_exit.is_empty()
                    && (current_exit == target || p["exitNode"] == true);
                let label = if target_ip.is_empty() {
                    name
                } else {
                    format!("{name} · {target_ip}")
                };
                exit_panel = exit_panel.child(button(label, selected, move || {
                    command(ui, json!({"op": "tailscale_config", "exitNode": target}));
                }));
            }
            root = root.child(exit_panel);
        }

        let mut peers = panel().child(title(format!("Tailnet 设备 · {}", peer_list.len())));
        if !peer_list.is_empty() {
            for p in peer_list {
                let peer_ip = p["ips"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .or_else(|| p["ip"].as_str())
                    .unwrap_or_default()
                    .to_owned();
                let mut meta = peer_ip.clone();
                let relay = string(&p, "relay");
                if !relay.is_empty() {
                    meta = format!("{meta} · {relay}");
                }
                let ping_ip = peer_ip.clone();
                let mut row = line()
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.))
                            .child(title(string(&p, "name")))
                            .child(note(meta)),
                    )
                    .child(note(if p["online"] == true {
                        "在线"
                    } else {
                        "离线"
                    }));
                if p["online"] == true && !ping_ip.is_empty() {
                    row = row.child(button("Ping", false, move || {
                        command(ui, json!({"op": "tailscale_ping", "ip": ping_ip}));
                    }));
                }
                peers = peers.child(row);
            }
        } else {
            peers = peers.child(dashed_note(if enabled {
                "暂无 Tailnet 设备，请先完成登录后刷新查看。"
            } else {
                "启用内置 Tailscale 小核后即可接入 Tailnet 并与代理共存分流。"
            }));
        }
        root.child(peers)
    }))
}

fn mobile_policies(ui: Ui, data: &Value) -> View {
    let active = string(data, "activeRuleProfileId");
    let profile = string(data, "activeProfileId").to_owned();
    let default = data["defaultRuleProfile"].as_str().unwrap_or("global");
    let mut plans = panel().child(title("分流方案")).child(note(
        "绑定当前订阅优先于默认方案。规则模式下，新连接立即生效。",
    ));
    if !profile.is_empty() {
        let p = profile.clone();
        plans = plans.child(button(
            "当前订阅跟随默认",
            string(data, "binding").is_empty(),
            move || {
                command(ui, json!({"op":"planBind","profile":p,"id":""}));
            },
        ));
    }
    for item in data["ruleProfiles"].as_array().into_iter().flatten() {
        let id = string(item, "id");
        let key = id.to_owned();
        let mut actions = view().flex_row().flex_wrap().gap_2().child(button(
            if id == default {
                "默认方案"
            } else {
                "设为默认"
            },
            id == default,
            move || command(ui, json!({"op":"planDefault","id":key})),
        ));
        if !profile.is_empty() {
            let key = id.to_owned();
            let p = profile.clone();
            actions = actions.child(button(
                "绑定当前订阅",
                string(data, "binding") == id,
                move || command(ui, json!({"op":"planBind","id":key,"profile":p})),
            ));
        }
        if item["custom"] == true {
            actions = actions.child(rule_delete(ui, "planDelete", id));
        }
        plans = plans
            .child(title(format!(
                "{}{}",
                string(item, "name"),
                if id == active { " · 当前生效" } else { "" }
            )))
            .child(actions);
    }
    plans.child(field(ui.new_rp_id,"方案 ID（英文、数字、-、_）",false))
        .child(field(ui.new_rp_name,"方案名称",false))
        .child(button("复制当前方案为新方案",false,move ||command(ui,json!({"op":"planCreate","id":ui.new_rp_id.get_untracked().trim(),"name":ui.new_rp_name.get_untracked().trim()}))))
}

fn rule_delete(ui: Ui, op: &'static str, id: &str) -> View {
    let key = format!("{op}:{id}");
    let name = id.to_owned();
    let confirm = ui.confirm_delete_ruleset.get().as_ref() == Some(&key);
    button(
        if confirm { "确认删除" } else { "删除" },
        false,
        move || {
            if confirm {
                ui.confirm_delete_ruleset.set(None);
                command(ui, json!({"op":op,"id":name,"name":name}));
            } else {
                ui.confirm_delete_ruleset.set(Some(key.clone()));
            }
        },
    )
}

fn mobile_sets(ui: Ui, data: &Value) -> View {
    let mut sets = panel()
        .child(title("规则集 · .rrs"))
        .child(note("点选规则集填入下方编辑器，选择动作后添加到当前方案。"));
    for item in data["ruleSets"].as_array().into_iter().flatten() {
        let name = string(item, "name").to_owned();
        let key = name.clone();
        let mut actions =
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(button(name.clone(), false, move || {
                    ui.new_rule_type.set("RULE-SET".into());
                    ui.new_rule_payload.set(key.clone());
                }));
        if item["remote"] == true {
            let key = name.clone();
            actions = actions.child(button("更新", false, move || {
                command(ui, json!({"op":"setRefresh","name":key}))
            }));
        }
        if item["builtin"] != true {
            actions = actions.child(rule_delete(ui, "setDelete", &name));
        }
        sets = sets.child(actions);
    }
    sets.child(field(ui.new_ruleset_name,"规则集名称（不含 .rrs）",false))
        .child(field(ui.new_ruleset_source,"HTTPS 地址、规则文本或 base64: 开头的 .rrs",false))
        .child(button("导入规则集",true,move ||command(ui,json!({"op":"setImport","name":ui.new_ruleset_name.get_untracked().trim(),"source":ui.new_ruleset_source.get_untracked().trim()}))))
}

fn rules_page(ui: Ui) -> View {
    let data = ui.rules.get();
    if !data["rules"].is_array() {
        return panel().child(note("正在读取路由规则…"));
    }
    let rules = data["rules"].as_array().cloned().unwrap_or_default();
    let mut rows = panel()
        .child(protocol_routing_controls(ui))
        .child(title(format!("自定义规则 · {}", rules.len())))
        .child(note("规则模式按顺序首次命中生效；未命中使用 GLOBAL。"));
    for (i, r) in rules.iter().enumerate() {
        let mut actions = line().child(note(string(r, "target")));
        for (label, to) in [
            ("↑", i.checked_sub(1)),
            ("↓", (i + 1 < rules.len()).then_some(i + 1)),
            ("删除", Some(i)),
        ] {
            if let Some(to) = to {
                actions = actions.child(button(label, false, move || {
                    let mut list = ui.rules.get_untracked()["rules"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default();
                    if i >= list.len() || to >= list.len() {
                        return;
                    }
                    if i == to {
                        list.remove(i);
                    } else {
                        list.swap(i, to);
                    }
                    command(ui, json!({"op":"rules","rules":list}));
                }));
            }
        }
        rows = rows
            .child(title(format!(
                "{}. {} · {}",
                i + 1,
                string(r, "type"),
                string(r, "payload")
            )))
            .child(actions);
    }
    let mut targets = line();
    for key in ["GLOBAL", "DIRECT", "REJECT"] {
        targets = targets.child(button(key, ui.new_rule_target.get() == key, move || {
            ui.new_rule_target.set(key.into())
        }));
    }
    let matched = ui.rule_match.get();
    let mut check = panel()
        .child(title("当前模式命中测试 · TCP 443"))
        .child(field(ui.rule_query, "域名或 IPv4", false))
        .child(button("测试", true, move || {
            command(
                ui,
                json!({"op":"match","host":ui.rule_query.get_untracked()}),
            )
        }));
    if matched.is_object() {
        check = check.child(note(format!(
            "{} → {}",
            string(&matched, "rule"),
            string(&matched, "action")
        )));
    }
    let root = view()
        .gap_3()
        .child(check)
        .child(mobile_policies(ui, &data))
        .child(mobile_sets(ui, &data))
        .child(rows);
    if data["activeRuleProfileId"] == "builtin-cn-direct" {
        return root.child(note("内置方案只读，请复制后编辑。"));
    }
    root.child(panel().child(title("添加规则"))
        .child(note("类型：RULE-SET / DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / IP-CIDR6 / DST-PORT / NETWORK / MATCH"))
        .child(field(ui.new_rule_type,"DOMAIN-SUFFIX",false)).child(field(ui.new_rule_payload,"匹配内容",false)).child(targets)
        .child(button("添加到末尾",true,move ||{
            let mut rules=ui.rules.get_untracked()["rules"].as_array().cloned().unwrap_or_default();
            rules.push(json!({"type":ui.new_rule_type.get_untracked().trim().to_uppercase(),"payload":ui.new_rule_payload.get_untracked().trim(),"target":ui.new_rule_target.get_untracked()}));
            command(ui,json!({"op":"rules","rules":rules}));
        })))
}

fn connections_page(ui: Ui) -> View {
    let data = ui.connections.get();
    let mut rows = panel().child(title("活动 TCP 连接"));
    match data["connections"].as_array() {
        Some(items) if items.is_empty() => rows.child(dashed_note("暂无活动连接")),
        Some(items) => {
            for c in items {
                rows = rows.child(
                    view()
                        .gap_1()
                        .child(title(string(c, "target")))
                        .child(note(format!(
                            "{} · {} → {}",
                            string(c, "network"),
                            string(c, "source"),
                            string(c, "outbound")
                        )))
                        .child(note(format!(
                            "{} · ↑ {} ↓ {}",
                            string(c, "rule"),
                            fmt_bytes(c["upload"].as_u64().unwrap_or(0)),
                            fmt_bytes(c["download"].as_u64().unwrap_or(0))
                        ))),
                );
            }
            rows
        }
        None => rows.child(dashed_note("当前核心未提供活动连接明细")),
    }
}

fn logs_page(ui: Ui) -> View {
    view()
        .gap_3()
        .child(field(ui.logs_query, "搜索日志", false))
        .child(panel().child(title("内核日志")).child(dynamic(move || {
            let data = ui.logs.get();
            if !data["entries"].is_array() {
                return dashed_note("当前核心未提供日志流");
            }
            let entries = filtered_logs(&data, "all", &ui.logs_query.get());
            if entries.is_empty() {
                return dashed_note("暂无匹配日志");
            }
            let mut rows = view().gap_2();
            for entry in entries {
                let msg = string(&entry, "message");
                let lower = msg.to_lowercase();
                let sensitive = [
                    "://",
                    "token",
                    "secret",
                    "password",
                    "authorization",
                    "key=",
                    "cookie",
                ]
                .iter()
                .any(|tag| lower.contains(*tag));
                rows = rows.child(note(format!(
                    "{} UTC · {}  {}",
                    log_clock(&entry),
                    string(&entry, "level").to_uppercase(),
                    if sensitive {
                        "[已隐藏敏感内容]"
                    } else {
                        msg
                    }
                )));
            }
            rows
        })))
}

fn tests(ui: Ui) -> View {
    let targets = ui.conn_targets.get();
    let results = ui.conn_results.get();
    let mut rows = panel().child(
        line()
            .child(title("所选节点 · HTTPS 连通性"))
            .child(button("全部测试", true, move || {
                command(
                    ui,
                    json!({
                        "op": "probe_connectivity_all",
                        "name": ui.status.get_untracked()["selectedNode"],
                    }),
                );
            })),
    );
    let status = ui.status.get();
    if string(&status, "selectedNode").is_empty() {
        return rows.child(note("请先激活配置"));
    }
    for target in targets["targets"].as_array().into_iter().flatten() {
        let id = string(target, "id").to_owned();
        let r = &results[&id];
        let label = match r["ok"].as_bool() {
            Some(true) => format!("{} ms · HTTP {}", r["delayMs"], r["httpStatus"]),
            Some(false) => "探测失败或超时".into(),
            None => "未测试".into(),
        };
        rows=rows.child(line().child(view().flex_1().child(title(&id)).child(note(label))).child(button("测试",true,move ||{
            command(ui,json!({"op":"probe","target":id,"name":ui.status.get_untracked()["selectedNode"],"connectivity":true}));
        })));
    }
    rows.child(note("通过选定节点发起请求，不代表设备系统 VPN 已连接。"))
}
