use super::*;
use nsh_core::element::ImageSrc;

pub(super) fn screen(ui: Ui, tab: usize) -> View {
    // The picker owns a stable snapshot. Live byte counters must never
    // reconstruct the pressed row between touch-down and touch-up.
    if matches!(tab, 0 | 3) {
        return view().child(dynamic(move || {
            if let Some((items, chosen)) = ui.exit_choices.get() {
                let mut picker = panel().child(line().child(title("出口节点"))
                    .child(button("取消", false, move || ui.exit_choices.set(None))));
                for (target, label) in items {
                    let selected = target == chosen;
                    let mut row = line().min_h(px(48.)).child(view().flex_1().child(title(label)));
                    if selected { row = row.child(icon(Icon::Check, 18., ink)); }
                    picker = picker.child(row.active(|a| a.bg(|| theme().muted)).on_press(move || {
                        if ui.busy.get_untracked() { return; }
                        ui.exit_choices.set(None);
                        if !selected { command(ui, json!({"op":"tailscale_config", "exitNode":target})); }
                    }));
                }
                return picker;
            }
            let mut body = view().gap_3().child(dynamic(move || {
                let warning = ui.tail.with(|t| state::exit_warning(t).unwrap_or_default().to_owned());
                if warning.is_empty() { view() } else { warning_box(warning) }
            }));
            body = if tab == 0 { body.child(dynamic(move || home(ui))) } else { body.child(tailscale(ui)) };
            body
        }));
    }
    match tab {
        1 => node_page(ui),
        2 => view().child(dynamic(move || subscriptions(ui))),
        4 => rules::page(ui),
        5 => connections_page(ui),
        6 => logs_page(ui),
        7 => view().gap_3().child(custom_test(ui)).child(dynamic(move || tests(ui))),
        _ => view().child(dynamic(move || preferences(ui))),
    }
}

pub(super) fn command(ui: Ui, req: Value) {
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

fn setup(ui: Ui, label: &'static str, primary: bool) -> View {
    button(label, primary, move || ui.open("lumi://vpn/setup"))
}

/// Connects or disconnects; without a subscription there is nothing to connect
/// to, so it opens the import page instead.
pub(crate) fn toggle_vpn(ui: Ui) {
    let s = ui.status.get_untracked();
    ui.open(match s.core_state {
        CoreState::Running | CoreState::Error => "lumi://vpn/stop",
        _ if s.active_profile_id.as_deref().unwrap_or_default().is_empty() => "lumi://vpn/setup",
        _ => "lumi://vpn/start",
    });
}

/// Peers that can act as an exit node, as one choice.
fn exit_choice(ui: Ui, tail: &Value) -> Option<View> {
    let current = string(tail, "exitNode");
    let mut items = vec![(String::new(), "不使用".to_owned())];
    let mut chosen = String::new();
    for peer in tail["peers"].as_array().into_iter().flatten() {
        if peer["exitNodeOption"] != true {
            continue;
        }
        let ip = peer["ips"][0].as_str().unwrap_or_default();
        let target = if ip.is_empty() { string(peer, "id") } else { ip };
        if !current.is_empty() && (current == target || peer["exitNode"] == true) {
            chosen = target.to_owned();
        }
        let offline = if peer["online"] == true { "" } else { "（离线）" };
        items.push((target.to_owned(), format!("{}{offline}", string(peer, "name"))));
    }
    if !current.is_empty() && chosen.is_empty() {
        chosen = current.to_owned();
        items.push((chosen.clone(), chosen.clone()));
    }
    (items.len() > 1).then(|| {
        let label = items.iter().find(|(key,_)| key == &chosen)
            .map(|(_,s)| s.clone()).unwrap_or_else(|| "不使用".into());
        line().min_h(px(48.)).child(title(label))
            .child(icon(Icon::ChevronDown, 16., ink)).label("选择出口节点")
            .on_press(move || {
                ui.exit_choices.set(Some((items.clone(), chosen.clone())));
            })
    })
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
    let android = s.supervisor == "lumi-android-rust";
    let running = android && s.running();
    let failed = android && s.core_state == CoreState::Error;
    let started = s.started_at.unwrap_or(0);
    let state = if running && started > 0 {
        format!("●  已连接 · {}", fmt_uptime(true, started))
    } else if running {
        "●  已连接".to_owned()
    } else if failed {
        "●  连接异常，请断开后重试".to_owned()
    } else {
        "●  未连接".to_owned()
    };
    let selected = s.selected_node.as_str();
    let tailscale_only = s.tailscale_only;
    let ts_exit = s.tailscale_exit_node;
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
    let protocol = current.map(|n| string(n, "protocol")).unwrap_or_default();
    let delays = ui.node_delays.get();
    let delay = node_delay_result(&delays, selected)
        .filter(|d| d["ok"] == true)
        .and_then(|d| d["delayMs"].as_u64())
        .map(|ms| format!(" · {ms} ms"))
        .unwrap_or_default();
    let hero_title = if tailscale_only {
        if ts_exit {
            "Tailscale 出口节点".to_owned()
        } else {
            "仅 Tailscale".to_owned()
        }
    } else {
        or(&s.selected_node, "还没有订阅").to_owned()
    };
    let hero_sub = if tailscale_only {
        if ts_exit {
            if ts_exit_label.is_empty() {
                "普通流量经出口节点".to_owned()
            } else {
                format!("经 {ts_exit_label} 上网")
            }
        } else {
            "只连接 Tailscale 设备，其余直连".to_owned()
        }
    } else {
        format!("{protocol}{delay}")
    };
    let mode = s.mode();
    let power = view().size(px(52.)).flex_shrink_0().rounded(px(26.))
        .items_center().justify_center().active(|a| a.opacity(0.65))
        .bg(move || if running { theme().primary } else { theme().muted })
        .role(AccessibilityRole::Button)
        .label(if running || failed { "断开 VPN" } else { "连接 VPN" })
        .on_press(move || toggle_vpn(ui))
        .child(svg(ImageSrc::svg_markup(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 2v10M6 5.5a9 9 0 1 0 12 0"/></svg>"#))
            .size(px(22.)).text_color(move || if running { theme().primary_foreground } else { theme().muted_foreground }));
    let hero = panel()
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
        );
    let hero = if running { with_network_health(hero, ui, &s) } else { hero };
    let hero = hero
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
        .child(note(match mode {
            "global" => "全部流量都走当前节点",
            "direct" => "全部流量都不走代理",
            _ => "按规则决定哪些流量走代理",
        }));
    if s.active_profile_id.as_deref().unwrap_or_default().is_empty() {
        return view()
            .gap_3()
            .child(hero.child(setup(ui, "添加订阅", true)))
            .child(tailscale_offer(ui));
    }
    let profiles = ui.profiles.get();
    let active = or(s.active_profile_id.as_deref().unwrap_or_default(), profiles.active_profile_id.as_deref().unwrap_or_default());
    let sub = match active_profile(&profiles, active) {
        Some(p) => profile_summary(p, true, true),
        None => panel().child(note("添加订阅后，这里会显示流量和到期时间")),
    };
    let quick = if tailscale_only {
        panel()
            .child(line().child(title("出口节点")).child(
                view().on_press(move || ui.navigate(3)).child(note("Tailscale →").text_color(ink)),
            ))
            .child(exit_choice(ui, &tail).unwrap_or_else(|| {
                view().child(note("没有可用的出口节点。先在 Tailscale 页登录，并在其他设备上开启出口节点。"))
            }))
    } else {
        panel()
            .gap_1p5()
            .child(
                line().child(title("快速切换")).child(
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
        .child(overview::egress(ui))
        .child(sub.on_press(move || ui.navigate(2)))
        .child(quick)
}

fn traffic(ui: Ui, s: &Core) -> View {
    let mut result = panel().child(title("实时流量")).child(overview::metrics(ui,s,true));
    if !s.running() { return result.child(note("连接后显示实时速度")); }
    let samples = &s.samples;
    if samples.len() < 2 {
        return result.child(note("正在统计…"));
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
        return dashed_note("还没有节点，请先添加订阅");
    }
    let s = ui.status.get();
    let data = ui.nodes.get();
    let selected = or(&s.selected_node, string(&data, "selectedNode"));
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
        nodes.truncate(4);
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
            body = body.child(note(string(&n, "protocol")).truncate());
        }
        let select = name.to_owned();
        let item = line()
            .rounded(px(10.))
            .px_2()
            .py(px(9.))
            .bg(move || if active { tint() } else { theme().card })
            .role(AccessibilityRole::Button)
            .label(format!("使用节点 {name}"))
            .active(|a| a.opacity(0.65))
            .on_press(move || {
                if !active {
                    command(ui, json!({"op":"select","name":select}));
                }
            })
            .child(
                line()
                    .flex_1()
                    .min_w(px(0.))
                    .child(icon(if active { Icon::Check } else { Icon::Globe }, 16., ink))
                    .child(body),
            )
            .child(delay_action(ui, node_delay_result(&delays, name), name.to_owned()));
        rows = rows.child(item);
    }
    rows
}

fn node_page(ui: Ui) -> View {
    view()
        .gap_3()
        .child(field(ui.node_query, "搜索节点", false))
        .child(
            line()
                .child(dynamic(move || {
                    let sort = ui.node_sort_mode.get().to_string();
                    choice("排序", vec![("0".into(), "默认顺序".into()), ("1".into(), "延迟低的在前".into())],
                        &sort, move |v| ui.node_sort_mode.set(if v == "1" { 1 } else { 0 }))
                }))
                .child(button("全部测速", false, move || {
                    command(ui, json!({"op": "probe_all"}));
                })),
        )
        .child(panel().p_2().child(dynamic(move || {
            node_rows(ui, node_data(ui), &ui.node_query.get(), false)
        })))
}

fn profile_summary(p: &Profile, active: bool, compact: bool) -> View {
    if p.is_tailscale() {
        let mut header = line().child(view().flex_1().min_w(px(0.)).child(title(or(&p.name,
            "Tailscale",
        ))));
        header = if compact {
            header
        } else if active {
            header.child(badge("使用中", Tone::Green, false))
        } else {
            header.child(badge("Tailscale", Tone::Blue, false))
        };
        return panel()
            .gap_2()
            .child(header)
            .child(note("只连接 Tailscale 网络，不使用代理节点"));
    }
    let expiry = expire_status(p.expire.unwrap_or(0))
        .map(|(label, _)| label)
        .unwrap_or_default();
    let count = p.nodes
        .map(|n| format!("{n} 个节点"))
        .unwrap_or_else(|| "节点数未知".into());
    let mut header = line().child(view().flex_1().min_w(px(0.)).child(title(or(&p.name,
        "未命名配置",
    ))));
    header = if compact {
        header.child(note("管理 ›").text_color(ink))
    } else if active {
        header.child(badge("使用中", Tone::Green, false))
    } else {
        header.child(badge(or(&p.format, "配置"), Tone::Slate, false))
    };
    let mut summary = panel().gap_2().child(header);
    let usage = match (p.used, p.total) {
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
        _ => expiry.clone(),
    };
    summary = summary.child(line().child(note(usage)).child(note(count)));
    if p.total.is_some_and(|n| n > 0) && !expiry.is_empty() {
        summary = summary.child(note(expiry));
    }
    summary
}

fn action_icon(name: Icon, label: &'static str, action: impl Fn() + 'static) -> View {
    view().w(px(44.)).h(px(44.)).items_center().justify_center().rounded(px(12.))
        .child(icon(name, 19., move || if name == Icon::Trash { tone_bg(Tone::Red) } else { ink() }))
        .label(label).active(|a| a.opacity(0.55)).on_press(action)
}

fn subscriptions(ui: Ui) -> View {
    let profiles = ui.profiles.get();
    let s = ui.status.get();
    let active = or(s.active_profile_id.as_deref().unwrap_or_default(), profiles.active_profile_id.as_deref().unwrap_or_default());
    if let Some(id) = ui.edit_profile_id.get() {
        let Some(p) = active_profile(&profiles, &id) else {
            return panel().child(button("返回订阅列表", false, move || {
                ui.edit_profile_id.set(None)
            }));
        };
        let current = id == active;
        let is_ts = p.is_tailscale();
        let mut included = panel().child(title("节点"));
        if current {
            included = included.child(node_rows(ui, node_data(ui), "", false));
        } else if let Some(items) = &p.items {
            for n in items {
                included = included.child(detail_row(&n.name, &n.protocol));
            }
        }
        let mut actions = profile_summary(p, current, false);
        if let Some(skipped) = p.skipped.filter(|n| *n > 0) {
            actions = actions.child(note(format!("有 {skipped} 个节点因协议不支持没有导入")));
        }
        if !current {
            let key = id.clone();
            actions = actions.child(button("使用这个订阅", true, move || {
                command(ui, json!({"op":"activate","id":key}))
            }));
        }
        if is_ts {
            actions = actions.child(button("设置 Tailscale", false, move || {
                ui.edit_profile_id.set(None);
                ui.navigate(3);
            }));
        } else if p.has_url {
            let key = id.clone();
            let show_id = id.clone();
            let copy_id = id.clone();
            let link = ui.profile_link.get().filter(|(k,_)| k == &id);
            let visible = link.is_some();
            actions = actions.child(line()
                .child(view().flex_1().min_w(px(0.)).child(note(link.map_or_else(|| "***".to_owned(),|(_,url)| url))))
                .child(action_icon(Icon::Eye, if visible { "隐藏链接" } else { "显示链接" }, move || {
                    if visible { ui.profile_link.set(None); } else {
                        command(ui, json!({"op":"profile_link", "id":show_id}));
                    }
                }))
                .child(action_icon(Icon::Copy, "复制链接", move || {
                    command(ui, json!({"op":"profile_link", "id":copy_id, "copy":true}));
                })));
            actions = actions.child(button("更新订阅", false, move || {
                command(ui, json!({"op":"update","id":key}))
            }));
        } else {
            actions = actions.child(note("从文件或文本导入，内容有变化时请重新添加"));
        }
        let running = s.running();
        actions = actions.child(if current && running {
            view().child(note("正在使用，断开 VPN 或换用其他订阅后才能删除"))
        } else {
            confirm_button(ui, format!("profile:{id}"), "删除订阅", "确认删除", move || {
                command(ui, json!({"op":"delete","id":id}))
            })
        });
        let mut detail = view()
            .gap_3()
            .child(actions);
        if !is_ts {
            detail = detail.child(included);
        }
        return detail;
    }
    let has_ts_profile = profiles.profiles.as_ref()
        .is_some_and(|a| a.iter().any(|p| p.is_tailscale()));
    let mut list = view().gap_3().child(line()
        .child(title("我的订阅"))
        .child(action_icon(Icon::Plus, "添加订阅", move || ui.open("lumi://vpn/setup"))
            .bg(|| theme().muted)));
    let Some(items) = profiles.profiles.as_ref().filter(|a| !a.is_empty()) else {
        return list
            .child(dashed_note("支持订阅链接、配置文本和文件"))
            .child(tailscale_offer(ui));
    };
    for p in items {
        let id = p.id.clone();
        let mut item = profile_summary(p, !id.is_empty() && id == active, false);
        if !id.is_empty() {
            let current = id == active;
            let running = s.running();
            let select = id.clone();
            let details = id.clone();
            let mut controls = line()
                .child(toggle(current, "切换使用的订阅", move || {
                    command(ui, json!({"op":if current { "deactivate" } else { "activate" },"id":select}));
                }))
                .child(view().flex_1())
                .child(action_icon(Icon::ChevronRight, "查看订阅", move || {
                    ui.profile_link.set(None);
                    ui.edit_profile_id.set(Some(details.clone()));
                }));
            if p.has_url {
                let update = id.clone();
                controls = controls.child(action_icon(Icon::Refresh, "更新订阅", move || {
                    command(ui, json!({"op":"update","id":update}));
                }));
            }
            let key = format!("remove:{id}");
            let armed = ui.confirm.get().as_ref() == Some(&key);
            controls = controls.child(action_icon(Icon::Trash, "删除订阅", move || {
                if current && running {
                    ui.message.set("请先切换订阅或断开 VPN，再删除当前订阅".into());
                } else { ui.confirm.set(Some(key.clone())); }
            }));
            item = item.child(controls);
            if armed {
                item = item.child(line().child(button("取消", false, move || ui.confirm.set(None)))
                    .child(button("确认删除", true, move || {
                        ui.confirm.set(None);
                        command(ui, json!({"op":"delete", "id":id}));
                    }).bg(|| tone_bg(Tone::Red))));
            }
        }
        list = list.child(item);
    }
    if !has_ts_profile {
        list = list.child(tailscale_offer(ui));
    }
    list
}

fn tailscale_offer(ui: Ui) -> View {
    panel().child(control_row(
        "只用 Tailscale",
        "不需要代理节点，只访问你的 Tailscale 设备",
        button("启用", false, move || command(ui, json!({"op": "add_tailscale_profile"}))),
    ))
}



fn preferences(ui: Ui) -> View {
    let s = ui.status.get();
    let upd = ui.mobile_update.get();
    let cur_ver = or(&s.version, "未知");
    let has_update = upd["hasUpdate"] == true;
    let ready = upd["readyToInstall"] == true;
    let latest_ver = string(&upd, "latestVersion").to_owned();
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

    let size = if dl_size == 0 && full_size == 0 { String::new() } else { format!("（{}）",fmt_bytes(if dl_size > 0 { dl_size } else { full_size })) };
    let mut update_panel = panel().child(
        line()
            .child(title("应用更新"))
            .child(badge(format!("v{cur_ver}"), Tone::Slate, false)),
    );
    let check = move |label: &'static str| {
        button(label, false, move || command(ui, json!({"op":"update_check"})))
    };
    if upd["active"] == true {
        let bytes = upd["bytes"].as_u64().unwrap_or(0);
        let total = upd["total"].as_u64().unwrap_or(0);
        update_panel = update_panel.child(title(value(&upd,"phase","检查更新")));
        if total > 0 {
            let ratio = (bytes as f32 / total as f32).min(1.);
            update_panel = update_panel.child(view().h(px(6.)).rounded(px(3.)).bg(|| theme().muted)
                .child(view().h(px(6.)).w(relative(ratio)).rounded(px(3.)).bg(ink)))
                .child(note(format!("{:.0}% · {} / {}",ratio * 100.,fmt_bytes(bytes),fmt_bytes(total))));
        } else if bytes > 0 {
            update_panel = update_panel.child(note(format!("已下载 {}",fmt_bytes(bytes))));
        }
    } else if upd["failed"] == true {
        update_panel = update_panel.child(note("更新未完成，已保留当前版本。"))
            .child(if upd["retryDownload"] == true {
                button("重新下载", true, move || command(ui, json!({"op":"update_download"})))
            } else { check("重新检查") });
    } else if has_update {
        let upd_notes = string(&upd, "notes").to_owned();
        update_panel = update_panel.child(title(format!("新版本 v{latest_ver}")));
        if !upd_notes.is_empty() {
            update_panel = update_panel.child(note(upd_notes));
        }
        update_panel = update_panel.child(if ready {
            button("安装", true, move || ui.open("lumi://update/install"))
        } else {
            button(format!("下载并安装{size}"), true, move || {
                command(ui, json!({"op":"update_download"}))
            })
        });
    } else {
        if upd["hasUpdate"] == false {
            update_panel = update_panel.child(note("已是最新版本"));
        }
        update_panel = update_panel.child(check("检查更新"));
    }
    update_panel = update_panel.child(
        view()
            .active(|a| a.opacity(0.6))
            .on_press(move || ui.open(&release_url))
            .child(note("查看更新记录 ›").text_color(ink)),
    );

    let theme_value = ui.theme.get();
    let labelled = |label: &'static str, input: Input| view().gap_1().child(note(label)).child(input);
    view()
        .gap_3()
        .child(panel().child(control_row(
            "外观",
            "",
            choice(
                "外观",
                vec![
                    ("system".into(), "跟随系统".into()),
                    ("light".into(), "浅色".into()),
                    ("dark".into(), "深色".into()),
                ],
                &theme_value,
                move |v| ui.theme.set(v),
            ),
        )))
        .child(
            panel()
                .child(title("DNS"))
                .child(labelled("直连网站使用", field(ui.dns_direct, "223.5.5.5:53", false)))
                .child(labelled("代理网站使用", field(ui.dns_remote, "1.1.1.1:53", false)))
                .child(labelled("FakeIP 网段（一般不用改）", field(ui.dns_fake_range, "198.18.0.0/15", false)))
                .child(button("保存 DNS", true, move || {
                    command(ui, json!({"op":"dns","dns":{
                        "fakeIp": true,
                        "fakeIpRange": ui.dns_fake_range.get_untracked(),
                        "directServer": ui.dns_direct.get_untracked(),
                        "remoteServer": ui.dns_remote.get_untracked(),
                    }}))
                })),
        )
        .child(
            panel()
                .child(title("备份与恢复"))
                .child(note("备份包含订阅地址和节点密码，请只保存在自己信得过的地方。"))
                .child(button("生成备份并复制", false, move || command(ui, json!({"op":"backup_export"}))))
                .child(field(ui.backup, "要恢复时，把备份内容粘贴到这里", true))
                .child(dynamic(move || {
                    if ui.backup.get().trim().is_empty() {
                        return view();
                    }
                    confirm_button(ui, "backup-import".into(), "恢复", "确认覆盖现有配置", move || {
                        command(ui, json!({"op":"backup_import","raw":ui.backup.get_untracked()}))
                    })
                })),
        )
        .child(update_panel)
}

fn tailscale(ui: Ui) -> View {
    view().child(dynamic(move || {
        let tail = ui.tail.get();
        let s = ui.status.get();
        let enabled = tail["enabled"] == true;
        let logged_in = tail["loggedIn"] == true;
        let accept_routes = tail["acceptRoutes"] == true;
        let state = value(&tail, "backendState", s.tailscale_state.as_str());
        let mut card = panel().child(control_row(
            "Tailscale",
            match (enabled, state) {
                (false, _) => "访问你的 Tailscale 设备，不用另装客户端",
                (_, "Running") => "已连接",
                (_, "NeedsLogin") => "需要登录",
                (_, "NeedsMachineAuth") => "等待管理员批准这台设备",
                (_, "Starting") => "正在启动…",
                _ => "未连接",
            },
            toggle(enabled, "启用 Tailscale", move || {
                command(ui, json!({"op": "tailscale_config", "enabled": !enabled}))
            }),
        ));
        if tail["installed"] == false {
            card = card.child(warning_box("缺少 Tailscale 组件，请重新安装完整的 Lumi。"));
        }
        let err_text = string(&tail, "error");
        if !err_text.is_empty() {
            card = card.child(warning_box(err_text));
        }
        if !enabled {
            return card;
        }
        let auth_url = string(&tail, "authUrl").to_owned();
        if logged_in {
            let ips: Vec<_> = tail["tailscaleIPs"].as_array().into_iter().flatten()
                .filter_map(Value::as_str).collect();
            card = card
                .child(detail_row("网络", value(&tail, "tailnet", "—")))
                .child(detail_row("本机名称", value(&tail, "hostname", "lumi-android")))
                .child(detail_row("本机地址", if ips.is_empty() { "—".to_owned() } else { ips.join("\n") }))
                .child(confirm_button(ui, "ts-logout".into(), "退出登录", "确认退出登录", move || {
                    command(ui, json!({"op": "tailscale_logout"}))
                }));
            if !s.running() {
                card = card.child(note("连接 VPN 后，其他应用才能访问 Tailscale 设备。"));
            }
        } else if auth_url.is_empty() {
            card = card.child(button("登录", true, move || command(ui, json!({"op": "tailscale_login"}))));
        } else {
            card = card.child(button("打开登录页面", true, move || ui.open(auth_url.clone())));
        }

        let exit = exit_choice(ui, &tail);
        let has_exit = exit.is_some();
        let mut options = panel();
        if let Some(exit) = exit {
            options = options
                .child(title("出口节点"))
                .child(note("让普通流量从这台设备上网"))
                .child(exit);
        }
        options = options.child(control_row(
            "接收子网路由",
            "访问其他设备共享的局域网",
            toggle(accept_routes, "接收子网路由", move || {
                command(ui, json!({"op": "tailscale_config", "acceptRoutes": !accept_routes}))
            }),
        ));
        let mut root = view().gap_3().child(card).child(options);
        if s.tailscale_only {
            root = root.child(note(if has_exit {
                "正在使用「只用 Tailscale」。要换回代理，到「订阅」页选择其他订阅。"
            } else {
                "正在使用「只用 Tailscale」，普通流量直连。要换回代理，到「订阅」页选择其他订阅。"
            }));
        }

        let peer_list = tail["peers"].as_array().cloned().unwrap_or_default();
        let mut peers = panel().child(title(format!("设备 · {}", peer_list.len())));
        if peer_list.is_empty() {
            peers = peers.child(dashed_note(if logged_in { "还没有其他设备" } else { "登录后显示你的设备" }));
        }
        for p in peer_list {
            let ip = p["ips"][0].as_str().or_else(|| p["ip"].as_str()).unwrap_or_default().to_owned();
            let online = p["online"] == true;
            let mut row = line().child(
                view()
                    .flex_1()
                    .min_w(px(0.))
                    .child(title(string(&p, "name")))
                    .child(note(format!("{} · {ip}", if online { "在线" } else { "离线" }))),
            );
            if online && !ip.is_empty() {
                row = row.child(button("测试", false, move || {
                    command(ui, json!({"op": "tailscale_ping", "ip": ip}));
                }));
            }
            peers = peers.child(row);
        }
        root.child(peers)
    }))
}





fn connections_page(ui: Ui) -> View {
    view()
        .gap_3()
        .child(field(ui.conn_filter, "按网址、出口或规则筛选", false))
        .child(panel().child(dynamic(move || {
            let data = ui.connections.get();
            let Some(items) = data["connections"].as_array() else {
                return dashed_note("正在读取连接…");
            };
            if items.is_empty() {
                return dashed_note(if ui.status.get().running() {
                    "当前没有活动连接"
                } else {
                    "连接 VPN 后，这里会显示正在进行的连接"
                });
            }
            let filter = ui.conn_filter.get().trim().to_lowercase();
            let mut rows = view().gap_3();
            let mut shown = 0;
            for c in items.iter().filter(|c| {
                filter.is_empty()
                    || ["target", "outbound", "rule"]
                        .iter()
                        .any(|key| string(c, key).to_lowercase().contains(&filter))
            }) {
                shown += 1;
                rows = rows.child(
                    view()
                        .gap_0p5()
                        .child(title(string(c, "target")))
                        .child(note(format!("{} · {}", string(c, "outbound"), string(c, "rule"))))
                        .child(note(format!(
                            "↑ {}  ↓ {}",
                            fmt_bytes(c["upload"].as_u64().unwrap_or(0)),
                            fmt_bytes(c["download"].as_u64().unwrap_or(0))
                        ))),
                );
            }
            if shown == 0 { dashed_note("没有符合筛选的连接") } else { rows }
        })))
}

fn logs_page(ui: Ui) -> View {
    view()
        .gap_3()
        .child(field(ui.logs_query, "搜索日志", false))
        .child(panel().child(dynamic(move || {
            let data = ui.logs.get();
            if !data["entries"].is_array() {
                return dashed_note("正在读取日志…");
            }
            let entries = filtered_logs(&data, "all", &ui.logs_query.get());
            if entries.is_empty() {
                return dashed_note("没有符合条件的日志");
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
                    "{} · {}  {}",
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

// Keep the text input outside the dynamic status subtree so typing survives polling.
fn custom_test(ui: Ui) -> View {
    let run = move || {
        let mut url = ui.conn_custom_url.get_untracked().trim().to_owned();
        if url.is_empty() { return; }
        if !url.contains("://") { url.insert_str(0,"https://"); }
        command(ui,json!({"op":"probe","target":"custom","url":url,
            "name":ui.status.get_untracked().selected_node,"connectivity":true}));
    };
    panel().child(title("自定义网站"))
        .child(line().child(view().flex_1().min_w(px(0.)).child(field(ui.conn_custom_url,"域名或 HTTPS 地址",false)
            .on_submit(move |_: &str| run())))
            .child(button("测试",true,run)))
        .child(dynamic(move || ui.conn_results.with(|all| {
            let r = &all["custom"];
            match r["ok"].as_bool() {
                Some(true) => view().child(note(format!("{} ms · HTTP {}", r["delayMs"],r["httpStatus"]))),
                Some(false) => view().child(note("当前节点无法访问该网站")),
                None => view(),
            }
        })))
}

fn tests(ui: Ui) -> View {
    let targets = ui.conn_targets.get();
    let results = ui.conn_results.get();
    let mut rows = panel().child(
        line()
            .child(title("通过当前节点访问"))
            .child(button("全部测试", true, move || {
                command(
                    ui,
                    json!({
                        "op": "probe_connectivity_all",
                        "name": ui.status.get_untracked().selected_node,
                    }),
                );
            })),
    );
    let status = ui.status.get();
    if status.selected_node.as_str().is_empty() {
        return rows.child(note("请先添加并使用一个订阅"));
    }
    for target in targets["targets"].as_array().into_iter().flatten() {
        let id = string(target, "id").to_owned();
        let r = &results[&id];
        let label = match r["ok"].as_bool() {
            Some(true) => match r["httpStatus"].as_u64() {
                Some(code) => format!("{} ms · HTTP {code}", r["delayMs"]),
                None => format!("{} ms", r["delayMs"]),
            },
            Some(false) => "无法访问".into(),
            None => "未测试".into(),
        };
        rows=rows.child(line().child(view().flex_1().child(title(string(target, "name"))).child(note(label))).child(button("测试",false,move ||{
            command(ui,json!({"op":"probe","target":id,"name":ui.status.get_untracked().selected_node,"connectivity":true}));
        })));
    }
    rows.child(note("不连接 VPN 也可以测试。"))
}
