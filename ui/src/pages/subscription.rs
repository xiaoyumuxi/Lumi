//! Subscription profiles.
use super::*;

pub(crate) fn injection_choice(p: &Profile) -> Option<bool> {
    p.inject_tailscale
        .filter(|enabled| *enabled || p.inject_tailscale_override == Some(true))
}

pub(super) fn injection_label(p: &Profile) -> &'static str {
    match injection_choice(p) {
        None => "跟随全局",
        Some(true) => "开启 · 需全局启用",
        Some(false) => "关闭 · 出口节点优先",
    }
}


pub(super) fn source_counts(p: &Profile) -> String {
    let stats = p.source_stats.clone().unwrap_or_default();
    match (stats.groups, stats.rule_sets, stats.rules) {
        (Some(g), Some(s), Some(r)) => format!("{g} 个策略组 · {s} 个规则集 · {r} 条规则"),
        _ => "未记录源统计".into(),
    }
}
pub(super) fn subscription(ui: Ui) -> View {
    let expanded = signal(false);
    let reveal = signal(false);
    view().gap_4()
        .child(card()
            .child(plain_header("添加订阅", "远程链接或本地配置", None))
            .child(row()
                .child(view().flex_1().min_w(px(160.)).child(
                    field(ui.draft, "粘贴 HTTPS 订阅链接", false).masked(move || !reveal.get())
                        .on_submit(move |_: &str| preview_subscription(ui, false))))
                .child(icon_button(Icon::Eye, "显示或隐藏链接", move || reveal.update(|v| *v = !*v)))
                .child(icon_button(Icon::Copy, "复制链接", move || ui.copy_text("订阅链接", ui.draft.get_untracked())))
                .child(button("导入节点", true, move || { reveal.set(false); preview_subscription(ui, false); }))
                .child(button("新建", false, move || expanded.update(|v| *v = !*v))))
            .child(dynamic(move || {
                if !expanded.get() { return view(); }
                view().gap_2().child(row().child(note("类型"))
                    .child(button("远程", true, move || expanded.set(true)))
                    .child(button("本地文本", false, move || ui.show_profile_layer(ProfileLayer::Paste)))
                    .child(button("选择文件…", false, move || desktop_shell::pick_and_import_profile(ui))))
                    .child(row().child(view().flex_1().child(field(ui.edit_profile_name,"名称（选填）",false)))
                        .child(view().flex_1().child(field(ui.profile_description,"描述（选填）",false))))
                    .child(timing_fields(ui))
            })))
        .child(dynamic(move || preview_card(ui)))
        .child(dynamic(move || profiles_card(ui)))
        .child(dynamic(move || profile_layer(ui)))
}

pub(super) fn timing_fields(ui: Ui) -> View {
    row().child(view().flex_1().gap_1().child(note("HTTP 请求超时 · 秒"))
        .child(field(ui.profile_timeout, "1–120", false)))
        .child(view().flex_1().gap_1().child(note("更新间隔 · 分钟（0 仅手动）"))
            .child(field(ui.profile_minutes, "0–525600", false)))
}

pub(super) fn timing(ui: Ui) -> Option<(u64, u64)> {
    let seconds = ui.profile_timeout.get_untracked().trim().parse().ok()?;
    let minutes = ui.profile_minutes.get_untracked().trim().parse().ok()?;
    ((1..=120).contains(&seconds) && minutes <= 525600).then_some((seconds, minutes))
}

pub(super) fn preview_subscription(ui: Ui, paste: bool) {
    let epoch = ui.profile_epoch.get_untracked();
    let raw = if paste {
        ui.edit_profile_raw.get()
    } else {
        ui.draft.get()
    };
    let name = ui.edit_profile_name.get_untracked().trim().to_owned();
    let description = ui.profile_description.get_untracked();
    let Some((seconds,minutes)) = timing(ui) else { ui.fail("超时 1–120 秒，更新间隔 0–525600 分钟"); return; };
    if name.len() > 128 || name.chars().any(char::is_control) {
        ui.fail("名称不能超过 128 字节或含控制字符");
        return;
    }
    if raw.trim().is_empty() {
        ui.fail("请先粘贴订阅链接");
        return;
    }
    ui.request(
        "/api/v1/subscription/preview",
        json!({"input":raw.trim(), "timeoutSeconds":seconds}),
        move |mut data| {
            if epoch != ui.profile_epoch.get_untracked() {
                return;
            }
            if data["names"].as_array().is_none_or(Vec::is_empty)
                || string(&data, "payload").is_empty()
            {
                ui.fail("没有找到可用节点，请检查链接或内容");
                return;
            }
            if ui.edit_profile_name.get_untracked().trim() != name || ui.profile_description.get_untracked() != description
                || timing(ui) != Some((seconds, minutes)) || (!paste && ui.draft.get_untracked() != raw) {
                ui.fail("内容已变更，请重新导入"); return;
            }
            if paste {
                if ui.edit_profile_raw.get() != raw || ui.edit_profile_name.get().trim() != name {
                    ui.fail("内容已变更，请重新预览");
                    return;
                }
                ui.close_profile_layer();
            } else if ui.draft.get() == raw {
                ui.draft.set(String::new());
            }
            ui.query.set(data["names"][0].as_str().unwrap_or_default().to_owned());
            data["profileName"] = json!(name);
            data["description"] = json!(description);
            if data["sourceUrl"].is_string() {
                data["timeoutSeconds"] = json!(seconds);
                data["intervalMinutes"] = json!(minutes);
            }
            let needs_review = ["warnings", "skipped"].iter().any(|key| data[*key].as_array().is_some_and(|v| !v.is_empty()));
            ui.preview.set(data);
            ui.message.set(String::new());
            if !needs_review && !has_unmigrated_policy(&ui.preview.get_untracked()) { save_preview(ui); }
        },
    );
}

pub(super) fn profiles_card(ui: Ui) -> View {
    let profiles = ui.profiles.get();
    let status = ui.status.get();
    let active = status.active_profile_id.as_deref()
        .or_else(|| profiles.active_profile_id.as_deref())
        .unwrap_or_default();
    let Some(items) = profiles.profiles.as_ref() else {
        return card().child(missing_list(&status, "订阅列表"));
    };
    let has_ts_profile = items.iter().any(|p| p.is_tailscale());
    let mut header_actions = row().gap_1p5();
    if !has_ts_profile {
        header_actions = header_actions.child(button("+ 只用 Tailscale", false, move || {
            ui.request(
                "/api/v1/profiles/tailscale",
                json!({"activate": true}),
                move |_| {
                    ui.message.set("已添加并切到 Tailscale 模式".into());
                },
            );
        }));
    }
    let mut left = card().gap_2().child(row().justify_between()
        .child(headline(format!("全部订阅  {}", items.len())).text_size(px(14.)))
        .child(header_actions));
    if items.is_empty() {
        return left.child(dashed_note("还没有订阅。在上方粘贴订阅链接即可添加；只想访问 Tailscale 设备时，点「+ 只用 Tailscale」。"));
    }
    let target = ui.selected_profile_id.get();
    let detail = items
        .iter()
        .find(|p| p.id.as_str() == target)
        .or_else(|| items.iter().find(|p| p.id.as_str() == active))
        .unwrap_or(&items[0]);
    for p in items {
        let id = p.id.as_str().to_owned();
        let current = valid_profile_id(&id) && id == active;
        let chosen = id == detail.id;
        let label = if current {
            "使用中"
        } else if p.kind.as_deref() == Some("local") {
            "本地"
        } else {
            p.format.as_str()
        };
        let name = p.name.as_str();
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
            .child(if p.is_tailscale() {
                row().child(note("只连接 Tailscale 网络").text_size(px(11.)))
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

pub(super) fn subscription_node_count(p: &Profile) -> String {
    p.nodes.map(|n| format!("{n} 个节点"))
        .unwrap_or_else(|| "节点数未提供".into())
}

pub(super) fn subscription_usage(p: &Profile) -> String {
    match (p.used, p.total.filter(|v| *v > 0)) {
        (Some(used), Some(total)) => format!("{} / {}", fmt_bytes(used), fmt_bytes(total)),
        (Some(used), None) => format!("已用 {}", fmt_bytes(used)),
        (None, Some(total)) => format!("共 {}", fmt_bytes(total)),
        _ => "无配额信息".into(),
    }
}

pub(super) fn subscription_meter(p: &Profile) -> View {
    let (Some(used), Some(total)) = (p.used, p.total.filter(|v| *v > 0)) else {
        return view();
    };
    let ratio = (used as f32 / total as f32).min(1.);
    view().w_full().h(px(5.)).rounded(px(5.)).bg(|| theme().muted)
        .child(view().w(relative(ratio)).h(px(5.)).rounded(px(5.))
            .bg(move || if ratio >= 0.9 { tone_bg(Tone::Amber) } else { theme().primary }))
}

fn plan_row(ui: Ui, p: &Profile) -> View {
    if !valid_profile_id(&p.id) {
        return view();
    }
    let hint = if p.is_tailscale() {
        "公网分流需要选择出口节点并启用「规则」模式"
    } else {
        "决定哪些网站直连或走代理，可在「规则」页编辑"
    };
    let bound = p.rule_profile_id.as_deref().unwrap_or_default();
    control_row("分流方案", hint, rules::subscription_plan(ui, p.id.clone(), bound))
}

pub(super) fn profile_item(ui: Ui, p: &Profile, active_id: &str) -> View {
    let id = p.id.as_str().to_owned();
    let is_ts = p.is_tailscale();
    let has_url = p.has_url;
    let is_active = valid_profile_id(&id) && id == active_id;
    let display_name = match p.name.as_str() {
        "" => "未命名配置",
        name => name,
    };
    let mut title = row().child(headline(display_name).text_size(px(17.)).truncate());
    if is_active {
        title = title.child(badge("使用中", Tone::Green, false));
    }
    title = title.child(badge(p.format.as_str(), Tone::Blue, false));
    let mut item = card().gap_2p5();
    let mut actions = view().flex_row().flex_wrap().items_center().gap_2();
    if !is_active && valid_profile_id(&id) {
        let target = id.clone();
        actions = actions.child(button("使用此订阅", true, move || {
            ui.activate_profile(target.clone())
        }));
    }
    if is_ts {
        actions = actions.child(button("选择出口节点", false, move || ui.navigate(3)));
        if valid_profile_id(&id) {
            let delete_id = id.clone();
            let name = p.name.as_str().to_owned();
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
                "不使用代理节点，只连接 Tailscale 网络，可选一台设备作为出口。切换普通订阅后仍保持组网，可在 Tailscale 页单独关闭。",
            ))
            .child(plan_row(ui, p));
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
        actions = actions.child(button("编辑", false, move || {
            ui.open_profile_editor(edit_id.clone())
        }));
        let preview_id = id.clone();
        actions = actions.child(button("查看配置", false, move || {
            ui.show_profile_layer(ProfileLayer::Preview(preview_id.clone()))
        }));
        let delete_id = id.clone();
        let name = p.name.as_str().to_owned();
        actions = actions.child(button("删除", false, move || {
            ui.show_profile_layer(ProfileLayer::Delete {
                id: delete_id.clone(),
                name: name.clone(),
                active: is_active,
            })
        }));
    }
    item = item.child(row().justify_between().child(title).child(actions));
    let expiry = expire_status(p.expire.unwrap_or_default());
    let policy = if has_url && p.auto_update == Some(true) {
        p.interval_hours.map(|h| format!("每 {h} 小时")).unwrap_or_else(|| "自动更新".into())
    } else if has_url {
        "仅手动".to_owned()
    } else if p.kind.as_deref() == Some("local") {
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
    item = item.child(summary).child(subscription_meter(p));
    if has_url && valid_profile_id(&id) {
        let auto = p.auto_update == Some(true);
        let target = id.clone();
        item = item.child(control_row("自动更新", "", toggle(auto, "自动更新订阅", move || {
            ui.patch(format!("/api/v1/profiles/{target}"), json!({"autoUpdate":!auto}), move |_| {
                ui.message.set(if auto { "已关闭自动更新" } else { "已开启自动更新" }.into());
            });
        })));
    }
    if let Some(updated) = p.updated.filter(|v| *v > 0) {
        let mins = (nsh_core::time::unix_ms() as u64).saturating_sub(updated) / 60_000;
        let ago = match mins {
            0 => "刚刚".to_owned(),
            1..=59 => format!("{mins} 分钟前"),
            60..=1439 => format!("{} 小时前", mins / 60),
            _ => format!("{} 天前", mins / 1440),
        };
        item = item.child(detail_row("上次更新", ago));
    }
    item = item.child(plan_row(ui, p));
    if injection_choice(p).is_some() {
        item = item.child(detail_row("Tailscale 路由", injection_label(p)));
    }
    let selected = p.selected_node.as_deref().unwrap_or_default();
    if !selected.is_empty() {
        item = item.child(detail_row("使用的节点", selected));
    }
    {
        let data = ui.profile_detail.get();
        let mut header = row().justify_between().child(headline("包含的节点").text_size(px(13.)));
        if is_active {
            header = header.child(button("全部节点", false, move || ui.navigate(1)));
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
