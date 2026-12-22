//! Subscription profiles.
use super::*;

pub(crate) fn injection_choice(p: &Value) -> Option<bool> {
    p["injectTailscale"].as_bool().filter(|enabled| {
        *enabled || p["injectTailscaleOverride"] == true
    })
}

pub(super) fn injection_label(p: &Value) -> &'static str {
    match injection_choice(p) {
        None => "跟随全局",
        Some(true) => "开启 · 需全局启用",
        Some(false) => "关闭 · 出口节点优先",
    }
}


pub(super) fn source_counts(p: &Value) -> String {
    let stats = &p["sourceStats"];
    match (stats["groups"].as_u64(), stats["ruleSets"].as_u64(), stats["rules"].as_u64()) {
        (Some(g), Some(s), Some(r)) => format!("{g} 个策略组 · {s} 个规则集 · {r} 条规则"),
        _ => "未记录源统计".into(),
    }
}
pub(super) fn subscription(ui: Ui) -> View {
    view()
        .gap_4()
        .child(card()
            .child(plain_header("添加订阅", "支持 Clash、sing-box、节点链接和 WireGuard 配置", None))
            .child(row()
                .child(view().flex_1().min_w(px(260.)).child(
                    field(ui.draft, "粘贴订阅链接", false).on_submit(move |_: &str| preview_subscription(ui, false))))
                .child(button("添加", true, move || preview_subscription(ui, false)))
                .child(button("粘贴配置内容…", false, move || ui.show_profile_layer(ProfileLayer::Paste)))
                .child(button("选择文件…", false, move || desktop_shell::pick_and_import_profile(ui)))))
        .child(dynamic(move || preview_card(ui)))
        .child(dynamic(move || profiles_card(ui)))
        .child(dynamic(move || profile_layer(ui)))
}

pub(super) fn preview_subscription(ui: Ui, paste: bool) {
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
        ui.fail("名称不能超过 128 字节或含控制字符");
        return;
    }
    if raw.trim().is_empty() {
        ui.fail("请先粘贴订阅链接");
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
                ui.fail("没有找到可用节点，请检查链接或内容");
                return;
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
            ui.preview.set(data);
            ui.message.set(String::new());
        },
    );
}

pub(super) fn profiles_card(ui: Ui) -> View {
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

pub(super) fn subscription_node_count(p: &Value) -> String {
    p["nodes"].as_u64().map(|n| format!("{n} 个节点"))
        .unwrap_or_else(|| "节点数未提供".into())
}

pub(super) fn subscription_usage(p: &Value) -> String {
    match (p["used"].as_u64(), p["total"].as_u64().filter(|v| *v > 0)) {
        (Some(used), Some(total)) => format!("{} / {}", fmt_bytes(used), fmt_bytes(total)),
        (Some(used), None) => format!("已用 {}", fmt_bytes(used)),
        (None, Some(total)) => format!("共 {}", fmt_bytes(total)),
        _ => "无配额信息".into(),
    }
}

pub(super) fn subscription_meter(p: &Value) -> View {
    let (Some(used), Some(total)) = (p["used"].as_u64(), p["total"].as_u64().filter(|v| *v > 0)) else {
        return view();
    };
    let ratio = (used as f32 / total as f32).min(1.);
    view().w_full().h(px(5.)).rounded(px(5.)).bg(|| theme().muted)
        .child(view().w(relative(ratio)).h(px(5.)).rounded(px(5.))
            .bg(move || if ratio >= 0.9 { tone_bg(Tone::Amber) } else { theme().primary }))
}

pub(super) fn plan_row(ui: Ui, id: &str, bound: &str) -> View {
    if !valid_profile_id(id) {
        return view();
    }
    control_row("分流方案", "决定哪些网站直连或走代理，可在「规则」页编辑",
        rules::subscription_plan(ui, id.to_owned(), bound))
}

pub(super) fn profile_item(ui: Ui, p: &Value, active_id: &str) -> View {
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
        actions = actions.child(button("使用此订阅", true, move || {
            ui.activate_profile(target.clone())
        }));
    }
    if is_ts {
        actions = actions.child(button("选择出口节点", false, move || ui.navigate(3)));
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
                "不使用代理节点，只连接 Tailscale 网络，可选一台设备作为出口。换用其他订阅时会自动停用 Tailscale。",
            ))
            .child(plan_row(ui, &id, &bound_rp));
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
    item = item.child(summary).child(subscription_meter(p));
    if has_url && valid_profile_id(&id) {
        let auto = p["autoUpdate"] == true;
        let target = id.clone();
        item = item.child(control_row("自动更新", "", toggle(auto, "自动更新订阅", move || {
            ui.patch(format!("/api/v1/profiles/{target}"), json!({"autoUpdate":!auto}), move |_| {
                ui.message.set(if auto { "已关闭自动更新" } else { "已开启自动更新" }.into());
            });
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
    item = item.child(plan_row(ui, &id, &bound_rp));
    if injection_choice(p).is_some() {
        item = item.child(detail_row("Tailscale 路由", injection_label(p)));
    }
    let selected = string(p, "selectedNode");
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
