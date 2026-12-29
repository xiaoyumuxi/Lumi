//! Node list and import preview.
use super::*;

pub(super) fn nodes(ui: Ui) -> View {
    let filter = signal(0u8);
    view().gap_3()
        .child(row()
            // Outside the dynamic parts, so typing keeps the focus.
            .child(view().flex_1().min_w(px(200.)).child(field(ui.node_query, "搜索节点名称或协议", false)))
            .child(dynamic(move || {
                let items = [(0, "全部节点"), (1, "可用"), (2, "连不上"), (3, "未测速")]
                    .map(|(id, label): (u8, &str)| (id.to_string(), label.to_owned())).to_vec();
                view().w(px(120.)).child(choice("筛选节点", items, &filter.get().to_string(), move |v| {
                    filter.set(v.parse().unwrap_or(0));
                }))
            }))
            .child(dynamic(move || {
                let items = [("0", "默认顺序"), ("2", "延迟从低到高"), ("1", "按名称")]
                    .map(|(id, label)| (id.to_owned(), label.to_owned())).to_vec();
                view().w(px(140.)).child(choice("节点排序", items, &ui.node_sort_mode.get().to_string(), move |v| {
                    ui.node_sort_mode.set(v.parse().unwrap_or(0));
                }))
            }))
            .child(dynamic(move || button(
                if ui.node_delays_busy.get() { "测速中…" } else { "全部测速" }, true,
                move || ui.test_all_node_delays()))))
        .child(dynamic(move || configured_nodes_card(ui, filter.get())))
}

pub(super) fn segment_bar() -> View {
    view().flex_row().flex_wrap().items_center().p(px(3.)).rounded(px(8.))
        .bg(|| token_color("surface"))
}

pub(super) fn segment(label: &'static str, selected: bool, click: impl Fn() + 'static) -> View {
    let tab = view().px_2p5().py_1().rounded(px(6.))
        .active(|s| s.opacity(0.65)).on_press(click);
    let tab = if selected { tab.bg(|| theme().card).shadow_xs() } else { tab };
    tab.child(text(label).text_size(px(12.)).font_weight(FontWeight::MEDIUM)
        .text_color(move || if selected { theme().foreground } else { theme().muted_foreground }))
}

pub(super) fn missing_list(status: &Core, list: &str) -> View {
    dashed_note(if status.read_error.is_some() || status.loading() {
        format!("未连接到 Lumi 服务，暂时无法获取{list}。请检查服务后刷新。")
    } else {
        format!("当前服务未返回{list}，请刷新重试。")
    })
}

pub(super) fn configured_nodes_card(ui: Ui, filter: u8) -> View {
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
        return card().items_center().p(px(36.))
            .child(headline("还没有节点").text_size(px(15.)))
            .child(note("添加订阅后，节点会显示在这里。"))
            .child(button("去添加订阅", true, move || ui.navigate(2)));
    }
    if rows.is_empty() {
        return dashed_note("没有匹配的节点");
    }
    let cols = if window().width >= px(1190.) { 3u16 } else if window().width >= px(870.) { 2 } else { 1 };
    let mut list = view().grid().grid_cols(cols).gap(px(10.));
    for node in &rows {
        let name = string(node, "name").to_owned();
        let is_current = !name.is_empty() && name == selected;
        let is_backup = data["autoSwitch"] == true && !backup.is_empty() && name == backup;
        let mut tags = vec![string(node, "protocol")];
        for (key, label) in [("udp", "UDP"), ("tls", "TLS"), ("ws", "WS")] {
            if node[key] == true {
                tags.push(label);
            }
        }
        let mut title = view().flex_row().items_center().gap_2().min_w(px(0.))
            .child(headline(if name.is_empty() { "未命名节点" } else { &name })
                .text_size(px(13.)).truncate().flex_shrink(1.));
        if is_current {
            title = title.child(badge("使用中", Tone::Blue, false));
        }
        if is_backup {
            title = title.child(badge("备用", Tone::Slate, false));
        }
        let target = name.clone();
        let mut item = view().flex_row().items_center().gap_2().min_w(px(0.))
            .rounded(px(14.)).border(px(1.)).pl_4().pr_2().py_3()
            .border_color(move || if is_current { theme().primary } else { theme().border })
            .bg(move || if is_current { theme().accent } else { theme().card })
            .child(view().flex_1().min_w(px(0.)).gap_1()
                .child(title)
                .child(note(tags.join(" · ")).truncate()));
        if !is_current && !name.is_empty() {
            item = item.role(AccessibilityRole::Button)
                .hover(|s| s.border_color(|| theme().primary.opacity(0.5)))
                .active(|s| s.opacity(0.7))
                .on_press(move || ui.select_node(target.clone()));
        }
        list = list.child(item.child(delay_action(ui, node_delay_result(&delays, &name), name)));
    }
    if filter != 0 || !q.is_empty() {
        view().gap_2().child(note(format!("{} / {} 个节点", rows.len(), nodes.len()))).child(list)
    } else {
        list
    }
}

/// The last delay of a node; pressing it measures again.
pub(super) fn delay_action(ui: Ui, delay: Option<&Value>, name: String) -> View {
    let label = delay.and_then(delay_result_badge)
        .unwrap_or_else(|| view().px_2().child(note("测速")));
    view().flex_shrink_0().min_h(px(32.)).px_1().justify_center().rounded(px(8.))
        .role(AccessibilityRole::Button)
        .label(format!("测试 {name} 的延迟"))
        .hover(|s| s.bg(|| token_color("surface")))
        .active(|s| s.opacity(0.6))
        .on_press(move || {
            if is_desktop() {
                ui.test_node_delay(name.clone());
            } else {
                mobile::command(ui, json!({"op":"probe","target":"Google","name":name}));
            }
        })
        .child(label)
}

pub(super) fn has_unmigrated_policy(data: &Value) -> bool {
    ["groups", "ruleSets", "rules"].iter().any(|k| data["sourceStats"][*k].as_u64().unwrap_or(0) > 0)
}

#[test]
fn migration_review_does_not_silently_discard_provider_policy() {
    assert!(has_unmigrated_policy(&json!({"sourceStats":{"ruleSets":2}})));
    assert!(!has_unmigrated_policy(&json!({"sourceStats":{"groups":0,"rules":0}})));
}

pub(super) fn preview_card(ui: Ui) -> View {
    let data = ui.preview.get();
    let Some(names) = data["names"].as_array() else {
        return view();
    };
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
    let mut c = card().border_color(|| theme().primary.opacity(0.5))
        .child(plain_header(format!("读取到 {} 个节点", names.len()), "还没有保存", None));
    if has_unmigrated_policy(&data) {
        let stats = &data["sourceStats"];
        let count = |key: &str| stats[key].as_u64().unwrap_or(0);
        c = c.child(warning_box(format!("仅迁移节点。原配置中的 {} 个策略组、{} 个规则集和 {} 条规则不会自动生效。导入后请在「规则」中选择分流方案。",
            count("groups"), count("ruleSets"), count("rules"))));
    }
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
    let chosen = ui.query.get();
    let items = names.into_iter().map(|n| (n.clone(), n)).collect();
    c.child(control_row("先使用哪个节点", "之后可以随时在「节点」页切换",
            view().w(px(260.)).child(choice("先使用哪个节点", items, &chosen, move |v| ui.query.set(v)))))
        .child(row().justify_end()
            .child(button("取消", false, move || ui.preview.set(Value::Null)))
            .child(button("导入全部可用节点", true, move || save_preview(ui))))
}

/// Store the previewed subscription and connect through the chosen node.
pub(super) fn save_preview(ui: Ui) {
    let preview = ui.preview.get_untracked();
    let name = ui.query.get_untracked();
    let mut body = json!({"payload": preview["payload"], "name": name, "sourceStats": preview["sourceStats"]});
    for key in ["description", "timeoutSeconds", "intervalMinutes", "skipped"] {
        if let Some(v) = preview.get(key) { body[key] = v.clone(); }
    }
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
        ui.selected_profile_id.set(string(&status, "activeProfileId").to_owned());
        ui.set_status(status);
        ui.preview.set(Value::Null);
        ui.close_profile_layer();
        ui.message.set(format!("已导入全部可用节点，当前使用 {name}"));
    });
}
