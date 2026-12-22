//! Connectivity tests.
use super::*;

pub(super) fn connectivity(ui: Ui) -> View {
    view()
        .gap_4()
        .child(dynamic(move || {
            let status = ui.status.get();
            if let Some(error) = status["readError"].as_str() {
                warning_box(error.to_owned())
            } else if status["coreState"] == "running" || status.is_null() {
                nothing()
            } else {
                warning_box("还没有连接，请先在仪表页点「连接」再测试。")
            }
        }))
        .child(custom_probe(ui))
        .child(dynamic(move || {
            let targets = ui.conn_targets.get();
            let results = ui.conn_results.get();
            let busy = ui.conn_busy.get();
            let list = targets["targets"].as_array().map(Vec::as_slice).unwrap_or_default();
            let measured = list.iter().filter(|t| {
                !matches!(string(&results[string(t, "id")], "status"), "" | "testing")
            }).count();
            let c = card().child(plain_header("常用网站",
                if measured == 0 { "通过当前连接方式访问".to_owned() } else { format!("已测 {measured} / {}", list.len()) },
                Some(button(if busy { "测试中…" } else { "全部测试" }, true, move || {
                    if ui.conn_busy.get_untracked() { return; }
                    let targets = ui.conn_targets.get_untracked();
                    let results = ui.conn_results.get_untracked();
                    let ids = targets["targets"].as_array().into_iter().flatten()
                        .filter_map(|t| t["id"].as_str()).collect::<Vec<_>>();
                    if ids.iter().any(|id| results[*id]["status"] == "testing") {
                        ui.fail("请等待单项测试完成");
                        return;
                    }
                    ui.conn_results.update(|map| {
                        for id in ids { map[id] = Value::Null; }
                    });
                    ui.probe_connectivity_all();
                })),
            ));
            if list.is_empty() {
                return c.child(dashed_note(if targets.is_null() { "暂时无法获取测试目标" } else { "暂无测试目标" }));
            }
            let mut rows = view().gap_1();
            for target in list {
                let id = string(target, "id").to_owned();
                let result = &results[id.as_str()];
                let status = string(result, "status");
                let label = match status {
                    "testing" => "测试中…",
                    "" if busy => "等待结果",
                    _ => conn_status_label(status),
                };
                let mut detail = String::new();
                if let Some(code) = result["httpStatus"].as_u64().filter(|n| *n > 0) {
                    detail = format!("HTTP {code}");
                }
                if let Some(ms) = result["latencyMs"].as_u64().filter(|n| *n > 0 || !detail.is_empty()) {
                    if !detail.is_empty() { detail.push_str(" · "); }
                    detail.push_str(&format!("{ms} ms"));
                }
                let mut line = table_line()
                    .child(table_cell(string(target, "name"), string(target, "url")))
                    .child(table_cell(&detail, string(result, "detail")));
                if busy || !status.is_empty() {
                    line = line.child(badge(label, conn_status_tone(status), false));
                }
                if !busy && status != "testing" && !id.is_empty() {
                    line = line.child(button(if status.is_empty() { "测试" } else { "重测" }, false, move || {
                        if ui.conn_busy.get_untracked() || ui.conn_results.get_untracked()[id.as_str()]["status"] == "testing" {
                            return;
                        }
                        ui.conn_results.update(|map| map[id.as_str()] = json!({"status": "testing"}));
                        ui.probe_connectivity_one(id.clone(), json!({"id": id}));
                    }));
                }
                rows = rows.child(line);
            }
            c.child(rows)
        }))
}

pub(super) fn custom_probe(ui: Ui) -> View {
    let run = move || {
        let mut url = ui.conn_custom_url.get_untracked().trim().to_owned();
        if url.is_empty() {
            ui.fail("请先输入网址");
            return;
        }
        if !url.contains("://") {
            url = format!("https://{url}");
        }
        if ui.conn_results.get_untracked()["custom"]["status"] == "testing" {
            return;
        }
        ui.conn_results.update(|map| {
            map["custom"] = json!({"status": "testing", "url": url});
        });
        ui.probe_connectivity_one("custom".into(), json!({"url": url}));
    };
    card()
            .child(row()
                .child(view().flex_1().min_w(px(200.))
                    .child(field(ui.conn_custom_url, "输入任意网址，例如 github.com", false).on_submit(move |_: &str| run())))
                .child(button("测试", true, run)))
            .child(dynamic(move || {
                let results = ui.conn_results.get();
                let result = &results["custom"];
                if !result.is_object() || string(result, "status").is_empty() {
                    return nothing();
                }
                if result["status"] == "testing" {
                    return dashed_note(format!("正在测试 {}", string(result, "url")));
                }
                let status_text = string(result, "status").to_owned();
                let url = string(result, "url").to_owned();
                let url = if url.is_empty() {
                    ui.conn_custom_url.get_untracked()
                } else {
                    url
                };
                view()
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
                            .flex_wrap()
                            .gap_2()
                            .child(badge(
                                conn_status_label(&status_text),
                                conn_status_tone(&status_text),
                                false,
                            ))
                            .child(
                                text(url)
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(|| theme().foreground)
                                    .truncate(),
                            ),
                    )
                    .child(detail_row("结果", conn_result_summary(result)))
            }))
}
