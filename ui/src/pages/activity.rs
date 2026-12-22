//! Live connections and logs.
use super::*;

pub(super) fn connections(ui: Ui) -> View {
    card()
        .child(dynamic(move || {
            let count = ui.connections.get()["connections"].as_array().map_or(0, Vec::len);
            let action = (count > 0).then(|| confirm_button(ui, "connections".into(), "全部断开", "确认全部断开",
                move || ui.close_all_connections()));
            plain_header("活动连接", format!("{count} 条"), action)
        }))
        .child(field(ui.conn_filter, "按网址、出口或规则筛选", false))
        .child(dynamic(move || {
            let status = ui.status.get();
            if let Some(error) = status["readError"].as_str() {
                return warning_box(error.to_owned());
            }
            if !status.is_null() && status["coreState"] != "running" {
                return dashed_note("还没有连接。在仪表页点「连接」后，这里会显示正在进行的连接。");
            }
            let data = ui.connections.get();
            let Some(all) = data["connections"].as_array() else {
                return dashed_note("正在读取连接…");
            };
            if all.is_empty() {
                return dashed_note("当前没有活动连接");
            }
            let filter = ui.conn_filter.get().trim().to_lowercase();
            let mut rows = view();
            let mut shown = 0;
            for conn in all.iter().filter(|conn| {
                filter.is_empty() || ["target", "outbound", "network", "rule", "source"].iter()
                    .any(|key| string(conn, key).to_lowercase().contains(&filter))
            }) {
                shown += 1;
                let mut line = table_line()
                    .child(table_cell(string(conn, "target"), &format!("{} · 来自 {}",
                        string(conn, "network").to_uppercase(), string(conn, "source"))))
                    .child(table_cell(string(conn, "outbound"), string(conn, "rule")))
                    .child(note(format!("↑ {}  ↓ {}", fmt_bytes(conn["upload"].as_u64().unwrap_or(0)),
                        fmt_bytes(conn["download"].as_u64().unwrap_or(0)))).flex_shrink_0());
                if let Some(id) = conn["id"].as_u64() {
                    line = line.child(icon_button(Icon::X, "断开这条连接", move || ui.close_connection(id)));
                }
                rows = rows.child(line);
            }
            if shown == 0 { dashed_note("没有符合筛选的连接") } else { rows }
        }))
}


pub(super) fn filtered_logs(logs: &Value, level: &str, query: &str) -> Vec<Value> {
    let needle = query.trim().to_lowercase();
    let mut entries: Vec<Value> = logs["entries"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| {
            (level == "all" || string(entry, "level") == level)
                && (needle.is_empty()
                    || string(entry, "source").to_lowercase().contains(&needle)
                    || string(entry, "message").to_lowercase().contains(&needle))
        })
        .collect();
    entries.reverse();
    entries.truncate(200);
    entries
}

/// Local time of day; the web preview has no time zone and shows UTC.
pub(super) fn log_clock(entry: &Value) -> String {
    entry["ts"].as_i64()
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map(|t| {
            #[cfg(not(target_arch = "wasm32"))]
            let t = t.with_timezone(&chrono::Local);
            t.format("%H:%M:%S").to_string()
        })
        .unwrap_or_else(|| "--:--:--".into())
}

pub(super) fn logs(ui: Ui) -> View {
    // The daemon returns the oldest entries first. Fetch the tail only if
    // the regular 200-entry poll stops short of the advertised last ID.
    let tail = signal((0_u64, Value::Null));
    effect(move || {
        let snapshot = ui.logs.get();
        let last = snapshot["lastId"].as_u64().unwrap_or(0);
        let end = snapshot["entries"].as_array().and_then(|a| a.last())
            .and_then(|e| e["id"].as_u64());
        if end.is_some_and(|id| id < last) {
            spawn(async move {
                let path = format!("/api/v1/logs?after={}&limit=200", last.saturating_sub(200));
                if let Ok(data) = backend::get(&path).await {
                    if ui.logs.get_untracked()["lastId"] == last && !ui.logs_paused.get_untracked() {
                        tail.try_set((last, data));
                    }
                }
            });
        }
    });
    let current = move || {
        let snapshot = ui.logs.get();
        let (for_id, recent) = tail.get();
        if snapshot["lastId"] == for_id && recent.is_object() && snapshot["entries"].as_array().is_some_and(|a| !a.is_empty()) {
            recent
        } else {
            snapshot
        }
    };
    card()
        .child(dynamic(move || {
            let paused = ui.logs_paused.get();
            let state = if paused { "已暂停" } else if ui.status.get()["readError"].is_string() { "未连接" } else { "最新的在最上面" };
            plain_header("运行日志", state, Some(row()
                .child(button(if paused { "继续" } else { "暂停" }, false, move || ui.logs_paused.update(|v| *v = !*v)))
                .child(button("复制", false, move || {
                        let entries = filtered_logs(
                            &current(),
                            &ui.logs_level.get_untracked(),
                            &ui.logs_query.get_untracked(),
                        );
                        let text = entries
                            .iter()
                            .map(|entry| {
                                format!(
                                    "[{} ] {} {}: {}",
                                    log_clock(entry),
                                    string(entry, "level").to_uppercase(),
                                    string(entry, "source"),
                                    string(entry, "message")
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n");
                        if text.is_empty() {
                            ui.message.set("暂无可复制的日志".into());
                            return;
                        }
                        ui.copy_text("日志", text);
                }))
                .child(confirm_button(ui, "logs".into(), "清空", "确认清空", move || {
                    ui.request("/api/v1/logs/clear", json!({}), move |_| {
                        ui.logs.set(json!({"entries": [], "lastId": 0}));
                        ui.message.set("已清空日志".into());
                    });
                }))))
        }))
        .child(row()
            .child(view().flex_1().min_w(px(200.)).child(field(ui.logs_query, "搜索日志", false)))
            .child(dynamic(move || {
                let level = ui.logs_level.get();
                let mut bar = segment_bar();
                for (id, label) in [("all", "全部"), ("info", "普通"), ("warn", "警告"), ("error", "错误")] {
                    bar = bar.child(segment(label, level == id, move || ui.logs_level.set(id.to_owned())));
                }
                bar
            })))
        .child(dynamic(move || {
            let logs = current();
            let entries = filtered_logs(&logs, &ui.logs_level.get(), &ui.logs_query.get());
            let mut panel = view().rounded(px(10.)).bg(|| theme().muted).p_3().gap_2();
            if let Some(error) = ui.status.get()["readError"].as_str() {
                panel = panel.child(warning_box(error.to_owned()));
            }
            if entries.is_empty() {
                return panel.child(note(if logs.is_null() { "暂无日志数据" } else { "没有符合条件的日志" }));
            }
            let mut list = view().gap_1();
            let long = entries.len() > 16;
            for entry in entries {
                let line = format!("[{}] {:5} {}  {}", log_clock(&entry),
                    string(&entry, "level").to_uppercase(), string(&entry, "source"), string(&entry, "message"));
                list = list.child(text(line).font_family("Menlo, Consolas, monospace")
                    .text_size(px(12.)).text_color(|| theme().foreground));
            }
            if long {
                panel.child(scroll().key("kernel-logs").h(px(410.)).child(list))
            } else {
                panel.child(list)
            }
        }))
}
