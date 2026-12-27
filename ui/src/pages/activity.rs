//! Live connections and logs.
use super::*;

pub(super) fn connections(ui: Ui) -> View {
    card()
        .child(dynamic(move || {
            let (count, listed, closing) = ui.connections.with(|data| {
                let listed = data["connections"].as_array().map_or(0, Vec::len) as u64;
                (data["activeCount"].as_u64().unwrap_or(listed), listed,
                    data["halfClosedCount"].as_u64().unwrap_or(0))
            });
            let action = (count > 0).then(|| confirm_button(ui, "connections".into(), "全部断开", "确认全部断开",
                move || ui.close_all_connections()));
            let mut summary = format!("{count} 条");
            if closing > 0 {
                summary.push_str(&format!(" · 其中 {closing} 条半关闭"));
            }
            if listed < count {
                summary.push_str(&format!(" · 列出最近 {listed} 条"));
            }
            plain_header("活动连接", summary, action)
        }))
        .child(field(ui.conn_filter, "按网址、出口或规则筛选", false))
        .child(dynamic(move || {
            let status = ui.status.get();
            if let Some(error) = status.read_error.as_deref() {
                return warning_box(error.to_owned());
            }
            if !status.loading() && !status.running() {
                return dashed_note("还没有连接。在仪表页点「连接」后，这里会显示正在进行的连接。");
            }
            ui.connections.with(|data| connection_rows(ui, data))
        }))
}

fn connection_rows(ui: Ui, data: &Value) -> View {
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
        let state = if conn["halfClosed"] == true { " · 半关闭" } else { "" };
        let mut line = table_line()
            .child(table_cell(string(conn, "target"), &format!("{}{} · 来自 {}",
                string(conn, "network").to_uppercase(), state, string(conn, "source"))))
            .child(table_cell(string(conn, "outbound"), string(conn, "rule")))
            .child(note(format!("↑ {}  ↓ {}", fmt_bytes(conn["upload"].as_u64().unwrap_or(0)),
                fmt_bytes(conn["download"].as_u64().unwrap_or(0)))).flex_shrink_0());
        if let Some(id) = conn["id"].as_u64() {
            line = line.child(icon_button(Icon::X, "断开这条连接", move || ui.close_connection(id)));
        }
        rows = rows.child(line);
    }
    if shown == 0 { dashed_note("没有符合筛选的连接") } else { rows }
}


pub(super) fn filtered_logs<'a>(logs: &'a Value, level: &str, query: &str) -> Vec<&'a Value> {
    let needle = query.trim().to_lowercase();
    logs["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .rev()
        .filter(|entry| matches_log(entry, level, &needle))
        .take(2000)
        .collect()
}

/// Local time of day; the web preview has no time zone and shows UTC.
pub(super) fn log_clock(entry: &Value) -> String {
    entry["ts"].as_i64()
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map(|t| {
            #[cfg(not(target_arch = "wasm32"))]
            let t = t.with_timezone(&chrono::Local);
            t.format("%H:%M:%S%.3f").to_string()
        })
        .unwrap_or_else(|| "--:--:--".into())
}

fn matches_log(entry: &Value, level: &str, needle: &str) -> bool {
    (level == "all" || entry["level"] == level)
        && (needle.is_empty() || ["source", "message"].iter().any(|key| {
            entry[*key].as_str().is_some_and(|s| s.to_lowercase().contains(needle))
        }))
}

fn log_line(entry: &Value) -> String {
    format!("[{}] {:5} · {} · {}", log_clock(entry), string(entry, "level").to_uppercase(),
        string(entry, "source"), string(entry, "message"))
}

pub(super) fn logs(ui: Ui) -> View {
    // This interval belongs to the page owner, not the application lifetime.
    ui.refresh_logs();
    set_interval(std::time::Duration::from_secs(1), move || ui.refresh_logs());
    let rows = computed(move || {
        let level = ui.logs_level.get();
        let needle = ui.logs_query.get().trim().to_lowercase();
        ui.logs.with(|data| {
            data["entries"].as_array().map_or(&[][..], Vec::as_slice).iter().enumerate().rev()
                .filter(|(_, entry)| matches_log(entry, &level, &needle))
                .map(|(i, _)| i).collect::<Vec<_>>()
        })
    });
    card()
        .child(dynamic(move || {
            let paused = ui.logs_paused.get();
            let count = rows.with(Vec::len);
            let state = if paused { "已暂停" } else { "最新在上" };
            plain_header("运行日志", format!("{state} · {count} 条"), Some(row()
                .child(button(if paused { "继续" } else { "暂停" }, false, move || {
                    ui.logs_paused.update(|v| *v = !*v);
                    ui.refresh_logs();
                }))
                .child(button("复制", false, move || {
                    let text = ui.logs.with_untracked(|logs| {
                        filtered_logs(logs, &ui.logs_level.get_untracked(), &ui.logs_query.get_untracked())
                            .into_iter().map(log_line).collect::<Vec<_>>().join("\n")
                    });
                    if text.is_empty() {
                        ui.message.set("暂无可复制的日志".into());
                    } else {
                        ui.copy_text("日志", text);
                    }
                }))
                .child(confirm_button(ui, "logs".into(), "清空", "确认清空", move || {
                    ui.request("/api/v1/logs/clear", json!({}), move |_| {
                        ui.logs.update(|data| {
                            if data.is_object() { data["entries"] = json!([]); }
                        });
                        ui.message.set("已清空内存日志".into());
                    });
                }))))
        }))
        .child(row()
            .child(view().flex_1().min_w(px(140.)).child(field(ui.logs_query, "搜索目标、规则、来源或 #连接号", false)))
            .child(dynamic(move || {
                let level = ui.logs_level.get();
                let mut bar = segment_bar();
                for (id, label) in [("all", "全部"), ("info", "普通"), ("warn", "警告"),
                    ("error", "错误"), ("debug", "调试"), ("trace", "跟踪")] {
                    bar = bar.child(segment(label, level == id, move || ui.logs_level.set(id.to_owned())));
                }
                bar
            })))
        .child(dynamic(move || {
            let error = ui.logs_error.get();
            if !error.is_empty() { return warning_box(error); }
            let (level, dropped) = ui.logs.with(|data| (
                data["captureLevel"].as_str().unwrap_or("—").to_uppercase(),
                data["fileDropped"].as_u64().unwrap_or(0),
            ));
            let mut hint = format!("当前采集 {level} · 可在设置中修改日志详细程度 · 最近 2,000 条");
            if dropped > 0 { hint.push_str(&format!(" · 文件漏写 {dropped} 条")); }
            view().child(note(hint))
        }))
        .child(view().rounded(px(10.)).bg(|| theme().muted).p_3().child(
            list(move || rows.with(Vec::len), move |at| {
                dynamic(move || {
                    let Some(i) = rows.with(|v| v.get(at.index()).copied()) else { return view() };
                    ui.logs.with(|data| {
                        let Some(e) = data["entries"].get(i) else { return view() };
                        let tone = match e["level"].as_str() {
                            Some("error") => Tone::Red,
                            Some("warn") => Tone::Amber,
                            Some("debug") => Tone::Blue,
                            Some("trace") => Tone::Slate,
                            _ => Tone::Green,
                        };
                        view().py_1().child(text(log_line(e))
                            .font_family("Menlo, Consolas, monospace").text_size(px(12.))
                            .text_color(move || if matches!(tone, Tone::Green) { theme().foreground } else { tone_bg(tone) }))
                    })
                })
            })
            .key_at(move |at| rows.with(|v| v.get(at).and_then(|&i| {
                ui.logs.with(|data| data["entries"][i]["id"].as_u64())
            })))
            .estimated_item_size(px(26.))
            .empty(note("暂无符合条件的日志"))
            .h(px(410.))
        ))
}
