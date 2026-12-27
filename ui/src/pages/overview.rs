use super::*;

pub(super) fn metrics(ui: Ui, s: &Core, small: bool) -> View {
    let bytes = |n: Option<u64>| n.map(fmt_bytes).unwrap_or_else(|| "—".into());
    let rate = |n: Option<u64>| n.filter(|_| s.running()).map(|v| format!("{}/s", fmt_bytes(v))).unwrap_or_else(|| "—".into());
    let mem = s.memory_bytes.filter(|n| *n > 0);
    let mut grid = view().grid().grid_cols(if small { 2u16 } else { 3u16 }).gap(px(8.));
    for (label, value, glyph, tone) in [
        ("上传速度", rate(s.upload_speed), "↑", Tone::Amber),
        ("下载速度", rate(s.download_speed), "↓", Tone::Blue),
        ("活跃连接", s.active_connections.map(|n|n.to_string()).unwrap_or_else(|| "—".into()), "⇄", Tone::Green),
        ("上传量", bytes(s.upload_total), "↑", Tone::Amber),
        ("下载量", bytes(s.download_total), "↓", Tone::Blue),
        (if cfg!(target_os="android") { "进程内存" } else { "内核及后台" }, bytes(mem), "◎", Tone::Red),
    ] {
        let mut cell = view().min_w(px(0.)).rounded(px(12.)).gap_1().px_3().py_2()
            .bg(move || tone_bg(tone).opacity(0.075))
            .child(row().child(text(glyph).text_color(move || tone_bg(tone))).child(note(label)))
            .child(headline(value).text_size(px(if small {16.} else {18.})).truncate());
        if label == "活跃连接" { cell = cell.on_press(move || ui.navigate(5)); }
        grid = grid.child(cell);
    }
    grid
}

pub(super) fn egress(ui: Ui) -> View {
    let busy = ui.egress_busy.get();
    let auto = ui.egress_auto.get();
    let reveal = ui.egress_reveal.get();
    let data = ui.egress.get();
    let mut c = card().gap_2().child(row()
        .child(view().flex_1().child(headline("出口 IP")))
        .child(icon_button(Icon::Eye,"显示或隐藏 IP", move || ui.egress_reveal.set(!reveal)).size(px(40.)))
        .child(icon_button(Icon::Refresh,"刷新出口信息", move || ui.fetch_egress()).size(px(40.))));
    if busy {
        c = c.child(note("正在查询当前出口…"));
    } else if let Some(err) = data["error"].as_str() {
        c = c.child(warning_box(err.to_owned()));
    } else if let Some(ip) = data["ip"].as_str() {
        let location = ["country_code", "region", "city"].into_iter().filter_map(|key| data[key].as_str())
            .filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ");
        c = c.child(headline(if reveal { ip } else { "***" }).text_size(px(17.)))
            .child(note(location));
        if let Some(n) = data["asn"].as_u64() { c = c.child(detail_row("自治域",format!("AS{n}"))); }
        for (key,label) in [("isp","服务商"),("organization","组织"),("timezone","时区"),("coordinates","经纬度")] {
            if let Some(v) = data[key].as_str().filter(|s|!s.is_empty()) {
                c = c.child(detail_row(label,v));
            }
        }
    } else {
        c = c.child(note("点刷新后通过当前出站向 IP.SB 查询，默认不发送请求。"));
    }
    c.child(row().justify_between().child(note("自动刷新 · 300 秒"))
        .child(toggle(auto,"自动刷新出口信息",move || {
            ui.egress_auto.set(!auto);
            if !auto { ui.fetch_egress(); }
        })))
}
