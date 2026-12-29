//! Routing rules on desktop and Android. A desktop edits any plan; a phone
//! edits the plan in effect. Labels, form and ordering are the same.
use super::*;

const TYPES: [(&str, &str, &str); 9] = [
    ("DOMAIN-SUFFIX", "域名（含子域名）", "例如 example.com"),
    ("DOMAIN", "完整域名", "例如 www.example.com"),
    ("DOMAIN-KEYWORD", "域名包含关键词", "例如 google"),
    ("RULE-SET", "规则集", ""),
    ("IP-CIDR", "IPv4 网段", "例如 192.168.0.0/16"),
    ("IP-CIDR6", "IPv6 网段", "例如 fd00::/8"),
    ("DST-PORT", "目标端口", "例如 443 或 8000-9000"),
    ("NETWORK", "网络类型", ""),
    ("MATCH", "其余全部流量", ""),
];
const PROTOCOLS: [&str; 6] = [
    "VLESS",
    "Hysteria2",
    "Shadowsocks",
    "Trojan",
    "VMess",
    "WireGuard",
];
const BUILTIN: &str = "builtin-cn-direct";

/// Public rule sets that can be added with one press.
const PRESETS: [(&str, &str, &str); 6] = [
    (
        "loyalsoldier-direct",
        "中国大陆域名",
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt",
    ),
    (
        "loyalsoldier-cncidr",
        "中国大陆 IP",
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/cncidr.txt",
    ),
    (
        "loyalsoldier-reject",
        "广告与跟踪",
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/reject.txt",
    ),
    (
        "loyalsoldier-proxy",
        "需要代理的域名",
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt",
    ),
    (
        "openai",
        "OpenAI",
        "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/OpenAI/OpenAI.yaml",
    ),
    (
        "telegram",
        "Telegram",
        "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Telegram/Telegram.yaml",
    ),
];

fn type_label(kind: &str) -> &str {
    match TYPES.iter().find(|(id, ..)| *id == kind) {
        Some((_, label, _)) => label,
        None => kind,
    }
}

fn target_label(target: &str) -> String {
    match target.to_ascii_uppercase().as_str() {
        "GLOBAL" => "走代理".into(),
        "DIRECT" => "直连".into(),
        "REJECT" => "拦截".into(),
        "TAILSCALE" => "Tailscale".into(),
        _ => target.to_owned(),
    }
}

fn target_tone(target: &str) -> Tone {
    match target.to_ascii_uppercase().as_str() {
        "REJECT" => Tone::Red,
        "DIRECT" => Tone::Green,
        "" => Tone::Slate,
        _ => Tone::Blue,
    }
}

fn set_label(name: &str) -> String {
    match name {
        "cn-direct" => "中国大陆直连".into(),
        _ => PRESETS
            .iter()
            .find(|(id, ..)| *id == name)
            .map_or_else(|| name.to_owned(), |(_, label, _)| (*label).to_owned()),
    }
}

fn specs(rules: &[Value]) -> Vec<Value> {
    rules
        .iter()
        .map(|rule| {
            json!({
                "type": string(rule, "type"),
                "payload": string(rule, "payload"),
                "target": string(rule, "target"),
            })
        })
        .collect()
}

/// The first match wins, so nothing placed after "everything else" would
/// ever apply: put a new rule in front of it.
fn insert(rules: &mut Vec<Value>, rule: Value) {
    let catch_all = rules.iter().position(|r| r["type"] == "MATCH");
    match catch_all {
        Some(_) if rule["type"] == "MATCH" => {
            rules.retain(|r| r["type"] != "MATCH");
            rules.push(rule);
        }
        Some(at) => rules.insert(at, rule),
        None => rules.push(rule),
    }
}

/// A rule set name from the last part of its address.
fn name_from_url(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let file = path.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
    let stem = file.split('.').next().unwrap_or_default();
    let name: String = stem
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    name.trim_matches('-').chars().take(48).collect()
}

fn new_plan_id() -> String {
    format!("plan-{}", nsh_core::time::unix_ms() as u64)
}

/// The plan shown: the one picked, else the one in effect.
fn shown_plan(ui: Ui, data: &Value) -> Option<&Value> {
    let plans = data["ruleProfiles"].as_array()?;
    let active = string(data, "activeRuleProfileId");
    let picked = ui.selected_rule_profile.get();
    let find = |id: &str| plans.iter().find(|p| string(p, "id") == id);
    (is_desktop().then(|| find(&picked)).flatten())
        .or_else(|| find(active))
        .or_else(|| plans.first())
}

fn plan_rules<'a>(plan: Option<&'a Value>, data: &'a Value) -> Option<&'a Vec<Value>> {
    plan.and_then(|p| p["rules"].as_array())
        .or_else(|| data["rules"].as_array())
}

fn save(ui: Ui, rules: Vec<Value>, done: &'static str) {
    if ui.busy.get_untracked() {
        return;
    }
    if !is_desktop() {
        return mobile::command(ui, json!({"op":"rules","rules":rules}));
    }
    let data = ui.rules.get_untracked();
    let plan = shown_plan(ui, &data);
    let id = plan.map(|p| string(p, "id")).unwrap_or("global").to_owned();
    let finish = move |_| {
        ui.rule_match.set(Value::Null);
        ui.new_rule_payload.set(String::new());
        ui.message.set(done.into());
    };
    match plan {
        Some(plan) if id != "global" => ui.request(
            "/api/v1/rule-profiles",
            json!({
                "id": id, "name": plan["name"],
                "description": string(plan, "description"), "rules": rules,
            }),
            finish,
        ),
        _ => ui.request("/api/v1/rules", json!({"rules": rules}), finish),
    }
}

fn create_plan(ui: Ui, creating: Signal<bool>) {
    let name = ui.new_rp_name.get_untracked().trim().to_owned();
    if name.is_empty() {
        return ui.fail("请给新方案起个名字");
    }
    let id = new_plan_id();
    if !is_desktop() {
        creating.set(false);
        return mobile::command(ui, json!({"op":"planCreate","id":id,"name":name,"use":true}));
    }
    let data = ui.rules.get_untracked();
    let rules = specs(plan_rules(shown_plan(ui, &data), &data).map_or(&[][..], |r| r));
    ui.request(
        "/api/v1/rule-profiles",
        json!({"id":id,"name":name,"description":"","rules":rules}),
        move |_| {
            ui.new_rp_name.set(String::new());
            creating.set(false);
            ui.selected_rule_profile.set(id);
            ui.message.set(format!("已创建方案「{name}」，可在「订阅」页选用"));
        },
    );
}

fn plan_items(data: &Value) -> Vec<(String, String)> {
    let active = string(data, "activeRuleProfileId");
    data["ruleProfiles"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            let id = string(p, "id").to_owned();
            let mut title = string(p, "name").to_owned();
            if id == active {
                title.push_str("（使用中）");
            } else if p["isDefault"] == true {
                title.push_str("（默认）");
            }
            (id, title)
        })
        .collect()
}

/// Which plan applies, and what can be done with it.
fn plan_controls(ui: Ui, creating: Signal<bool>) -> View {
    let data = ui.rules.get();
    let Some(plan) = shown_plan(ui, &data) else {
        return nothing();
    };
    let id = string(plan, "id").to_owned();
    let mut body = view().gap_2();
    if is_desktop() {
        let picker = choice("查看方案", plan_items(&data), &id, move |id| {
            ui.confirm.set(None);
            ui.selected_rule_profile.set(id);
        });
        let mut actions = row().child(view().w(px(240.)).child(picker));
        if plan["isDefault"] != true {
            let id = id.clone();
            actions = actions.child(button("设为默认", false, move || {
                ui.request("/api/v1/rule-profiles/default", json!({"id": id}), move |_| {
                    ui.message.set("已设为默认方案".into());
                });
            }));
        }
        actions = actions.child(button("新建方案", false, move || creating.update(|v| *v = !*v)));
        if plan["deletable"] == true {
            let id = id.clone();
            actions = actions.child(confirm_button(
                ui,
                format!("plan:{id}"),
                "删除方案",
                "确认删除",
                move || {
                    ui.delete(format!("/api/v1/rule-profiles/{id}"), move |_| {
                        ui.selected_rule_profile.set(String::new());
                        ui.message.set("已删除方案".into());
                    });
                },
            ));
        }
        body = body.child(actions);
    } else {
        let profile = string(&data, "activeProfileId").to_owned();
        let default = data["ruleProfiles"]
            .as_array()
            .and_then(|a| a.iter().find(|p| p["isDefault"] == true))
            .map(|p| string(p, "id"))
            .unwrap_or("global");
        if !profile.is_empty() && !ui.status.get().tailscale_only {
            let mut items = vec![(String::new(), "跟随默认方案".to_owned())];
            items.extend(plan_items(&data));
            body = body.child(note("当前订阅使用的方案")).child(choice(
                "当前订阅使用的方案",
                items,
                string(&data, "binding"),
                move |id| mobile::command(ui, json!({"op":"planBind","profile":profile,"id":id})),
            ));
        }
        body = body
            .child(note("默认方案"))
            .child(choice("默认方案", plan_items(&data), default, move |id| {
                mobile::command(ui, json!({"op":"planDefault","id":id}))
            }));
        let mut actions = row().child(button("新建方案", false, move || {
            creating.update(|v| *v = !*v)
        }));
        if plan["custom"] == true {
            let id = id.clone();
            actions = actions.child(confirm_button(
                ui,
                format!("plan:{id}"),
                "删除当前方案",
                "确认删除",
                move || mobile::command(ui, json!({"op":"planDelete","id":id,"release":true})),
            ));
        }
        body = body.child(actions);
    }
    let used: Vec<_> = plan["usedBy"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p["name"].as_str().filter(|s| !s.is_empty()))
        .collect();
    if is_desktop() {
        body = body.child(note(if used.is_empty() {
            "还没有订阅使用这个方案，可在「订阅」页选用。".to_owned()
        } else {
            format!("使用它的订阅：{}", used.join("、"))
        }));
    }
    body
}

fn new_plan_form(ui: Ui, creating: Signal<bool>) -> View {
    row()
        .child(view().flex_1().min_w(px(160.)).child(field(ui.new_rp_name, "新方案名称，例如 办公", false)))
        .child(button("创建", true, move || create_plan(ui, creating)))
        .child(button("取消", false, move || creating.set(false)))
        .child(note("新方案会复制当前显示的规则。"))
}

fn mode_notice(ui: Ui) -> View {
    let status = ui.status.get();
    let mode = status.mode();
    if status.tailscale_only && !status.tailscale_exit_node {
        return warning_box("仅 Tailscale 未选择出口：组网外的连接直连，不使用下方规则。");
    }
    if !matches!(mode, "global" | "direct") {
        return nothing();
    }
    let text = if mode == "global" {
        "全局模式：进入 Lumi 的流量默认走代理。已启用的 Tailscale 自动分流仍优先。"
    } else {
        "直连模式：普通流量直连。已启用的 Tailscale 自动分流仍优先。"
    };
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .child(view().flex_1().min_w(px(0.)).child(warning_box(text)))
        .child(button("改用规则模式", true, move || {
            if is_desktop() {
                ui.set_mode("rule");
            } else {
                mobile::command(ui, json!({"op":"mode","mode":"rule"}));
            }
        }))
}

fn rule_set_names(ui: Ui) -> Vec<String> {
    rule_sets(ui)
        .into_iter()
        .flatten()
        .map(|s| string(&s, "name").to_owned())
        .collect()
}

fn rule_sets(ui: Ui) -> Option<Vec<Value>> {
    let data = if is_desktop() { ui.rulesets.get() } else { ui.rules.get() };
    data.get("ruleSets").unwrap_or(&data).as_array().cloned()
}

fn rule_form(ui: Ui) -> View {
    let half = || view().flex_1().min_w(px(170.));
    view()
        .gap_2()
        .p_3()
        .rounded(px(12.))
        .bg(|| token_color("surface"))
        .child(
            row()
                .items_start()
                .child(half().gap_1().child(note("匹配方式")).child(dynamic(move || {
                    let items = TYPES
                        .iter()
                        .map(|(id, label, _)| ((*id).into(), (*label).into()))
                        .collect();
                    choice("匹配方式", items, &ui.new_rule_type.get(), move |kind| {
                        ui.new_rule_payload.set(match kind.as_str() {
                            "RULE-SET" => rule_set_names(ui).into_iter().next().unwrap_or_default(),
                            "NETWORK" => "tcp".into(),
                            _ => String::new(),
                        });
                        ui.new_rule_type.set(kind);
                    })
                })))
                .child(half().gap_1().child(note("内容")).child(dynamic(move || {
                    let kind = ui.new_rule_type.get();
                    match kind.as_str() {
                        "MATCH" => view().min_h(px(38.)).justify_center().child(note("无需填写")),
                        "RULE-SET" => view().child(dynamic(move || {
                            let items = rule_set_names(ui)
                                .into_iter()
                                .map(|n| (n.clone(), set_label(&n)))
                                .collect();
                            choice("规则集", items, &ui.new_rule_payload.get(), move |v| {
                                ui.new_rule_payload.set(v)
                            })
                        })),
                        "NETWORK" => view().child(dynamic(move || {
                            let items = vec![
                                ("tcp".into(), "TCP".into()),
                                ("udp".into(), "UDP".into()),
                            ];
                            choice("网络类型", items, &ui.new_rule_payload.get(), move |v| {
                                ui.new_rule_payload.set(v)
                            })
                        })),
                        _ => {
                            let hint = TYPES
                                .iter()
                                .find(|(id, ..)| *id == kind)
                                .map_or("", |(.., hint)| hint);
                            view().child(
                                field(ui.new_rule_payload, hint, false)
                                    .on_submit(move |_: &str| add(ui)),
                            )
                        }
                    }
                })))
                .child(half().gap_1().child(note("处理方式")).child(dynamic(move || {
                    let mut items = vec![
                        ("GLOBAL".to_owned(), "走代理（当前节点）".to_owned()),
                        ("DIRECT".into(), "直连".into()),
                        ("REJECT".into(), "拦截".into()),
                    ];
                    if is_desktop() {
                        items.push(("TAILSCALE".into(), "Tailscale".into()));
                        let nodes = ui.nodes.get();
                        for node in nodes["nodes"].as_array().into_iter().flatten() {
                            let name = string(node, "name");
                            if !name.is_empty() {
                                items.push((name.into(), format!("固定节点 · {name}")));
                            }
                        }
                    }
                    choice("处理方式", items, &ui.new_rule_target.get(), move |v| {
                        ui.new_rule_target.set(v)
                    })
                }))),
        )
        .child(row().child(button("添加规则", true, move || add(ui))))
}

fn add(ui: Ui) {
    let kind = ui.new_rule_type.get_untracked();
    let payload = ui.new_rule_payload.get_untracked().trim().to_owned();
    if kind != "MATCH" && payload.is_empty() {
        return ui.fail("请填写要匹配的内容");
    }
    let data = ui.rules.get_untracked();
    let Some(rules) = plan_rules(shown_plan(ui, &data), &data) else {
        return ui.fail("规则还没有加载完，请稍后重试");
    };
    let mut next = specs(rules);
    insert(
        &mut next,
        json!({"type": kind, "payload": payload, "target": ui.new_rule_target.get_untracked()}),
    );
    save(ui, next, "已添加规则，新连接立即生效");
}

fn small_action(glyph: Icon, label: &'static str, click: impl Fn() + 'static) -> View {
    let size = px(if is_desktop() { 28. } else { 38. });
    view()
        .size(size)
        .flex_shrink_0()
        .items_center()
        .justify_center()
        .rounded(px(8.))
        .role(AccessibilityRole::Button)
        .label(label)
        .hover(|s| s.bg(|| token_color("surface")))
        .active(|s| s.opacity(0.6))
        .on_press(click)
        .child(icon(glyph, 14., || theme().muted_foreground))
}

fn rule_list(ui: Ui) -> View {
    let data = ui.rules.get();
    let plan = shown_plan(ui, &data);
    let readonly = plan.is_some_and(|p| p["builtin"] == true);
    let Some(rules) = plan_rules(plan, &data) else {
        return unavailable(ui, "正在读取规则…");
    };
    if rules.is_empty() {
        return dashed_note("还没有规则。没有命中规则的流量都走代理。");
    }
    let rules = std::rc::Rc::new(specs(rules));
    let mut rows = view();
    for (i, rule) in rules.iter().enumerate() {
        let kind = string(rule, "type");
        let payload = match kind {
            "MATCH" => String::new(),
            "RULE-SET" => set_label(string(rule, "payload")),
            _ => string(rule, "payload").to_owned(),
        };
        let mut what = view().flex_1().min_w(px(0.)).gap(px(2.));
        if payload.is_empty() {
            what = what.child(headline(type_label(kind)).text_size(px(13.)).truncate());
        } else {
            what = what
                .child(headline(payload).text_size(px(13.)).truncate())
                .child(note(type_label(kind)).text_size(px(11.)));
        }
        let target = string(rule, "target");
        let mut line = table_line()
            .child(note((i + 1).to_string()).w(px(20.)))
            .child(what)
            .child(badge(target_label(target), target_tone(target), false));
        if !readonly {
            let swap = |to: usize| {
                let rules = rules.clone();
                move || {
                    let mut next = rules.as_ref().clone();
                    next.swap(i, to);
                    save(ui, next, "已调整顺序");
                }
            };
            if i > 0 {
                line = line.child(small_action(Icon::ChevronUp, "上移", swap(i - 1)));
            }
            if i + 1 < rules.len() {
                line = line.child(small_action(Icon::ChevronDown, "下移", swap(i + 1)));
            }
            let rules = rules.clone();
            line = line.child(small_action(Icon::Trash, "删除这条规则", move || {
                let mut next = rules.as_ref().clone();
                next.remove(i);
                save(ui, next, "已删除规则");
            }));
        }
        rows = rows.child(line);
    }
    rows
}

fn rules_card(ui: Ui, adding: Signal<bool>) -> View {
    let creating = signal(false);
    card()
        .child(dynamic(move || {
            let data = ui.rules.get();
            let plan = shown_plan(ui, &data);
            let builtin = plan.is_some_and(|p| p["builtin"] == true);
            let action = if builtin {
                button("复制后编辑", true, move || {
                    ui.new_rp_name.set("我的规则".into());
                    creating.set(true);
                })
            } else {
                button(if adding.get() { "收起" } else { "+ 添加规则" }, !adding.get(), move || {
                    adding.update(|v| *v = !*v)
                })
            };
            let hint = if builtin { "内置方案只能查看" } else { "从上往下匹配，先命中的生效" };
            plain_header("分流规则", hint, Some(action))
        }))
        .child(dynamic(move || mode_notice(ui)))
        .child(dynamic(move || plan_controls(ui, creating)))
        .child(dynamic(move || {
            if creating.get() { new_plan_form(ui, creating) } else { nothing() }
        }))
        .child(dynamic(move || {
            let data = ui.rules.get();
            let readonly = shown_plan(ui, &data).is_some_and(|p| p["builtin"] == true);
            if adding.get() && !readonly { rule_form(ui) } else { nothing() }
        }))
        .child(dynamic(move || rule_list(ui)))
}

fn protocol_card(ui: Ui) -> View {
    let open = signal(false);
    card().child(dynamic(move || {
        let header = plain_header("高级：按协议跳过规则", "", Some(disclosure(open, "展开")));
        if !open.get() {
            return header;
        }
        let data = ui.rules.get();
        let mut body = view().gap_3().child(header).child(note(
            "关闭后，当前节点属于该协议时不再看规则，全部走代理（拦截规则也不生效）。对所有订阅有效，只影响新连接。",
        ));
        for protocol in PROTOCOLS {
            let on = data["protocolRouting"][protocol].as_bool().unwrap_or(true);
            body = body.child(control_row(
                protocol,
                "",
                toggle(on, format!("{protocol} 使用分流规则"), move || {
                    if !is_desktop() {
                        return mobile::command(
                            ui,
                            json!({"op":"protocolRouting","protocol":protocol,"enabled":!on}),
                        );
                    }
                    ui.request(
                        "/api/v1/rules",
                        json!({"protocolRouting":{"protocol":protocol,"enabled":!on}}),
                        move |_| {
                            ui.rule_match.set(Value::Null);
                            ui.message.set("已更新，新连接生效".into());
                        },
                    );
                }),
            ));
        }
        body
    }))
}

fn import_set(ui: Ui, name: String, source: &str, is_url: bool) {
    if ui.busy.get_untracked() {
        return;
    }
    let source = source.trim().to_owned();
    if source.is_empty() {
        return ui.fail(if is_url { "请填写规则集链接" } else { "请粘贴规则内容" });
    }
    if is_url && !source.starts_with("https://") {
        return ui.fail("规则集链接需要以 https:// 开头");
    }
    let mut name = name.trim().to_owned();
    if name.is_empty() && is_url {
        name = name_from_url(&source);
    }
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
        return ui.fail("请填写名称，只能用英文、数字、- 和 _");
    }
    if !is_desktop() {
        return mobile::command(ui, json!({"op":"setImport","name":name,"source":source}));
    }
    let key = if is_url { "url" } else { "source" };
    ui.request("/api/v1/rulesets", json!({"name": name, key: source}), move |res| {
        for draft in [ui.new_ruleset_name, ui.new_ruleset_url, ui.new_ruleset_source] {
            draft.set(String::new());
        }
        let accepted = res["accepted"].as_u64().unwrap_or(0);
        let skipped = res["skipped"].as_u64().unwrap_or(0);
        let skipped = if skipped > 0 { format!("，跳过 {skipped} 条") } else { String::new() };
        ui.message.set(format!("已添加规则集「{}」，共 {accepted} 条{skipped}", set_label(&name)));
    });
}

fn set_form(ui: Ui, tab: Signal<u8>) -> View {
    let current = tab.get();
    let mut tabs = segment_bar();
    for (id, label) in [(0u8, "常用"), (1, "从链接"), (2, "粘贴内容")] {
        tabs = tabs.child(segment(label, current == id, move || tab.set(id)));
    }
    let body = match current {
        0 => {
            let have = rule_set_names(ui);
            let mut list = view();
            for (name, label, url) in PRESETS {
                let action = if have.iter().any(|n| n == name) {
                    badge("已添加", Tone::Slate, false)
                } else {
                    button("添加", false, move || import_set(ui, name.into(), url, true))
                };
                list = list.child(table_line().child(table_cell(label, "")).child(action));
            }
            list
        }
        1 => view()
            .gap_2()
            .child(field(ui.new_ruleset_url, "https://…", false))
            .child(field(ui.new_ruleset_name, "名称（可不填，自动取自链接）", false))
            .child(note("支持 Clash、Surge、Quantumult X、sing-box、v2fly、AdGuard 和 hosts 格式。"))
            .child(row().child(button("下载并添加", true, move || {
                import_set(
                    ui,
                    ui.new_ruleset_name.get_untracked(),
                    &ui.new_ruleset_url.get_untracked(),
                    true,
                )
            }))),
        _ => view()
            .gap_2()
            .child(field(ui.new_ruleset_name, "名称，例如 work", false))
            .child(field(ui.new_ruleset_source, "每行一条规则", true))
            .child(row().child(button("添加", true, move || {
                import_set(
                    ui,
                    ui.new_ruleset_name.get_untracked(),
                    &ui.new_ruleset_source.get_untracked(),
                    false,
                )
            }))),
    };
    view().gap_2().child(tabs).child(body)
}

fn set_list(ui: Ui, adding: Signal<bool>) -> View {
    let Some(sets) = rule_sets(ui) else {
        return unavailable(ui, "正在读取规则集…");
    };
    let mut rows = view();
    for item in &sets {
        let name = string(item, "name").to_owned();
        let count: u64 = [
            "exactDomains",
            "domainSuffixes",
            "domainKeywords",
            "ipv4Ranges",
            "ipv6Ranges",
            "portRanges",
        ]
        .iter()
        .filter_map(|key| item[*key].as_u64())
        .sum();
        let mut facts = Vec::new();
        if item["builtin"] == true {
            facts.push("内置".to_owned());
        }
        if count > 0 {
            facts.push(format!("{count} 条"));
        }
        if let Some(bytes) = item["bytes"].as_u64() {
            facts.push(fmt_bytes(bytes));
        }
        let mut actions = row().gap_1p5();
        let pick = name.clone();
        actions = actions.child(button("用于规则", false, move || {
            adding.set(true);
            ui.new_rule_type.set("RULE-SET".into());
            ui.new_rule_payload.set(pick.clone());
        }));
        let remote = item["remote"] == true
            || item["sourceUrl"].as_str().is_some_and(|u| !u.is_empty());
        if remote {
            let name = name.clone();
            actions = actions.child(button("更新", false, move || {
                if !is_desktop() {
                    return mobile::command(ui, json!({"op":"setRefresh","name":name}));
                }
                ui.request(format!("/api/v1/rulesets/{name}/update"), json!({}), move |res| {
                    ui.message.set(format!(
                        "规则集已更新，共 {} 条",
                        res["accepted"].as_u64().unwrap_or(0)
                    ));
                });
            }));
        }
        if item["builtin"] != true {
            let name = name.clone();
            actions = actions.child(confirm_button(
                ui,
                format!("set:{name}"),
                "删除",
                "确认删除",
                move || {
                    if !is_desktop() {
                        return mobile::command(ui, json!({"op":"setDelete","name":name}));
                    }
                    ui.delete(format!("/api/v1/rulesets/{name}"), move |_| {
                        ui.message.set("已删除规则集".into());
                    });
                },
            ));
        }
        rows = rows.child(
            view()
                .gap_2()
                .py_2p5()
                .border_b(px(1.))
                .border_b_color(|| theme().border.opacity(0.6))
                .child(
                    view()
                        .gap(px(2.))
                        .child(headline(set_label(&name)).text_size(px(13.)).truncate())
                        .child(note(facts.join(" · ")).text_size(px(11.))),
                )
                .child(actions),
        );
    }
    rows
}

fn sets_card(ui: Ui, adding: Signal<bool>) -> View {
    let open = signal(false);
    let tab = signal(0u8);
    card()
        .child(dynamic(move || {
            plain_header("规则集", "成批的域名或 IP", Some(disclosure(open, "+ 添加")))
        }))
        .child(dynamic(move || if open.get() { set_form(ui, tab) } else { nothing() }))
        .child(dynamic(move || set_list(ui, adding)))
}

fn run_match(ui: Ui) {
    let query = ui.rule_query.get_untracked().trim().to_owned();
    if query.is_empty() {
        return ui.fail("请输入要检查的域名或 IP");
    }
    ui.rule_match.set(Value::Null);
    if !is_desktop() {
        return mobile::command(ui, json!({"op":"match","host":query}));
    }
    let network = ui.rule_match_net.get_untracked();
    ui.request(
        "/api/v1/rules/match",
        json!({"query": query, "network": network}),
        move |result| ui.rule_match.set(result),
    );
}

fn match_card(ui: Ui) -> View {
    let mut input = view()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap_2()
        .child(view().flex_1().min_w(px(190.)).child(
            field(ui.rule_query, "域名或 IP", false).on_submit(move |_: &str| run_match(ui)),
        ));
    if is_desktop() {
        input = input.child(dynamic(move || {
            let current = ui.rule_match_net.get();
            segment_bar()
                .child(segment("TCP", current == "tcp", move || ui.rule_match_net.set("tcp".into())))
                .child(segment("UDP", current == "udp", move || ui.rule_match_net.set("udp".into())))
        }));
    }
    card()
        .child(plain_header("查一个网站怎么走", "模拟当前生效方案，不代表系统已接管该连接", None))
        .child(input.child(button("检查", true, move || run_match(ui))))
        .child(dynamic(move || match_result(ui)))
}

fn desktop_reason(result: &Value) -> String {
    let rule = string(result, "rule");
    if result["automaticTailnet"] == true {
        return format!("Tailscale 自动规则 · {rule}");
    }
    if rule == "PROTOCOL-BYPASS" { return "当前协议已设置为跳过规则".into(); }
    if let Some(i) = result["userRuleIndex"].as_u64() {
        return format!("生效方案第 {} 条 · {rule}", i + 1);
    }
    match string(result, "mode") {
        "global" => "全局模式默认出口".into(),
        "direct" => "直连模式默认出口".into(),
        _ if rule.is_empty() || rule == "MATCH" => "按默认策略处理".into(),
        _ => rule.to_owned(),
    }
}

fn match_result(ui: Ui) -> View {
    let result = ui.rule_match.get();
    if !result.is_object() {
        return nothing();
    }
    let (action, rule) = if is_desktop() {
        let kind = string(&result, "targetKind");
        let target = string(&result, "target");
        let action = match kind {
            _ if result["viaTailnet"] == true && result["network"] == "udp" => "内置 Tailscale · UDP（需新版助手）".to_owned(),
            _ if result["viaTailnet"] == true => "内置 Tailscale".to_owned(),
            "direct" => "直连".to_owned(),
            "reject" => "拦截".to_owned(),
            "node" if !target.is_empty() && !target.eq_ignore_ascii_case("GLOBAL") => {
                format!("走代理 · {target}")
            }
            "tailscale" => "Tailscale".to_owned(),
            _ => "走代理".to_owned(),
        };
        (action, desktop_reason(&result))
    } else {
        (target_label(string(&result, "action")), string(&result, "rule").to_owned())
    };
    let status = ui.status.get();
    let reason = match status.mode() {
        _ if is_desktop() => rule,
        "global" => "全局模式下不看规则".to_owned(),
        "direct" => "直连模式下不看规则".to_owned(),
        _ if rule.is_empty() || rule == "MATCH" => "没有命中具体规则，按默认处理".to_owned(),
        _ => rule,
    };
    let tone = match action.as_str() {
        "直连" => Tone::Green,
        "拦截" => Tone::Red,
        _ => Tone::Blue,
    };
    row().child(badge(action, tone, false)).child(note(reason))
}

pub(super) fn page(ui: Ui) -> View {
    let adding = signal(false);
    if is_desktop() {
        return split_cards(
            view().gap_4().child(rules_card(ui, adding)).child(protocol_card(ui)),
            view().gap_4().child(match_card(ui)).child(sets_card(ui, adding)),
        );
    }
    view()
        .gap_3()
        .child(rules_card(ui, adding))
        .child(sets_card(ui, adding))
        .child(match_card(ui))
        .child(protocol_card(ui))
}

/// Plan picker for one subscription on the desktop subscription page.
pub(super) fn subscription_plan(ui: Ui, id: String, bound: &str) -> View {
    let data = ui.rules.get();
    let mut items = vec![(String::new(), "跟随默认方案".to_owned())];
    for plan in data["ruleProfiles"].as_array().into_iter().flatten() {
        items.push((string(plan, "id").to_owned(), string(plan, "name").to_owned()));
    }
    if items.len() == 1 && !bound.is_empty() {
        items.push((bound.to_owned(), if bound == BUILTIN { "中国直连".into() } else { bound.to_owned() }));
    }
    view().w(px(200.)).child(choice("分流方案", items, bound, move |plan| {
        ui.patch(
            format!("/api/v1/profiles/{id}"),
            json!({"ruleProfileId": plan}),
            move |_| ui.message.set("已更换这个订阅的分流方案".into()),
        );
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_rules_are_not_numbered_as_user_rules() {
        let result = json!({"ruleIndex": 4, "userRuleIndex": 0, "rule":"DOMAIN,example.org"});
        assert!(desktop_reason(&result).starts_with("生效方案第 1 条"));
        let auto = json!({"automaticTailnet":true,"mode":"direct","rule":"IP-CIDR,100.64.0.0/10"});
        assert!(desktop_reason(&auto).starts_with("Tailscale 自动规则"));
    }

    #[test]
    fn new_rules_stay_ahead_of_the_catch_all() {
        let rule = |kind: &str, target: &str| json!({"type":kind,"payload":"","target":target});
        let mut rules = vec![rule("DOMAIN", "DIRECT"), rule("MATCH", "GLOBAL")];
        insert(&mut rules, rule("IP-CIDR", "REJECT"));
        let kinds = |rules: &[Value]| {
            rules.iter().map(|r| string(r, "type").to_owned()).collect::<Vec<_>>()
        };
        assert_eq!(kinds(&rules), ["DOMAIN", "IP-CIDR", "MATCH"]);
        // A second catch-all replaces the first instead of being ignored.
        insert(&mut rules, rule("MATCH", "DIRECT"));
        assert_eq!(kinds(&rules), ["DOMAIN", "IP-CIDR", "MATCH"]);
        assert_eq!(rules[2]["target"], "DIRECT");
        let mut empty = Vec::new();
        insert(&mut empty, rule("DOMAIN", "DIRECT"));
        assert_eq!(empty.len(), 1);
    }

    #[test]
    fn rule_set_names_come_from_the_address() {
        for (url, name) in [
            ("https://example.com/rules/OpenAI.yaml", "openai"),
            ("https://example.com/a/geo%20site.txt?x=1", "geo-20site"),
            ("https://example.com/list/", "list"),
        ] {
            assert_eq!(name_from_url(url), name);
        }
    }
}
