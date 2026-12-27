use super::*;

pub(crate) fn valid_profile_id(id: &str) -> bool {
    !matches!(id, "" | "." | "..")
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

fn target<'a>(profiles: &'a Profiles, id: &str) -> Option<&'a Profile> {
    if !valid_profile_id(id) {
        return None;
    }
    let mut matches = profiles.profiles.as_ref()?
        .iter()
        .filter(|p| p.id.as_str() == id);
    let p = matches.next()?;
    matches.next().is_none().then_some(p)
}

fn can_delete(profiles: &Profiles, status: &Core, id: &str, name: &str, active: bool) -> bool {
    let Some(p) = target(profiles, id) else {
        return false;
    };
    let cached = profiles.active_profile_id.as_deref();
    let live = status.active_profile_id.as_deref();
    if cached.zip(live).is_some_and(|(a, b)| a != b) {
        return false;
    }
    let Some(current) = live.or(cached) else {
        return false;
    };
    p.name.as_str() == name && (current == id) == active
}

fn injection_status(p: &Profile, status: &Core) -> &'static str {
    if status.active_profile_id.as_deref() != Some(&p.id) {
        "非当前配置"
    } else if !status.running() {
        "内核未运行"
    } else if status.tailscale_state != "Running" {
        "内置 tsnet 未运行"
    } else if status.tailscale_exit_node {
        "出口节点优先 · 保留分流"
    } else if injection_choice(p) == Some(false) {
        "不注入 · 使用普通规则"
    } else {
        "已启用 tsnet 分流"
    }
}

pub(super) fn profile_layer(ui: Ui) -> View {
    let Some(layer) = ui.profile_layer.get() else {
        return view();
    };
    let epoch = ui.profile_epoch.get_untracked();
    let close = move || {
        if epoch == ui.profile_epoch.get_untracked() {
            ui.close_profile_layer();
        }
    };
    let cancel = || row().child(button("取消", false, close));
    match layer {
        ProfileLayer::Delete { id, name, active } => {
            let label = if name.is_empty() {
                "未命名配置"
            } else {
                &name
            };
            let content = view()
                .child(text(format!("确定要删除「{label}」吗？")))
                .child(note(format!("配置 ID：{id}")))
                .child(warning_box(if active {
                    "这是当前配置，删除会断开核心并清空活动配置。"
                } else {
                    "该配置及其本地内容将被移除。"
                }));
            let actions = cancel().child(
                button("确认删除", true, move || {
                    if ui.busy.get_untracked() || epoch != ui.profile_epoch.get_untracked() {
                        return;
                    }
                    if !can_delete(
                        &ui.profiles.get_untracked(),
                        &ui.status.get_untracked(),
                        &id,
                        &name,
                        active,
                    ) {
                        close();
                        ui.fail("配置已变化，请重新选择并确认");
                        return;
                    }
                    close();
                    ui.delete(format!("/api/v1/profiles/{id}"), move |_| {
                        ui.message.set("已删除配置".into())
                    });
                })
                .bg(|| token_color("bad")),
            );
            dialog_layer(
                "删除订阅",
                "此操作无法撤销",
                false,
                380.,
                260.,
                content,
                actions,
                close,
            )
        }
        ProfileLayer::Preview(id) => {
            let profiles = ui.profiles.get();
            let Some(p) = target(&profiles, &id) else {
                return dialog_layer(
                    "配置预览",
                    "只读",
                    true,
                    420.,
                    0.,
                    dashed_note("配置已不可用"),
                    row().child(button("关闭", true, close)),
                    close,
                );
            };
            // Only copy allowlisted metadata, never the raw document or source URL.
            let format = match p.format.as_str() {
                "Clash" => "Clash YAML",
                "sing-box" => "sing-box JSON",
                _ => "未提供",
            };
            let count = p.nodes.unwrap_or_default();
            let inject = injection_label(p);
            let preview = "100.64.0.0/10、fd7a:115c:a1e0::/48、*.ts.net 和已接受的子网 → 内置 tsnet（SOCKS5）";
            let status = ui.status.get();
            let effective = injection_status(p, &status);
            let summary = format!("配置格式：{format}\n节点数量：{count}\nTailscale 路由注入：{inject}\n当前状态：{effective}");
            let mut content = view()
                .child(detail_row("配置格式", format))
                .child(detail_row("可用节点", count.to_string()))
                .child(detail_row("Tailscale 路由注入", inject))
                .child(detail_row("当前状态", effective))
                .child(note(format!("注入片段预览（生效时）：{preview}")))
                .child(headline("解析出的节点").text_size(px(13.)));
            let nodes = ui.profile_detail.get();
            let mut summary = format!("{summary}\n源配置：{}", source_counts(p));
            content = content.child(note(source_counts(p)));
            if string(&nodes, "id") == id
                && nodes["nodes"].as_array().is_some_and(|a| !a.is_empty())
            {
                let delays = if profiles.active_profile_id.as_deref() == Some(&id) { ui.node_delays.get() } else { Value::Null };
                let safe = string(&nodes, "config");
                summary.push('\n');
                summary.push_str(safe);
                content = content.child(note("脱敏配置 · 仅保留协议及传输标志，最多 100 个节点"))
                    .child(note(safe)).child(headline("节点名称 · 前 30 个").text_size(px(13.)));
                for node in nodes["nodes"].as_array().into_iter().flatten().take(30) {
                    let name = string(node, "name");
                    let mut line = row()
                        .child(view().flex_1().min_w(px(0.)).child(note(name).truncate()))
                        .child(protocol_badge(string(node, "protocol")));
                    if let Some(delay) = node_delay_badge(&delays, name) {
                        line = line.child(delay);
                    }
                    content = content.child(line);
                }
            } else {
                content = content.child(dashed_note("此配置暂无可用的节点明细缓存"));
            }
            content = content.child(note(
                "只读脱敏预览，不含订阅链接或凭据。源策略和规则仅统计，不导入内核。",
            ));
            let actions = row()
                .child(button("复制摘要", false, move || {
                    let value = summary.clone();
                    ui.owner.run(|| {
                        spawn(async move {
                            let success =
                                !matches!(set_clipboard_text(value).await, ClipboardWrite::Failed);
                            ui.report(if success {
                                Ok("已复制配置摘要")
                            } else {
                                Err("无法访问剪贴板")
                            });
                        })
                    });
                }))
                .child(button("关闭", true, close));
            dialog_layer(
                p.name.as_str(),
                format!("只读配置预览 · {format} · {count} 个节点"),
                true,
                420.,
                0.,
                content,
                actions,
                close,
            )
        }
        ProfileLayer::Paste | ProfileLayer::Edit(_) => {
            let paste = matches!(layer, ProfileLayer::Paste);
            let remote = match &layer {
                ProfileLayer::Edit(id) => target(&ui.profiles.get_untracked(), id).is_some_and(|p| p.has_url),
                _ => false,
            };
            let (title, sub, hint, submit) = if paste {
                (
                    "粘贴配置内容",
                    "支持 Clash YAML、sing-box JSON 或节点 URI 列表",
                    "导入所有支持的节点，之后可随时切换。",
                    "导入全部",
                )
            } else if remote {
                (
                    "编辑订阅",
                    "修改名称、订阅地址与更新周期",
                    "留空保留原地址。保存不会立即下载；开启后已到期的订阅将自动更新。",
                    "保存修改",
                )
            } else {
                (
                    "编辑本地配置",
                    "修改名称或配置原文",
                    "保存会重新校验节点；当前配置内容变化时内核会自动重载。",
                    "保存修改",
                )
            };
            let source_id = match &layer { ProfileLayer::Edit(id) => id.clone(), _ => String::new() };
            let link_action = move |copy: bool| {
                let id = source_id.clone();
                if !ui.profile_url.get_untracked().is_empty() {
                    if copy { ui.copy_text("订阅链接", ui.profile_url.get_untracked()); }
                    else { ui.profile_reveal.update(|v| *v = !*v); }
                    return;
                }
                if !copy && ui.profile_link.get_untracked().is_some() {
                    ui.profile_link.set(None); return;
                }
                ui.request(format!("/api/v1/profiles/{id}/link"), json!({"reveal":true}), move |v| {
                    if ui.profile_epoch.get_untracked() != epoch { return; }
                    let url = string(&v,"url").to_owned();
                    if copy { ui.copy_text("订阅链接",url); } else { ui.profile_link.set(Some((id,url))); }
                });
            };
            let copy_action = link_action.clone();
            let content = view()
                .child(note("配置名称"))
                .child(field(
                    ui.edit_profile_name,
                    if paste {
                        "可选，默认使用所选节点名"
                    } else {
                        "配置名称"
                    },
                    false,
                ))
                .child(field(ui.profile_description,"描述（选填）",false))
                .child(if remote {
                    view().gap_2()
                        .child(row().child(note("订阅链接"))
                            .child(view().flex_1().min_w(px(0.)).child(dynamic(move || note(ui.profile_link.get().map_or_else(|| "***".to_owned(), |(_,url)| url)))))
                            .child(icon_button(Icon::Eye,"显示或隐藏链接", move || link_action(false)))
                            .child(icon_button(Icon::Copy,"复制订阅链接", move || copy_action(true))))
                        .child(field(ui.profile_url, "替换为新链接（留空不变）", false).masked(move || !ui.profile_reveal.get()))
                        .child(dynamic(move || {
                            let local = ui.profile_detach.get();
                            button(if local { "将转为本地配置 · 撤销" } else { "移除订阅链接，保留本地节点" }, local, move || {
                                ui.profile_detach.set(!local);
                            })
                        }))
                        .child(timing_fields(ui))
                        .child(note("User-Agent"))
                        .child(field(ui.profile_agent, "留空恢复默认", false))
                } else {
                    view().child(note("配置正文"))
                        .child(field(ui.edit_profile_raw, "配置原文", true).h(px(186.)))
                })
                .child(if paste {
                    view()
                } else {
                    view().gap_2()
                        .child(note("注入 Tailscale 路由"))
                        .child(dynamic(move || {
                            let choice = ui.profile_injection.get();
                            let mut controls = row();
                            for (value, label) in [(None, "跟随全局"), (Some(true), "开启"), (Some(false), "关闭")] {
                                controls = controls.child(button(label, choice == value, move || {
                                    ui.profile_injection.set(value);
                                }));
                            }
                            controls
                        }))
                        .child(note("全局启用时，将 100.64.0.0/10 与 *.ts.net 等导向内置 tsnet。关闭后按普通规则处理；已选出口节点优先。"))
                })
                .child(note(hint))
                .child(dynamic(move || view().child(note(ui.message.get()))));
            let actions = cancel().child(button(submit, true, move || {
                if epoch != ui.profile_epoch.get_untracked() || ui.busy.get_untracked() {
                    return;
                }
                let ProfileLayer::Edit(ref id) = layer else {
                    preview_subscription(ui, true);
                    return;
                };
                if target(&ui.profiles.get_untracked(), id).is_none() {
                    close();
                    ui.fail("配置不可用");
                    return;
                }
                if remote && !ui.profile_detach.get_untracked() && timing(ui).is_none() { ui.fail("超时 1–120 秒，更新间隔 0–525600 分钟"); return; }
                let draft = move || {
                    let choice = ui.profile_injection.get();
                    let mut body = json!({"name":ui.edit_profile_name.get().trim(),"description":ui.profile_description.get()});
                    if choice != ui.loaded_injection.get_untracked() {
                        body["injectTailscale"] = json!(choice.unwrap_or(false));
                        body["injectTailscaleOverride"] = json!(choice.is_some());
                    }
                    if remote && ui.profile_detach.get() {
                        body["url"] = json!("");
                    } else if remote {
                        if let Some((seconds,minutes)) = timing(ui) {
                            body["timeoutSeconds"] = json!(seconds);
                            body["intervalMinutes"] = json!(minutes);
                        }
                        body["userAgent"] = json!(ui.profile_agent.get());
                        let url = ui.profile_url.get();
                        if !url.trim().is_empty() {
                            body["url"] = json!(url.trim());
                        }
                    } else {
                        body["rawConfig"] = json!(ui.edit_profile_raw.get());
                    }
                    body
                };
                let submitted = draft();
                if string(&submitted, "name").is_empty() || (!remote && string(&submitted, "rawConfig").trim().is_empty()) {
                    ui.fail("请填写配置名称及必要内容");
                    return;
                }
                ui.patch(
                    format!("/api/v1/profiles/{id}"),
                    submitted.clone(),
                    move |saved| {
                        if epoch == ui.profile_epoch.get_untracked() {
                            if draft() == submitted {
                                close();
                                ui.message.set("配置已保存".into());
                            } else {
                                if submitted.get("injectTailscale").is_some() {
                                    ui.loaded_injection.set(injection_choice(&pick(&saved)));
                                }
                                ui.message.set("已保存提交的版本，后续修改尚未保存".into());
                            }
                        }
                    },
                );
            }));
            dialog_layer(
                title,
                sub,
                false,
                if paste { 560. } else { 480. },
                550.,
                content,
                actions,
                close,
            )
        }
    }
}

#[cfg(test)]
fn core(status: &Value) -> Core {
    pick::<Status>(status).into()
}

#[test]
fn subscription_injection_distinguishes_legacy_and_effective_state() {
    let mut p = json!({"id":"p", "injectTailscale":false});
    let mut status = json!({"activeProfileId":"p", "coreState":"running", "tailscaleState":"Running"});
    assert_eq!(injection_choice(&pick(&p)), None);
    assert_eq!(injection_status(&pick(&p), &core(&status)), "已启用 tsnet 分流");
    p["injectTailscaleOverride"] = json!(true);
    assert_eq!(injection_choice(&pick(&p)), Some(false));
    assert_eq!(injection_status(&pick(&p), &core(&status)), "不注入 · 使用普通规则");
    status["tailscaleExitNode"] = json!(true);
    assert_eq!(injection_status(&pick(&p), &core(&status)), "出口节点优先 · 保留分流");
    p["injectTailscale"] = json!(true);
    status["tailscaleState"] = json!("Stopped");
    assert_eq!(injection_status(&pick(&p), &core(&status)), "内置 tsnet 未运行");
}

#[test]
fn subscription_counts_distinguish_missing_data_from_zero() {
    assert_eq!(source_counts(&Profile::default()), "未记录源统计");
    let p = json!({"sourceStats":{"groups":0,"ruleSets":2,"rules":5}});
    assert_eq!(source_counts(&pick(&p)), "0 个策略组 · 2 个规则集 · 5 条规则");
}

#[test]
fn deletion_requires_unique_unchanged_target() {
    let mut profiles = json!({"profiles":[{"id":"a","name":"same"},{"id":"b","name":"same"}]});
    let status = json!({"activeProfileId":"b"});
    assert!(can_delete(&pick(&profiles), &core(&status), "a", "same", false));
    assert!(!can_delete(&pick(&profiles), &Core::default(), "a", "same", false));
    profiles["activeProfileId"] = json!("a");
    assert!(!can_delete(&pick(&profiles), &core(&status), "a", "same", false));
    profiles["activeProfileId"] = json!("b");
    assert!(!can_delete(&pick(&profiles), &core(&status), "b", "same", false));
    assert!(!can_delete(&pick(&profiles), &core(&status), "a", "old", false));
    assert!(!can_delete(&pick(&profiles), &core(&status), "gone", "same", false));
    profiles["profiles"][1]["id"] = json!("a");
    assert!(!can_delete(&pick(&profiles), &core(&status), "a", "same", false));
    for id in ["", ".", "..", "a/b", "a?x"] {
        assert!(!valid_profile_id(id));
    }
}
