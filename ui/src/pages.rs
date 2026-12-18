use super::*;

fn string<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}
fn headline(s: impl Into<String>) -> Text {
    text(s.into()).text_size(px(24.))
}

pub(super) fn page(ui: Ui, tab: usize) -> View {
    if !is_desktop() {
        return mobile(ui, tab);
    }
    match tab {
        0 => view().child(dynamic(move || dashboard(ui, &ui.status.get()))),
        1 => nodes(ui),
        2 => subscription(ui),
        3 => tailnet(ui),
        _ => settings(ui),
    }
}

fn mobile(ui: Ui, tab: usize) -> View {
    let setup = || {
        button("打开 VPN 配置", true, move || {
            ui.open("lumi://vpn/setup")
        })
    };
    match tab {
        0 => card()
            .child(note("LUMI   /   系统隧道"))
            .child(dynamic(move || {
                let s = ui.status.get();
                let label = if s["supervisor"] == "lumi-android-rust" && s["coreState"] == "running" {
                    format!("隧道运行中 · {}", string(&s, "selectedNode"))
                } else { "系统 VPN".to_owned() };
                view().child(headline(label))
            }))
            .child(note(
                "首次连接请先导入订阅并授权。连接状态以系统 VPN 指示为准。",
            ))
            .child(
                row()
                    .child(button("连接", true, move || ui.open("lumi://vpn/start")))
                    .child(button("断开", false, move || ui.open("lumi://vpn/stop"))),
            )
            .child(setup()),
        3 => card()
            .child(headline("Tailscale"))
            .child(note(
                "Android 同一用户只能运行一个 VPN。打开应用不会切换出口，连接 Tailscale 会替换当前 VPN。",
            ))
            .child(button("打开 Tailscale", true, move || ui.open("lumi://vpn/tailscale")))
            .child(button("获取官方客户端", false, move || {
                ui.open("https://tailscale.com/download")
            })),
        _ => card()
            .child(headline(TABS[tab]))
            .child(note(match tab {
                1 => "在系统配置中选择要连接的节点。",
                2 => "在系统配置中导入订阅或节点。",
                _ => "移动端由系统 VPN 管理，桌面代理的回退设置不适用于此设备。",
            }))
            .child(setup()),
    }
}

fn dashboard(ui: Ui, v: &Value) -> View {
    let state = string(v, "coreState");
    let running = state == "running";
    let name = string(v, "selectedNode");
    let mut hero = card()
        .bg(tint)
        .p_6()
        .child(note("RILL   /   本地代理"))
        .child(
            text(match state {
                "running" => "●  已连接",
                "stopped" => "○  未连接",
                "error" => "连接异常",
                "restarting" => "正在重启",
                _ if v.is_null() => "读取状态…",
                _ => "服务不可用",
            })
            .text_size(px(30.))
            .text_color(ink),
        )
        .child(text(
            if name.is_empty() {
                "尚未选择节点"
            } else {
                name
            }
            .to_string(),
        ));
    for key in ["readError", "lastError"] {
        if !string(v, key).is_empty() {
            hero = hero.child(note(string(v, key)));
        }
    }
    if matches!(state, "running" | "stopped" | "error") {
        hero = hero.child(button(
            if running { "断开" } else { "连接" },
            true,
            move || {
                ui.request(
                    if running {
                        "/api/v1/core/stop"
                    } else {
                        "/api/v1/core/start"
                    },
                    json!({}),
                    move |status| ui.status.set(status),
                );
            },
        ));
    }
    let s = &v["settings"];
    view().gap_3().child(hero).child(
        card()
            .child(text("连接方式"))
            .child(note(format!(
                "全局 Mixed  ·  {}\n仅为使用此代理的应用转发流量。",
                s["mixedPort"]
                    .as_u64()
                    .map(|p| format!("127.0.0.1:{p}"))
                    .unwrap_or_else(|| "—".into())
            )))
            .child(
                row()
                    .child(button("导入订阅", true, move || ui.navigate(2)))
                    .child(button("切换节点", false, move || ui.navigate(1))),
            ),
    )
}

fn subscription(ui: Ui) -> View {
    card()
        .child(headline("添加订阅"))
        .child(note("粘贴订阅地址或配置，预览后再选择节点连接。"))
        .child(field(ui.draft, "订阅地址或配置内容", true))
        .child(button("解析并预览", true, move || {
            let raw = ui.draft.get();
            if raw.trim().is_empty() {
                ui.message.set("请先输入订阅内容".into());
                return;
            }
            ui.request(
                "/api/v1/subscription/preview",
                json!({"input":raw.trim()}),
                move |data| {
                    if data["names"].as_array().is_none_or(Vec::is_empty)
                        || string(&data, "payload").is_empty()
                    {
                        ui.message.set("没有可用节点，请检查订阅".into());
                        return;
                    }
                    if ui.draft.get() == raw {
                        ui.draft.set(String::new());
                    }
                    ui.limit.set(30);
                    ui.query.set(String::new());
                    ui.preview.set(data);
                    if ui.tab.get() == 2 {
                        ui.navigate(1);
                    }
                },
            );
        }))
}

fn nodes(ui: Ui) -> View {
    view()
        .gap_3()
        .child(dynamic(move || {
            let current = ui.status.get();
            let name = string(&current, "selectedNode");
            card()
                .child(note("当前节点"))
                .child(text(
                    if name.is_empty() { "未选择" } else { name }.to_owned(),
                ))
                .child(button("导入订阅", false, move || ui.navigate(2)))
        }))
        .child(dynamic(move || {
            let data = ui.preview.get();
            let Some(names) = data["names"].as_array() else {
                return card().child(note(
                    "导入订阅后，在这里选择节点。预览列表仅保留在本次会话。",
                ));
            };
            let names: Vec<String> = names
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            card()
                .child(text(format!("订阅预览  ·  {} 个节点", names.len())))
                .child(field(ui.query, "搜索节点", false))
                .child(dynamic(move || {
                    let q = ui.query.get().trim().to_lowercase();
                    let mut list = view().gap_2();
                    let mut found = false;
                    let limit = ui.limit.get();
                    for (index, name) in names
                        .iter()
                        .filter(|n| n.to_lowercase().contains(&q))
                        .enumerate()
                    {
                        if index == limit {
                            return list.child(button("加载更多", false, move || {
                                ui.limit.update(|n| *n += 30)
                            }));
                        }
                        found = true;
                        let name = name.clone();
                        list = list.child(
                            view()
                                .gap_2()
                                .p_3()
                                .rounded(px(14.))
                                .bg(|| theme().background)
                                .child(text(name.clone()))
                                .child(button("选择并连接", false, move || {
                                    let preview = ui.preview.get();
                                    ui.request(
                                        "/api/v1/subscription/select",
                                        json!({"payload":preview["payload"],"name":name}),
                                        move |status| {
                                            ui.status.set(status);
                                            ui.backup.set(String::new());
                                            if ui.tab.get() == 1 {
                                                ui.navigate(0);
                                            }
                                        },
                                    );
                                })),
                        );
                    }
                    if found {
                        list
                    } else {
                        list.child(note("没有匹配的节点"))
                    }
                }))
        }))
}

fn settings(ui: Ui) -> View {
    view()
        .gap_3()
        .child(dynamic(move || {
            let status = ui.status.get();
            let s = &status["settings"];
            if !s.is_object() {
                return card().child(note("暂时无法读取回退设置"));
            }
            let auto = s["autoSwitch"] == true;
            let direct = s["directFallback"] == true;
            let policy = match (auto, direct) {
                (false, false) => "严格模式",
                (true, false) => "仅备用节点",
                (false, true) => "允许直连",
                (true, true) => "备用后允许直连",
            };
            let mut body = card()
                .child(note("失败时的处理方式"))
                .child(headline(policy))
                .child(note(
                    "严格模式下，节点不可用时停止转发，不切换节点，也不绕过代理。",
                ))
                .child(button("恢复严格模式", !auto && !direct, move || {
                    save(
                        ui,
                        json!({"autoSwitch":false,"directFallback":false,"backupNode":""}),
                    )
                }));
            if auto {
                body = body
                    .child(note(format!("备用节点 · {}", string(s, "backupNode"))))
                    .child(button("关闭自动切换", false, move || {
                        save(ui, json!({"autoSwitch":false}))
                    }));
            }
            body.child(note("允许直连会暴露真实 IP，且可能绕过代理。"))
                .child(button(
                    if direct {
                        "禁止直连回退"
                    } else {
                        "允许失败时直连"
                    },
                    false,
                    move || save(ui, json!({"directFallback":!direct})),
                ))
        }))
        .child(
            card()
                .child(text("备用节点"))
                .child(note("填写当前订阅中的另一个节点名称，保存后启用自动切换。"))
                .child(field(ui.backup, "备用节点完整名称", false))
                .child(button("启用备用节点", false, move || {
                    let name = ui.backup.get();
                    if name.trim().is_empty()
                        || name.trim() == string(&ui.status.get(), "selectedNode")
                    {
                        ui.message.set("请填写与当前节点不同的备用节点".into());
                        return;
                    }
                    save(ui, json!({"autoSwitch":true,"backupNode":name.trim()}));
                })),
        )
}

fn save(ui: Ui, body: Value) {
    ui.request("/api/v1/settings", body, move |settings| {
        ui.status.update(|v| v["settings"] = settings);
        ui.message.set("路由设置已更新".into());
    });
}

fn tailnet(ui: Ui) -> View {
    view()
        .gap_3()
        .child(card()
            .child(headline("Exit Node 分流"))
            .child(note("独立于设备联动。仅限已配置出口的本机 Tailscale 用户态 SOCKS5，不是系统全局 VPN。Lumi 无法核验该服务的实际公网出口。"))
            .child(dynamic(move || {
                let state = ui.status.get();
                let route = &state["settings"]["exitRoute"];
                if state.get("settings").is_none(){return view().child(note("等待核心状态"));}
                if route.is_null(){return view().child(note("未启用 · 流量沿用节点策略"));}
                let port = route["port"].to_string();
                let names = route["rules"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
                view().gap_2().child(note(format!("已配置 · 127.0.0.1:{port} · {names}")))
                    .child(row().child(button("编辑",false,move ||{ui.exit_port.set(port.clone());ui.exit_rules.set(names.clone());}))
                    .child(button("关闭分流",false,move ||save(ui,json!({"exitRoute":null})))))
            }))
            .child(field(ui.exit_port,"本机 SOCKS5 端口，例如 1055",false))
            .child(field(ui.exit_rules,"域名后缀、IP 或 CIDR，用逗号或换行分隔",true))
            .child(note("命中的 TCP 只走指定入口，失败即断开；未命中走原策略。启用后拒绝所有 UDP，应用时重启转发。"))
            .child(button("应用 TCP 分流",true,move || {
                let Ok(port)=ui.exit_port.get().trim().parse::<u16>() else {ui.message.set("请填写本机端口".into());return;};
                let raw=ui.exit_rules.get();
                let rules:Vec<_>=raw.split([',','，','\n']).map(str::trim).filter(|s| !s.is_empty()).collect();
                if port<1024 || rules.is_empty(){ui.message.set("请填写 1024–65535 端口和至少一条规则".into());return;}
                save(ui,json!({"exitRoute":{"port":port,"rules":rules}}));
            })))
        .child(dynamic(move || {
            let t = ui.tail.get();
            if t.is_null() {
                return card().child(note("读取系统客户端…"));
            }
            if let Some(e) = t["readError"].as_str() {
                return card().child(note(e));
            }
            let enabled = t["enabled"] == true;
            let available = t["available"] == true;
            let title = match string(&t, "backendState") {
                _ if !enabled => "查看你的设备",
                _ if !available => "客户端不可用",
                "Running" => t["networkName"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("已连接 Tailnet"),
                "NeedsLogin" => "请登录 Tailscale",
                "NeedsMachineAuth" => "等待管理员批准",
                _ => "请在客户端连接网络",
            };
            let mut actions = row().child(button(
                if enabled {
                    "关闭联动"
                } else {
                    "开启联动"
                },
                !enabled,
                move || {
                    ui.request(
                        "/api/v1/tailscale/config",
                        json!({"enabled":!enabled}),
                        move |v| ui.tail.set(v),
                    );
                },
            ));
            if enabled {
                actions = actions.child(button("打开 Tailscale", true, move || {
                    ui.request("/api/v1/tailscale/login", json!({}), move |v| {
                        if v["opened"] != true {
                            ui.message.set("请手动打开系统 Tailscale 客户端".into())
                        }
                    });
                }));
            }
            if !available || !enabled {
                actions = actions.child(button("下载客户端", false, move || {
                    ui.open("https://tailscale.com/download")
                }));
            }
            card()
                .child(note("TAILSCALE   /   系统客户端"))
                .child(headline(title))
                .child(note(
                    "由官方客户端管理登录、连接和出口。关闭联动不会断开系统 VPN。",
                ))
                .child(actions)
        }))
        .child(field(ui.devices, "搜索设备、系统或地址", false))
        .child(dynamic(move || {
            let t = ui.tail.get();
            let mut list = view().gap_3();
            if t["enabled"] != true || t["backendState"] != "Running" {
                return list;
            }
            let q = ui.devices.get().trim().to_lowercase();
            let mut count = 0;
            let local = t.get("self").filter(|p| p.is_object());
            for p in local
                .into_iter()
                .chain(t["peers"].as_array().into_iter().flatten().filter(|p| {
                    p["self"] != true && (string(p, "ip").is_empty() || p["ip"] != t["self"]["ip"])
                }))
            {
                if !["name", "fqdn", "ip", "ipv6", "os"]
                    .iter()
                    .any(|key| string(p, key).to_lowercase().contains(&q))
                {
                    continue;
                }
                count += 1;
                let own = local.is_some_and(|s| std::ptr::eq(s, p));
                let online = p["online"] == true;
                let ip = string(p, "ip");
                let address = if ip.is_empty() { string(p, "ipv6") } else { ip }.to_owned();
                let name = ["name", "fqdn", "ip", "ipv6"]
                    .iter()
                    .map(|k| string(p, k))
                    .find(|s| !s.is_empty())
                    .unwrap_or("未命名");
                let mut device = card()
                    .child(text(format!("{name}{}", if own { " · 本机" } else { "" })))
                    .child(note(format!(
                        "{}  ·  {address}",
                        if online { "在线" } else { "离线" }
                    )));
                let mut actions = row();
                if !address.is_empty() {
                    actions = actions.child(button("复制地址", false, move || {
                        ui.copy(address.clone())
                    }));
                }
                if !own && online && (!ip.is_empty() || !string(p, "ipv6").is_empty()) {
                    let target = if ip.is_empty() { string(p, "ipv6") } else { ip }.to_owned();
                    actions = actions.child(button("测试连接", false, move || {
                        let ip = target.clone();
                        ui.request(
                            "/api/v1/tailscale/ping",
                            json!({"target":ip,"ip":ip}),
                            move |v| {
                                ui.message.set(match v["latencyMs"].as_f64() {
                                    Some(ms) => {
                                        format!("{ip}  ·  {ms:.1} ms  ·  {}", string(&v, "path"))
                                    }
                                    None => format!("{ip} 测试失败"),
                                });
                            },
                        );
                    }));
                }
                device = device.child(actions);
                list = list.child(device);
            }
            if count == 0 {
                list.child(note("未找到设备"))
            } else {
                list
            }
        }))
}
