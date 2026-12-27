//! Embedded Tailscale page.
use super::*;

pub(super) fn valid_tail_link(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !host.is_empty()
        && !host.contains('@')
        && !rest.contains('\\')
        && nsh_core::open_url::check_url(url).is_ok()
}

pub(super) fn request_tail_login(ui: Ui, was_running: bool) {
    ui.request_notice(
        "/api/v1/tailscale/login",
        json!({}),
        "正在获取 Tailscale 登录链接…",
        move |v| {
            let error = string(&v, "error");
            if !error.is_empty() {
                ui.fail(format!("登录失败 · {error}"));
                return;
            }
            let auth = string(&v, "authUrl").to_owned();
            let logged_in = v["loggedIn"] == true || v["backendState"] == "Running";
            if v.is_object() {
                ui.tail.set(v);
            }
            if !auth.is_empty() && !logged_in {
                // Only this explicit user request may launch a browser, never a status refresh.
                if cfg!(windows) && valid_tail_link(&auth) {
                    ui.open_link(auth);
                } else if cfg!(windows) {
                    ui.fail("登录链接无效，请重试");
                } else {
                    ui.message
                        .set("已获取 Tailscale 登录链接，请打开浏览器完成授权".into());
                }
            } else if logged_in {
                ui.message.set(
                    if was_running {
                        "Tailscale 已在线"
                    } else {
                        "Tailscale 已登录"
                    }
                    .into(),
                );
            } else {
                ui.fail("暂未获取登录链接，请检查网络后刷新或重试");
            }
        },
    );
}

pub(super) fn tailnet(ui: Ui) -> View {
    let search = signal(false);
    let measurements = signal(json!({}));
    view().child(dynamic(move || {
        let msg = ui.tail.with(|t| string(t,"directWarning").to_owned());
        if msg.is_empty() { view() } else { warning_box(msg) }
    }))
        .gap_4()
        .child(dynamic(move || {
            let t = ui.tail.get();
            if t.is_null() || t["readError"].is_string() {
                let info = match t["readError"].as_str() {
                    Some(error) => warning_box(error.to_owned()),
                    None => unavailable(ui, "暂时无法获取 Tailscale 状态"),
                };
                return split_cards(
                    card().child(plain_header("Tailscale", "内置",
                        Some(button("刷新设备", false, move || ui.refresh())))).child(info),
                    card().child(plain_header("出口与路由", "", None)).child(note("暂无路由信息")),
                );
            }
            let enabled = t["enabled"] == true;
            let available = t["available"] == true;
            let backend_state = string(&t, "backendState").to_owned();
            let running = backend_state == "Running";
            let auth_url = string(&t, "authUrl");
            let invalid_link = cfg!(windows) && !auth_url.is_empty() && !valid_tail_link(auth_url);
            let auth_url = if invalid_link { "" } else { auth_url }.to_owned();
            let hostname = string(&t, "hostname").to_owned();
            let dns_name = string(&t, "dnsName").to_owned();
            let magic_suffix = string(&t, "magicDnsSuffix").to_owned();
            let socks = string(&t, "socksAddr").to_owned();
            let exit_node = string(&t, "exitNode").to_owned();
            let exit_label = t["peers"]
                .as_array()
                .and_then(|peers| peers.iter().find(|p| p["exitNode"] == true))
                .map(|p| {
                    let name = string(p, "name");
                    let ip = string(p, "ip");
                    if ip.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{name} · {ip}")
                    }
                })
                .filter(|label| !label.is_empty())
                .unwrap_or_else(|| {
                    if exit_node.is_empty() {
                        "未设置".to_owned()
                    } else {
                        exit_node.clone()
                    }
                });
            let accept_routes = t["acceptRoutes"] == true;
            let ips = t["tailscaleIPs"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let advertised = t["advertisedSubnets"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let title = if !enabled {
                "访问你的 Tailscale 设备".to_owned()
            } else if !available {
                "Tailscale 不可用".to_owned()
            } else if running {
                if !dns_name.is_empty() {
                    dns_name.clone()
                } else if !hostname.is_empty() {
                    hostname.clone()
                } else if !magic_suffix.is_empty() {
                    format!("已连接 {magic_suffix}")
                } else {
                    "已连接 Tailscale".to_owned()
                }
            } else if !auth_url.is_empty() {
                "完成 Tailscale 登录授权".to_owned()
            } else {
                match backend_state.as_str() {
                    "NeedsLogin" => "等待 Tailscale 登录".to_owned(),
                    "NeedsMachineAuth" => "等待管理员批准".to_owned(),
                    "Starting" => "正在启动 Tailscale…".to_owned(),
                    _ => "Tailscale 已停止".to_owned(),
                }
            };
            let state_label = if !enabled {
                "已关闭"
            } else if !available {
                "不可用"
            } else if !auth_url.is_empty() && !running {
                "待登录"
            } else {
                match backend_state.as_str() {
                    "Running" => "运行中",
                    "NeedsLogin" => "待登录",
                    "NeedsMachineAuth" => "待批准",
                    "Starting" => "启动中",
                    _ => "已停止",
                }
            };
            let tone = match state_label {
                "运行中" => Tone::Green,
                "待登录" | "待批准" | "启动中" => Tone::Amber,
                "不可用" => Tone::Red,
                _ => Tone::Slate,
            };
            let switch = toggle(enabled, "启用 Tailscale", move || {
                    ui.request(
                        "/api/v1/tailscale/config",
                        json!({"enabled": !enabled}),
                        move |v| {
                            let error = string(&v, "error").to_owned();
                            ui.tail.set(v);
                            if error.is_empty() {
                                ui.message.set(
                                    if enabled {
                                        "已关闭 Tailscale".into()
                                    } else {
                                        "已开启 Tailscale".into()
                                    },
                                );
                            } else {
                                ui.fail(format!("操作失败 · {error}"));
                            }
                        },
                    );
                });
            let mut actions = row();
            if enabled && available && !running && !auth_url.is_empty() {
                let link = auth_url.clone();
                let copy_link = auth_url.clone();
                actions = actions
                    .child(button("打开浏览器登录 Tailscale", true, move || {
                        ui.open_link(link.clone())
                    }))
                    .child(button("复制登录链接", false, move || {
                        ui.copy_text("登录链接", copy_link.clone())
                    }));
            } else if enabled && available {
                actions = actions.child(button(
                    if running { "重新登录" } else { "登录 Tailscale" },
                    !running,
                    move || request_tail_login(ui, running),
                ));
            }
            let live_status = ui.status.get();
            let tailscale_only = live_status.tailscale_only;
            if !tailscale_only {
                actions = actions.child(button("只用 Tailscale", false, move || {
                    ui.request(
                        "/api/v1/profiles/tailscale",
                        json!({"activate": true}),
                        move |_| {
                            ui.message.set("已切到仅 Tailscale 模式".into());
                        },
                    );
                }));
            }
            if enabled && available && matches!(backend_state.as_str(), "Running" | "NeedsMachineAuth") {
                actions = actions.child(confirm_button(ui, "ts-logout".into(), "退出登录", "确认退出登录", move || {
                    ui.request("/api/v1/tailscale/logout", json!({}), move |v| {
                        if v["status"].is_object() {
                            ui.tail.set(v["status"].clone());
                        }
                        ui.message.set("已退出 Tailscale 登录".into());
                    });
                }));
            }
            let mut c = card()
                .child(plain_header(if enabled && available && running { "已连接 Tailscale" } else { "Tailscale" },
                    "不用另装客户端",
                    Some(row()
                        .child(badge(state_label, tone, false))
                        .child(switch)),
                ))
                .child(headline(title));
            if enabled {
                let mut facts = row();
                if !ips.is_empty() {
                    facts = facts.child(badge(ips, Tone::Sky, false));
                }
                if !socks.is_empty() {
                    facts = facts.child(badge(format!("SOCKS5 {socks}"), Tone::Slate, false));
                }
                if !magic_suffix.is_empty() {
                    facts = facts.child(badge(format!("MagicDNS · {magic_suffix}"), Tone::Violet, false));
                }
                c = c.child(facts);
            }
            if !enabled && let Some(error) = t["error"].as_str() {
                c = c.child(warning_box(error.to_owned()));
            } else if enabled && !running && invalid_link {
                c = c.child(warning_box("登录链接无效，请重新登录。"));
            } else if enabled && !available {
                let msg = t["error"]
                    .as_str()
                    .or_else(|| t["message"].as_str())
                    .unwrap_or("未找到内置的 Tailscale 组件");
                c = c.child(warning_box(msg.to_owned()));
            } else if !enabled && !available {
                c = c.child(warning_box(
                    "未找到内置的 Tailscale 组件，请重新安装 Lumi 或设置 LUMI_TAILSCALE_BIN。",
                ));
            } else if enabled && !running && !auth_url.is_empty() {
                c = c.child(warning_box(
                    "浏览器尚未完成 Tailscale 登录授权。点击「打开浏览器登录 Tailscale」，或复制登录链接后在其他浏览器中打开。",
                ));
            } else if enabled && backend_state == "NeedsLogin" {
                c = c.child(warning_box(
                    "需要完成 Tailscale 登录授权；点击「登录 Tailscale」获取登录链接。",
                ));
            } else if enabled && backend_state == "NeedsMachineAuth" {
                c = c.child(warning_box(
                    "已登录，等待管理员批准此设备。",
                ));
            } else if enabled && !running {
                let msg = t["error"]
                    .as_str()
                    .or_else(|| t["message"].as_str())
                    .unwrap_or("Tailscale 未运行");
                c = c.child(warning_box(msg.to_owned()));
            }
            let mut c = c.child(actions);
            if tailscale_only {
                let exit_ready = ui.status.get().tailscale_exit_node;
                c = c.child(note(if exit_ready {
                    "正在使用「仅 Tailscale」：普通流量经出口节点或直连，不使用代理节点。想换回代理，到「订阅」页选择其他订阅。"
                } else {
                    "正在使用「仅 Tailscale」：只有访问 Tailscale 设备时走 Tailscale，其余直连。在下方设备列表设置出口节点后，普通流量也能经它上网。想换回代理，到「订阅」页选择其他订阅。"
                }));
            }
            if !enabled {
                return split_cards(c, card().child(plain_header("出口与路由", "", None))
                    .child(note("开启 Tailscale 后可配置出口节点和子网路由。")));
            }
            let mut controls = row();
            if !exit_node.is_empty() || exit_label != "未设置" {
                controls = controls.child(button("清除出口节点", false, move || {
                    update_tail_route(ui, json!({"exitNode": ""}));
                }));
            }
            let routes = card()
                .child(plain_header("出口与路由", "", Some(controls)))
                .child(detail_row("当前出口节点", exit_label))
                .child(row().justify_between()
                    .child(note("接收子网路由"))
                    .child(toggle(accept_routes, "接收子网路由", move || {
                        update_tail_route(ui, json!({"acceptRoutes": !accept_routes}));
                    })))
                .child(detail_row("通告子网", if advertised.is_empty() { "—".into() } else { advertised }))
                .child(note("访问 Tailscale 设备（100.64.0.0/10 和 *.ts.net）时会自动走 Tailscale，不用另外设置。"));
            split_cards(c, routes)
        }))
        .child(card()
        .child(dynamic(move || {
            if search.get() && ui.tail.get()["backendState"] == "Running" {
                view().child(field(ui.devices, "搜索设备、系统或地址", false))
            } else {
                view()
            }
        }))
        .child(dynamic(move || {
            let t = ui.tail.get();
            let narrow = window().width < px(900.);
            let mut list = view().gap_2();
            if t.is_null() || t["readError"].is_string() {
                return list.child(plain_header("设备", "", None)).child(note("暂无设备数据"));
            }
            let auth_pending = t["enabled"] == true
                && !string(&t, "authUrl").is_empty()
                && t["backendState"] != "Running";
            if t["enabled"] != true || t["backendState"] != "Running" {
                return list.child(plain_header("设备", "", None)).child(dashed_note(
                    if auth_pending || (t["enabled"] == true && t["backendState"] == "NeedsLogin") {
                        "完成登录授权后可查看设备。"
                    } else {
                        "开启 Tailscale 并完成登录后，可在此搜索、复制地址与测试设备。"
                    },
                ));
            }
            let q = if search.get() { ui.devices.get().trim().to_lowercase() } else { String::new() };
            let measured = measurements.get();
            let mut count = 0;
            let local = t.get("self").filter(|p| p.is_object());
            let mut peers: Vec<_> = local.into_iter()
                .chain(t["peers"].as_array().into_iter().flatten().filter(|p| {
                    p["self"] != true && (string(p, "ip").is_empty() || p["ip"] != t["self"]["ip"])
                })).collect();
            peers.sort_by_key(|p| (p["self"] != true, p["online"] != true, p["exitNode"] != true));
            let online_count = peers.iter().filter(|p| p["online"] == true).count();
            list = list.child(plain_header("设备",
                format!("{online_count} 台在线 · 共 {} 台", peers.len()), Some(row().child(disclosure(search, "搜索")).child(button("刷新", false, move || ui.refresh())))));
            if !narrow {
                list = list.child(table_line()
                    .child(table_cell("设备名 / 角色", ""))
                    .child(table_cell("Tailscale IP / 系统", ""))
                    .child(view().w(px(96.)).child(note("连接方式")))
                    .child(view().w(px(210.)).child(note("出口节点 / 操作"))));
            }
            for p in peers {
                if !["name", "fqdn", "ip", "ipv6", "os"]
                    .iter()
                    .any(|key| string(p, key).to_lowercase().contains(&q))
                {
                    continue;
                }
                count += 1;
                let own = local.is_some_and(|s| std::ptr::eq(s, p));
                let online = p["online"] == true;
                let ip = string(p, "ip").to_owned();
                let ipv6 = string(p, "ipv6").to_owned();
                let exit_ip = if ip.is_empty() { ipv6.clone() } else { ip.clone() };
                let address = if ip.is_empty() {
                    ipv6.clone()
                } else {
                    ip.clone()
                };
                let name = ["name", "fqdn", "ip", "ipv6"]
                    .iter()
                    .map(|k| string(p, k))
                    .find(|s| !s.is_empty())
                    .unwrap_or("未命名")
                    .to_owned();
                let selected = p["exitNode"] == true;
                let mut role = if own {
                    format!("本机 · {}", string(p, "fqdn"))
                } else if selected {
                    "当前出口".to_owned()
                } else if p["exitNodeOption"] == true {
                    "可作出口节点".to_owned()
                } else {
                    string(p, "fqdn").to_owned()
                };
                for subnet in p["subnets"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                    role.push_str(&format!(" · {subnet}"));
                }
                let path = if own { "本机" } else if !online { "离线" }
                    else if !string(p, "curAddr").is_empty() { "直连" }
                    else if p["active"] == true && !string(p, "relay").is_empty() { "DERP" }
                    else { "在线" };
                let mut connection = view().w(px(96.)).gap_1()
                    .child(badge(path, if online { Tone::Green } else { Tone::Slate }, false));
                if online && !own {
                    if let Some(last) = measured[address.as_str()].as_str() {
                        connection = connection.child(note(last.to_owned()));
                    }
                }
                let device = table_line()
                    .bg(move || if selected { tone_bg(Tone::Sky).opacity(0.10) } else { token_color("surface") })
                    .child(table_cell(&name, &role))
                    .child(table_cell(&address, string(p, "os")))
                    .child(connection);
                let mut actions = row();
                if !address.is_empty() {
                    let address = address.clone();
                    actions = actions.child(button("复制", false, move || {
                        ui.copy(address.clone())
                    }));
                }
                if !own && online && (!ip.is_empty() || !ipv6.is_empty()) {
                    let target = if ip.is_empty() { ipv6 } else { ip };
                    let label_ip = target.clone();
                    actions = actions.child(button("测试", false, move || {
                        let ip = target.clone();
                        let label = label_ip.clone();
                        ui.request(
                            "/api/v1/tailscale/ping",
                            json!({"target": ip, "ip": ip}),
                            move |v| {
                                let latency = v["latencyMs"].as_f64().filter(|_| v["ok"] != false);
                                if let Some(mut values) = measurements.try_get() {
                                    values[label.as_str()] = match latency {
                                        Some(ms) => json!(format!("上次 {ms:.1} ms")),
                                        None => json!("测试失败"),
                                    };
                                    measurements.try_set(values);
                                }
                                ui.message.set(match latency {
                                    Some(ms) => {
                                        let path = string(&v, "path");
                                        if path.is_empty() {
                                            format!("{label} · {ms:.1} ms")
                                        } else {
                                            format!("{label} · {ms:.1} ms · {path}")
                                        }
                                    }
                                    None => format!("{label} 测试失败"),
                                });
                            },
                        );
                    }));
                }
                if !own && (selected || (online && p["exitNodeOption"] == true && !exit_ip.is_empty())) {
                    actions = actions.child(button(if selected { "取消出口" } else { "设为出口" }, selected, move || {
                        let value = if selected { "" } else { exit_ip.as_str() };
                        update_tail_route(ui, json!({"exitNode": value}));
                    }));
                }
                list = if narrow {
                    list.child(device).child(actions)
                } else {
                    list.child(device.child(actions.w(px(210.))))
                };
            }
            if count == 0 {
                list.child(dashed_note("未找到设备"))
            } else {
                list
            }
        })))
}

pub(super) fn update_tail_route(ui: Ui, change: Value) {
    ui.request("/api/v1/tailscale/config", change, move |v| {
        let error = string(&v, "error");
        if error.is_empty() {
            ui.tail.set(v);
            ui.message.set("已更新出口与路由".into());
        } else {
            ui.fail(format!("更新失败 · {error}"));
        }
    });
}
