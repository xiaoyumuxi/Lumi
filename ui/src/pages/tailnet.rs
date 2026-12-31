//! Embedded Tailscale page.
use super::*;
use crate::widgets::{row_action, status_label};

fn peer_path(peer: &Value) -> View {
    if peer["self"] == true {
        status_label("本机", Tone::Blue)
    } else if peer["online"] != true {
        status_label("离线", Tone::Slate)
    } else if !string(peer, "curAddr").is_empty() {
        status_label("直连", Tone::Green)
    } else if peer["relayed"] == true {
        status_label("中继", Tone::Amber)
    } else {
        status_label("在线", Tone::Green)
    }
}

fn network_info(label: &'static str, value: String) -> View {
    view().flex_row().gap_2().items_start()
        .child(view().w(px(68.)).child(note(label)))
        .child(view().flex_1().min_w(px(0.)).child(text(value).text_xs()))
}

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
        let msg = ui.tail.with(|t| state::exit_warning(t).unwrap_or_default().to_owned());
        if msg.is_empty() { nothing() } else { warning_box(msg) }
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
            let exit_peer = t["peers"]
                .as_array()
                .and_then(|peers| peers.iter().find(|p| p["exitNode"] == true));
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
                .child(plain_header(if running { "本机" } else { "Tailscale" }, "",
                    Some(row()
                        .child(status_label(state_label, tone))
                        .child(switch)),
                ))
                .child(headline(title).truncate());
            if enabled {
                let mut facts = view().gap_2();
                if !ips.is_empty() {
                    facts = facts.child(network_info("本机 IP", ips));
                }
                if !socks.is_empty() {
                    facts = facts.child(network_info("SOCKS5", socks));
                }
                if !magic_suffix.is_empty() {
                    facts = facts.child(network_info("MagicDNS", magic_suffix));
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
                let exit_ready = live_status.tailscale_exit_node;
                c = c.child(note(if exit_ready {
                    "仅 Tailscale 模式下，普通流量经出口节点或直连。可在「订阅」切换模式。"
                } else {
                    "仅 Tailscale 模式下，普通流量直连。可在下方设置出口，或在「订阅」切换模式。"
                }));
            }
            if !enabled {
                return split_cards(c, card().child(plain_header("出口与路由", "", None))
                    .child(note("开启 Tailscale 后可配置出口节点和子网路由。")));
            }
            let controls = (!exit_node.is_empty() || exit_peer.is_some()).then(|| {
                button("清除出口", false, move || {
                    update_tail_route(ui, json!({"exitNode": ""}));
                })
            });
            let exit = if let Some(peer) = exit_peer {
                let ip = match string(peer, "ip") {
                    "" => string(peer, "ipv6"),
                    ip => ip,
                };
                view().flex_row().items_center().gap_2()
                    .child(table_cell(string(peer, "name"), ip))
                    .child(peer_path(peer))
            } else if exit_node.is_empty() {
                view().child(note("未设置出口，可在设备列表中选择。"))
            } else {
                view().child(note(exit_node))
            };
            let routes = card()
                .child(plain_header("出口与路由", "", controls))
                .child(exit)
                .child(row().justify_between()
                    .child(note("接收子网路由"))
                    .child(toggle(accept_routes, "接收子网路由", move || {
                        update_tail_route(ui, json!({"acceptRoutes": !accept_routes}));
                    })))
                .child(network_info("通告子网", if advertised.is_empty() { "无".into() } else { advertised }))
                .child(note("组网规则只处理进入 Lumi 的连接。UDP 需要新版内置组网助手，失败时不会改走直连。"))
                .child(note(if cfg!(windows) && live_status.tun_active == Some(true) {
                    text_of(&live_status.tun().message).to_owned()
                } else { "直接访问设备 IP 需要对应的系统路由或 TUN。".to_owned() }));
            split_cards(c, routes)
        }))
        .child(card()
        .child(dynamic(move || {
            if search.get() && ui.tail.get()["backendState"] == "Running" {
                view().child(field(ui.devices, "搜索设备、系统或地址", false))
            } else {
                nothing()
            }
        }))
        .child(dynamic(move || {
            let t = ui.tail.get();
            let narrow = window().width < px(900.);
            let mut list = view().gap_1();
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
                    .child(view().flex_1().child(note("设备")))
                    .child(view().flex_1().child(note("Tailscale IP")))
                    .child(view().w(px(96.)).child(note("连接方式")))
                    .child(view().w(px(190.)).items_end().child(note("操作"))));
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
                let address = match string(p, "ip") {
                    "" => string(p, "ipv6"),
                    ip => ip,
                }.to_owned();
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
                let mut connection = view().w(px(96.)).gap_1()
                    .child(peer_path(p));
                if online && !own {
                    if let Some(last) = measured[address.as_str()].as_str() {
                        connection = connection.child(note(last.to_owned()));
                    }
                }
                let device = view().flex_row().items_center().gap_2()
                    .child(table_cell(&name, &role))
                    .child(table_cell(&address, string(p, "os")))
                    .child(connection);
                let mut actions = row();
                if !address.is_empty() {
                    let copy_ip = address.clone();
                    actions = actions.child(row_action("复制", &address, move || {
                        ui.copy(copy_ip.clone())
                    }));
                }
                if !own && online && !address.is_empty() {
                    let target = address.clone();
                    actions = actions.child(row_action("测试", &name, move || {
                        let ip = target.clone();
                        let label = target.clone();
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
                if !own && (selected || (online && p["exitNodeOption"] == true && !address.is_empty())) {
                    actions = actions.child(row_action(if selected { "取消出口" } else { "设为出口" }, &name, move || {
                        let value = if selected { "" } else { address.as_str() };
                        update_tail_route(ui, json!({"exitNode": value}));
                    }));
                }
                let line = table_line()
                    .bg(move || if selected { theme().accent } else { theme().card });
                let content = if narrow {
                    view().flex_1().min_w(px(0.)).gap_2().child(device).child(actions.justify_end())
                } else {
                    device.flex_1().min_w(px(0.)).child(actions.w(px(190.)).justify_end())
                };
                list = list.child(line.child(content));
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
