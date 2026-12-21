use super::*;
use std::time::Duration;

#[cfg(target_os = "android")]
#[path = "mobile_bridge.rs"]
mod mobile_bridge;

pub(super) const DEFAULT_LOG_LEVEL: &str = "info";
pub(super) const DEFAULT_DELAY_URL: &str = "https://www.gstatic.com/generate_204";
pub(super) const DEFAULT_DELAY_TIMEOUT: &str = "5000";
pub(super) const DEFAULT_DNS_FAKE_RANGE: &str = "198.18.0.0/15";
pub(super) const DEFAULT_DNS_DIRECT: &str = "223.5.5.5:53";
pub(super) const DEFAULT_DNS_REMOTE: &str = "1.1.1.1:53";

/// Daemon settings may omit optional fields on a fresh install; fall back to
/// the same defaults the UI shows so the draft is always saveable.
pub(super) fn settings_draft_defaults(settings: &Value) -> (String, String, String) {
    let text = |key: &str, fallback: &str| {
        settings[key]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(fallback)
            .to_owned()
    };
    let number = |key: &str, fallback: &str| {
        settings[key]
            .as_u64()
            .map(|v| v.to_string())
            .unwrap_or_else(|| fallback.to_owned())
    };
    (
        text("logLevel", DEFAULT_LOG_LEVEL),
        text("delayTestUrl", DEFAULT_DELAY_URL),
        number("delayTestTimeout", DEFAULT_DELAY_TIMEOUT),
    )
}

/// DNS draft fields fall back to the same defaults the UI shows when the
/// daemon omits them; hosts render one entry per line.
pub(super) fn dns_draft_defaults(settings: &Value) -> (String, String, String, String) {
    let dns = &settings["dns"];
    let text = |key: &str, fallback: &str| {
        dns[key]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(fallback)
            .to_owned()
    };
    let hosts = match &dns["hosts"] {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(map) => map
            .iter()
            .filter_map(|(name, value)| {
                let ip = value.as_str().map(str::to_owned).or_else(|| {
                    value
                        .as_array()
                        .and_then(|items| items.first())
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })?;
                Some(format!("{name}={ip}"))
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    };
    (
        text("fakeIpRange", DEFAULT_DNS_FAKE_RANGE),
        text("directServer", DEFAULT_DNS_DIRECT),
        text("remoteServer", DEFAULT_DNS_REMOTE),
        hosts,
    )
}

#[derive(Clone, PartialEq)]
pub(super) enum ProfileLayer {
    Paste,
    Edit(String),
    Preview(String),
    Delete {
        id: String,
        name: String,
        active: bool,
    },
}

#[derive(Clone, Copy)]
pub(super) struct Ui {
    pub(super) owner: Owner,
    pub tab: Signal<usize>,
    pub busy: Signal<bool>,
    polling: Signal<bool>,
    revision: Signal<u64>,
    pub message: Signal<String>,
    pub status: Signal<Value>,
    pub tail: Signal<Value>,
    pub profiles: Signal<Value>,
    pub nodes: Signal<Value>,
    pub rules: Signal<Value>,
    pub node_query: Signal<String>,
    pub node_sort_mode: Signal<u8>,
    pub rule_query: Signal<String>,
    pub rule_match: Signal<Value>,
    pub rule_match_net: Signal<String>,
    pub new_rule_type: Signal<String>,
    pub new_rule_payload: Signal<String>,
    pub new_rule_target: Signal<String>,
    pub rulesets: Signal<Value>,
    pub new_ruleset_name: Signal<String>,
    pub new_ruleset_source: Signal<String>,
    pub new_ruleset_url: Signal<String>,
    pub confirm_delete_ruleset: Signal<Option<String>>,
    pub selected_rule_profile: Signal<String>,
    pub new_rp_id: Signal<String>,
    pub new_rp_name: Signal<String>,
    pub edit_profile_id: Signal<Option<String>>,
    pub edit_profile_name: Signal<String>,
    pub edit_profile_raw: Signal<String>,
    pub profile_url: Signal<String>,
    pub profile_agent: Signal<String>,
    pub profile_detach: Signal<bool>,
    pub profile_injection: Signal<Option<bool>>,
    pub loaded_injection: Signal<Option<bool>>,
    pub profile_auto: Signal<bool>,
    pub profile_hours: Signal<u64>,
    pub profile_detail: Signal<Value>,
    profile_detail_epoch: Signal<u64>,
    pub profile_layer: Signal<Option<ProfileLayer>>,
    pub profile_epoch: Signal<u64>,
    pub draft: Signal<String>,
    pub preview: Signal<Value>,
    pub limit: Signal<usize>,
    pub backup: Signal<String>,
    pub query: Signal<String>,
    pub devices: Signal<String>,
    pub confirm_direct: Signal<bool>,
    pub confirm_clear: Signal<Option<Vec<Value>>>,
    pub editing: Signal<Option<(Vec<Value>, usize)>>,
    pub use_tail: Signal<bool>,
    pub exit_node: Signal<String>,
    pub exit_port: Signal<String>,
    pub exit_rules: Signal<String>,
    pub sidebar_collapsed: Signal<bool>,
    pub more_open: Signal<bool>,
    pub status_open: Signal<bool>,
    pub mixed_port: Signal<String>,
    pub api_port: Signal<String>,
    pub log_level: Signal<String>,
    pub delay_url: Signal<String>,
    pub delay_timeout: Signal<String>,
    pub settings_synced: Signal<bool>,
    pub tun_service: Signal<Value>,
    pub tun_plan_open: Signal<bool>,
    pub dns_fake_range: Signal<String>,
    pub dns_direct: Signal<String>,
    pub dns_remote: Signal<String>,
    pub dns_hosts: Signal<String>,
    pub dns_synced: Signal<bool>,
    pub launch_at_login: Signal<bool>,
    pub notify_enabled: Signal<bool>,
    pub shortcut_toggle_core: Signal<String>,
    pub shortcut_show_window: Signal<String>,
    pub node_delay: Signal<Value>,
    pub node_delays: Signal<Value>,
    pub node_delay_busy: Signal<bool>,
    pub node_delays_busy: Signal<bool>,
    pub connections: Signal<Value>,
    pub conn_filter: Signal<String>,
    pub confirm_close_conns: Signal<bool>,
    pub conn_targets: Signal<Value>,
    pub conn_results: Signal<Value>,
    pub conn_custom_url: Signal<String>,
    pub conn_busy: Signal<bool>,
    pub logs: Signal<Value>,
    pub logs_level: Signal<String>,
    pub logs_query: Signal<String>,
    pub logs_paused: Signal<bool>,
    /// 最近 24 组 (uploadSpeed, downloadSpeed) 采样，随 refresh 轮询追加，不额外起定时器。
    pub traffic_history: Signal<Vec<(u64, u64)>>,
    pub confirm_ts_logout: Signal<bool>,
    pub selected_profile_id: Signal<String>,
    pub settings_tab: Signal<usize>,
    pub update_auto_check: Signal<bool>,
    pub mobile_update: Signal<Value>,
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    pub release_status: Signal<updates::Status>,
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    pub update_pending: Signal<bool>,
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    pub update_mode: Signal<String>,
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    pub update_status: Signal<String>,
}

impl Ui {
    pub fn new() -> Self {
        let ui = Self {
            owner: Owner::current(),
            tab: signal(0),
            busy: signal(false),
            polling: signal(false),
            revision: signal(0),
            message: signal(String::new()),
            status: signal(Value::Null),
            tail: signal(Value::Null),
            profiles: signal(Value::Null),
            nodes: signal(Value::Null),
            rules: signal(Value::Null),
            node_query: signal(String::new()),
            node_sort_mode: signal(0),
            rule_query: signal(String::new()),
            rule_match: signal(Value::Null),
            rule_match_net: signal("tcp".into()),
            new_rule_type: signal("DOMAIN-SUFFIX".into()),
            new_rule_payload: signal(String::new()),
            new_rule_target: signal("DIRECT".into()),
            rulesets: signal(Value::Null),
            new_ruleset_name: signal(String::new()),
            new_ruleset_source: signal(String::new()),
            new_ruleset_url: signal(String::new()),
            confirm_delete_ruleset: signal(None),
            selected_rule_profile: signal(String::new()),
            new_rp_id: signal(String::new()),
            new_rp_name: signal(String::new()),
            edit_profile_id: signal(None),
            edit_profile_name: signal(String::new()),
            edit_profile_raw: signal(String::new()),
            profile_url: signal(String::new()),
            profile_agent: signal(String::new()),
            profile_detach: signal(false),
            profile_injection: signal(None),
            loaded_injection: signal(None),
            profile_auto: signal(false),
            profile_hours: signal(12),
            profile_detail: signal(Value::Null),
            profile_detail_epoch: signal(0),
            profile_layer: signal(None),
            profile_epoch: signal(0),
            draft: signal(String::new()),
            preview: signal(Value::Null),
            limit: signal(30),
            backup: signal(String::new()),
            query: signal(String::new()),
            devices: signal(String::new()),
            confirm_direct: signal(false),
            confirm_clear: signal(None),
            editing: signal(None),
            use_tail: signal(false),
            exit_node: signal(String::new()),
            exit_port: signal(String::new()),
            exit_rules: signal(String::new()),
            sidebar_collapsed: signal(false),
            more_open: signal(false),
            status_open: signal(false),
            mixed_port: signal(String::new()),
            api_port: signal(String::new()),
            log_level: signal(String::new()),
            delay_url: signal(String::new()),
            delay_timeout: signal(String::new()),
            settings_synced: signal(false),
            tun_service: signal(Value::Null),
            tun_plan_open: signal(false),
            dns_fake_range: signal(String::new()),
            dns_direct: signal(String::new()),
            dns_remote: signal(String::new()),
            dns_hosts: signal(String::new()),
            dns_synced: signal(false),
            launch_at_login: signal(false),
            notify_enabled: signal(false),
            shortcut_toggle_core: signal(String::new()),
            shortcut_show_window: signal(String::new()),
            node_delay: signal(Value::Null),
            node_delays: signal(json!({})),
            node_delay_busy: signal(false),
            node_delays_busy: signal(false),
            connections: signal(Value::Null),
            conn_filter: signal(String::new()),
            confirm_close_conns: signal(false),
            conn_targets: signal(Value::Null),
            conn_results: signal(json!({})),
            conn_custom_url: signal(String::new()),
            conn_busy: signal(false),
            logs: signal(Value::Null),
            logs_level: signal("all".into()),
            logs_query: signal(String::new()),
            logs_paused: signal(false),
            traffic_history: signal(Vec::new()),
            confirm_ts_logout: signal(false),
            selected_profile_id: signal(String::new()),
            settings_tab: signal(0),
            update_auto_check: signal(!is_desktop()),
            mobile_update: signal(Value::Null),
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            release_status: signal(updates::Status::Idle),
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            update_pending: signal(false),
            #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
            update_mode: signal("delta".into()),
            #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
            update_status: signal("当前已是最新版本（待接入发布源检查接口）".into()),
        };
        if is_desktop() || cfg!(target_os = "android") {
            ui.refresh();
            set_interval(Duration::from_secs(if cfg!(target_os = "android") { 1 } else { 6 }), move || ui.refresh());
        }
        ui
    }

    pub fn navigate(self, tab: usize) {
        self.confirm_ts_logout.set(false);
        self.confirm_close_conns.set(false);
        self.confirm_direct.set(false);
        self.confirm_clear.set(None);
        self.close_profile_layer();
        self.confirm_delete_ruleset.set(None);
        self.edit_profile_id.set(None);
        self.more_open.set(false);
        self.tun_plan_open.set(false);
        self.tab.set(tab);
        self.message.set(String::new());
        self.refresh();
    }

    pub fn refresh(self) {
        if (!is_desktop() && !cfg!(target_os = "android"))
            || self.busy.get_untracked()
            || self.polling.get_untracked()
        {
            return;
        }
        #[cfg(target_os = "android")]
        if !is_desktop() {
            mobile_bridge::refresh(self);
            return;
        }
        let tab = self.tab.get_untracked();
        let tail = is_desktop() && matches!(tab, 0 | 3);
        let want_nodes = matches!(tab, 0 | 1 | 4 | 8);
        let want_rules = matches!(tab, 2 | 4);
        let want_logs = tab == 6 && !self.logs_paused.get_untracked();
        let want_connectivity = tab == 7 && self.conn_targets.get_untracked().is_null();
        let want_connections = tab == 5;
        // Windows /status already includes the same named-pipe health snapshot.
        let want_tun_service = tab == 8 && !cfg!(windows);
        if tail && self.status.get_untracked().is_null() {
            self.status.set(json!({}));
        }
        let rev = self.revision.get_untracked();
        self.polling.set(true);
        self.owner.run(|| {
            spawn(async move {
                let result: Result<
                    (
                        Value,
                        Option<Result<Value, String>>,
                        Option<Value>,
                        Option<Value>,
                        Option<Value>,
                        Option<Value>,
                        Option<Value>,
                        Option<Value>,
                        Option<Value>,
                        Option<Value>,
                    ),
                    String,
                > = async move {
                    let status = backend::get("/api/v1/status").await?;
                    let peers = if tail {
                        Some(backend::get("/api/v1/tailscale/status").await)
                    } else {
                        None
                    };
                    let profiles = backend::get("/api/v1/profiles").await.ok();
                    let nodes = if want_nodes {
                        backend::get("/api/v1/nodes").await.ok()
                    } else {
                        None
                    };
                    let rules = if want_rules {
                        backend::get("/api/v1/rules").await.ok()
                    } else {
                        None
                    };
                    let rulesets = if want_rules {
                        match rules
                            .as_ref()
                            .and_then(|r| r.get("ruleSets"))
                            .filter(|v| v.is_array())
                        {
                            Some(list) => Some(json!({"ruleSets": list.clone()})),
                            None => backend::get("/api/v1/rulesets").await.ok(),
                        }
                    } else {
                        None
                    };
                    let logs = if want_logs {
                        backend::get("/api/v1/logs?limit=200").await.ok()
                    } else {
                        None
                    };
                    let connectivity = if want_connectivity {
                        backend::get("/api/v1/connectivity").await.ok()
                    } else {
                        None
                    };
                    let connections = if want_connections {
                        backend::get("/api/v1/connections").await.ok()
                    } else {
                        None
                    };
                    let tun_service = if want_tun_service {
                        backend::get("/api/v1/tun/service").await.ok()
                    } else {
                        None
                    };
                    Ok((
                        status,
                        peers,
                        profiles,
                        nodes,
                        rules,
                        rulesets,
                        logs,
                        connectivity,
                        connections,
                        tun_service,
                    ))
                }
                .await;
                self.polling.set(false);
                // A mutation or a change of data source invalidates this snapshot.
                if self.revision.get() != rev
                    || tail != (is_desktop() && matches!(self.tab.get(), 0 | 3))
                    || tab != self.tab.get()
                {
                    self.refresh();
                    return;
                }
                let (
                    data,
                    peers,
                    profiles,
                    nodes,
                    rules,
                    rulesets,
                    logs,
                    connectivity,
                    connections,
                    tun_service,
                ) = result.unwrap_or_else(|e| {
                    (
                        json!({"readError": e.clone()}),
                        Some(Err(e)),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                });
                let sample = if data["coreState"] == "running" {
                    (
                        data["uploadSpeed"].as_u64().unwrap_or(0),
                        data["downloadSpeed"].as_u64().unwrap_or(0),
                    )
                } else {
                    (0, 0)
                };
                let mut history = self.traffic_history.get_untracked();
                history.push(sample);
                if history.len() > 24 {
                    let overflow = history.len() - 24;
                    history.drain(0..overflow);
                }
                if history != self.traffic_history.get_untracked() {
                    self.traffic_history.set(history);
                }
                let status_tun = data["tunService"].clone();
                if data != self.status.get() {
                    self.status.set(data);
                }
                if let Some(tun) = tun_service.filter(|v| v.is_object()) {
                    if tun != self.tun_service.get() {
                        self.tun_service.set(tun);
                    }
                } else if status_tun.is_object() && status_tun != self.tun_service.get() {
                    self.tun_service.set(status_tun);
                }
                self.sync_settings_draft();
                if let Some(peers) = peers {
                    let peers = peers.unwrap_or_else(|e| json!({"readError": e}));
                    if peers != self.tail.get() {
                        self.tail.set(peers);
                    }
                }
                if let Some(profiles) = profiles {
                    if tab == 2 && self.tab.get_untracked() == 2 && is_desktop() {
                        let selected = self.selected_profile_id.get_untracked();
                        if let Some(items) = profiles["profiles"].as_array()
                            && let Some(p) = items.iter().find(|p| p["id"] == selected)
                                .or_else(|| items.iter().find(|p| p["id"] == profiles["activeProfileId"]))
                                .or_else(|| items.first())
                            && let Some(id) = p["id"].as_str()
                            && (self.profile_detail.get_untracked()["id"] != id
                                || self.profiles.get_untracked()["profiles"].as_array()
                                    .and_then(|items| items.iter().find(|old| old["id"] == id))
                                    .is_none_or(|old| old["updated"] != p["updated"]))
                        {
                            self.load_profile_detail(id.to_owned());
                        }
                    }
                    if profiles != self.profiles.get() {
                        self.profiles.set(profiles);
                    }
                }
                if let Some(nodes) = nodes {
                    if nodes != self.nodes.get() {
                        self.nodes.set(nodes);
                    }
                }
                if let Some(rules) = rules {
                    if rules != self.rules.get() {
                        self.rules.set(rules);
                    }
                }
                if let Some(rulesets) = rulesets {
                    if rulesets != self.rulesets.get() {
                        self.rulesets.set(rulesets);
                    }
                }
                if let Some(logs) = logs {
                    if !self.logs_paused.get() && logs != self.logs.get() {
                        self.logs.set(logs);
                    }
                }
                if let Some(connectivity) = connectivity {
                    if connectivity != self.conn_targets.get() {
                        self.conn_targets.set(connectivity);
                    }
                }
                if let Some(connections) = connections {
                    if connections != self.connections.get() {
                        self.connections.set(connections);
                    }
                }
            });
        });
    }

    pub fn request(self, path: impl Into<String>, body: Value, done: impl FnOnce(Value) + 'static) {
        self.send_request("REQUEST", path.into(), body, done);
    }

    /// Like `request`, but keeps a notice visible while the call is in flight —
    /// used for actions that wait on a native admin password / Touch ID prompt.
    pub fn request_notice(
        self,
        path: impl Into<String>,
        body: Value,
        notice: &'static str,
        done: impl FnOnce(Value) + 'static,
    ) {
        self.send_request_with_notice("REQUEST", path.into(), body, notice, done);
    }

    pub fn delete(self, path: impl Into<String>, done: impl FnOnce(Value) + 'static) {
        self.send_request("DELETE", path.into(), Value::Null, done);
    }

    pub fn patch(self, path: impl Into<String>, body: Value, done: impl FnOnce(Value) + 'static) {
        self.send_request("PATCH", path.into(), body, done);
    }

    pub fn set_mode(self, mode: &'static str) {
        if !is_desktop() || self.busy.get_untracked() {
            return;
        }
        let label = match mode {
            "rule" => "规则",
            "direct" => "直连",
            _ => "全局",
        };
        self.request("/api/v1/mode", json!({"mode": mode}), move |status| {
            self.status.set(status);
            self.message.set(format!("已切换运行模式 · {label}"));
        });
    }

    pub fn select_node(self, name: String) {
        if !is_desktop() || self.busy.get_untracked() {
            return;
        }
        let target = name.clone();
        self.request(
            "/api/v1/nodes/select",
            json!({"name": target}),
            move |status| {
                self.status.set(status);
                self.message.set(format!("已热切换节点 · {name}"));
            },
        );
    }

    pub fn close_profile_layer(self) {
        self.profile_epoch.update(|n| *n += 1);
        self.profile_layer.set(None);
        self.edit_profile_name.set(String::new());
        self.edit_profile_raw.set(String::new());
        self.profile_url.set(String::new());
        self.profile_agent.set(String::new());
        self.profile_detach.set(false);
        self.profile_injection.set(None);
        self.loaded_injection.set(None);
        self.profile_auto.set(false);
        self.profile_hours.set(12);
    }

    pub fn load_profile_detail(self, id: String) {
        if !is_desktop() || !crate::pages::valid_profile_id(&id) {
            return;
        }
        let epoch = self.profile_detail_epoch.get_untracked() + 1;
        self.profile_detail_epoch.set(epoch);
        self.profile_detail.set(json!({"id":id,"loading":true}));
        self.owner.run(|| spawn(async move {
            let result = backend::get(&format!("/api/v1/profiles/{id}/preview")).await;
            if epoch == self.profile_detail_epoch.get_untracked() {
                self.profile_detail.set(match result {
                    Ok(data) if data["id"] == id => data,
                    _ => json!({"id":id,"failed":true}),
                });
            }
        }));
    }

    pub fn show_profile_layer(self, layer: ProfileLayer) {
        self.close_profile_layer();
        self.message.set(String::new());
        self.profile_layer.set(Some(layer));
    }

    pub fn open_profile_editor(self, id: String) {
        if !is_desktop() || self.busy.get_untracked() {
            return;
        }
        self.close_profile_layer();
        let epoch = self.profile_epoch.get_untracked();
        self.owner.run(|| {
            spawn(async move {
                let result = backend::get(&format!("/api/v1/profiles/{id}/editor")).await;
                if self.profile_epoch.get_untracked() != epoch || self.tab.get_untracked() != 2 {
                    return;
                }
                match result {
                    Ok(data) if data["id"] == id && data["rawConfig"].is_string() => {
                        self.show_profile_layer(ProfileLayer::Edit(id));
                        let injection = crate::pages::injection_choice(&data);
                        self.loaded_injection.set(injection);
                        self.profile_injection.set(injection);
                        self.profile_agent.set(data["userAgent"].as_str().unwrap_or_default().to_owned());
                        self.profile_auto.set(data["hasUrl"] == true && data["autoUpdate"] == true);
                        self.profile_hours.set(data["intervalHours"].as_u64().unwrap_or(12));
                        self.edit_profile_name
                            .set(data["name"].as_str().unwrap_or_default().to_owned());
                        self.edit_profile_raw
                            .set(data["rawConfig"].as_str().unwrap_or_default().to_owned());
                    }
                    _ => self.message.set("读取配置失败，请刷新后重试".into()),
                }
            });
        });
    }

    fn send_request(
        self,
        method: &'static str,
        path: String,
        body: Value,
        done: impl FnOnce(Value) + 'static,
    ) {
        self.send_request_with_notice(method, path, body, "", done);
    }

    fn send_request_with_notice(
        self,
        method: &'static str,
        path: String,
        body: Value,
        notice: &'static str,
        done: impl FnOnce(Value) + 'static,
    ) {
        if !is_desktop() || self.busy.get_untracked() {
            return;
        }
        self.revision.update(|n| *n += 1);
        self.busy.set(true);
        self.message.set(notice.to_owned());
        // Keep tasks under the root even when a dynamic page is replaced.
        self.owner.run(|| {
            spawn(async move {
                let result = match method {
                    "DELETE" => backend::delete(&path).await,
                    "PATCH" => backend::patch(&path, body).await,
                    _ => match path.as_str() {
                        "/api/v1/settings" | "/api/v1/tailscale/config" => {
                            backend::patch(&path, body).await
                        }
                        _ => backend::post(&path, body).await,
                    },
                };
                self.busy.set(false);
                match result {
                    Ok(data) => done(data),
                    Err(e) => self.message.set(format!("操作失败 · {e}")),
                }
                self.refresh();
            });
        });
    }

    /// Fills the settings draft from the first `status.settings` snapshot we
    /// see; fields the user already typed in are left untouched.
    pub fn sync_settings_draft(self) {
        let settings = self.status.get_untracked()["settings"].clone();
        if !settings.is_object() {
            return;
        }
        if !self.dns_synced.get_untracked() {
            self.fill_dns_draft(&settings);
            self.dns_synced.set(true);
        }
        if self.settings_synced.get_untracked() {
            return;
        }
        let (log_level, delay_url, delay_timeout) = settings_draft_defaults(&settings);
        if self.mixed_port.get_untracked().trim().is_empty()
            && let Some(v) = settings["mixedPort"].as_u64()
        {
            self.mixed_port.set(v.to_string());
        }
        if self.api_port.get_untracked().trim().is_empty()
            && let Some(v) = settings["apiPort"].as_u64()
        {
            self.api_port.set(v.to_string());
        }
        if self.log_level.get_untracked().trim().is_empty() {
            self.log_level.set(log_level);
        }
        if self.delay_url.get_untracked().trim().is_empty() {
            self.delay_url.set(delay_url);
        }
        if self.delay_timeout.get_untracked().trim().is_empty() {
            self.delay_timeout.set(delay_timeout);
        }
        self.settings_synced.set(true);
    }

    /// Fills empty DNS draft fields from the daemon snapshot.
    fn fill_dns_draft(self, settings: &Value) {
        let (fake_range, direct, remote, hosts) = dns_draft_defaults(settings);
        if self.dns_fake_range.get_untracked().trim().is_empty() {
            self.dns_fake_range.set(fake_range);
        }
        if self.dns_direct.get_untracked().trim().is_empty() {
            self.dns_direct.set(direct);
        }
        if self.dns_remote.get_untracked().trim().is_empty() {
            self.dns_remote.set(remote);
        }
        if self.dns_hosts.get_untracked().trim().is_empty() {
            self.dns_hosts.set(hosts);
        }
    }

    /// Overwrites the DNS draft with the current daemon values.
    pub fn reset_dns_draft(self) {
        let settings = self.status.get_untracked()["settings"].clone();
        if !settings.is_object() {
            return;
        }
        let (fake_range, direct, remote, hosts) = dns_draft_defaults(&settings);
        self.dns_fake_range.set(fake_range);
        self.dns_direct.set(direct);
        self.dns_remote.set(remote);
        self.dns_hosts.set(hosts);
        self.dns_synced.set(true);
    }

    /// Overwrites the settings draft with the current daemon values.
    pub fn reset_settings_draft(self) {
        let settings = self.status.get_untracked()["settings"].clone();
        if !settings.is_object() {
            return;
        }
        self.mixed_port.set(
            settings["mixedPort"]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_default(),
        );
        self.api_port.set(
            settings["apiPort"]
                .as_u64()
                .map(|v| v.to_string())
                .unwrap_or_default(),
        );
        let (log_level, delay_url, delay_timeout) = settings_draft_defaults(&settings);
        self.log_level.set(log_level);
        self.delay_url.set(delay_url);
        self.delay_timeout.set(delay_timeout);
        let (fake_range, direct, remote, hosts) = dns_draft_defaults(&settings);
        self.dns_fake_range.set(fake_range);
        self.dns_direct.set(direct);
        self.dns_remote.set(remote);
        self.dns_hosts.set(hosts);
        self.dns_synced.set(true);
        self.settings_synced.set(true);
    }

    pub fn toggle_core(self) {
        if !is_desktop() || self.busy.get_untracked() {
            return;
        }
        let running = self.status.get_untracked()["coreState"] == "running";
        let path = if running {
            "/api/v1/core/stop"
        } else {
            "/api/v1/core/start"
        };
        self.request(path, json!({}), move |status| {
            self.status.set(status);
        });
    }

    pub fn activate_profile(self, id: String) {
        if !is_desktop() || self.busy.get_untracked() {
            return;
        }
        if id.is_empty()
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            self.message.set("配置标识无效".into());
            return;
        }
        self.request(
            format!("/api/v1/profiles/{id}/activate"),
            json!({}),
            move |status| {
                self.status.set(status);
                self.message.set("已切换当前配置".into());
            },
        );
    }

    pub fn open(self, url: impl Into<String>) {
        let url = url.into();
        self.owner.run(|| {
            spawn(async move {
                self.message.set(
                    if open_url(&url).await {
                        "已交给系统处理"
                    } else {
                        "无法打开，请检查系统配置"
                    }
                    .into(),
                );
            });
        });
    }

    pub fn open_link(self, url: String) {
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            self.message.set("登录链接无效".into());
            return;
        }
        self.owner.run(|| {
            spawn(async move {
                self.message.set(if open_url(url).await {
                    "已打开 Tailscale 登录页面".into()
                } else {
                    "无法打开浏览器，请复制登录链接手动打开".into()
                });
            });
        });
    }

    pub fn test_current_node_delay(self) {
        if !is_desktop() || self.node_delay_busy.get_untracked() {
            return;
        }
        self.node_delay_busy.set(true);
        self.owner.run(|| {
            spawn(async move {
                let result = backend::post("/api/v1/nodes/delay", json!({})).await;
                self.node_delay_busy.set(false);
                match result {
                    Ok(data) => {
                        let ok = data["ok"] == true;
                        let error = data["error"].as_str().unwrap_or("").to_owned();
                        let node = data["node"].as_str().unwrap_or("").to_owned();
                        if !node.is_empty() {
                            self.store_node_delay(node, data.clone());
                        }
                        self.node_delay.set(data);
                        if !ok {
                            self.message.set(if error.is_empty() {
                                "测速失败".into()
                            } else {
                                format!("测速失败 · {error}")
                            });
                        }
                    }
                    Err(e) => {
                        self.node_delay.set(json!({"ok": false, "error": e}));
                        self.message.set(format!("测速失败 · {e}"));
                    }
                }
            });
        });
    }

    fn store_node_delay(self, name: String, result: Value) {
        self.node_delays.update(|map| {
            if !map.is_object() {
                *map = json!({});
            }
            map[name.as_str()] = result;
        });
    }

    pub fn test_node_delay(self, name: String) {
        if !is_desktop() || name.is_empty() {
            return;
        }
        self.owner.run(|| {
            spawn(async move {
                let result =
                    match backend::post("/api/v1/nodes/delay", json!({ "name": name.clone() }))
                        .await
                    {
                        Ok(mut data) => {
                            if data["node"].as_str().unwrap_or("").is_empty() {
                                data["node"] = json!(name);
                            }
                            data
                        }
                        Err(e) => json!({
                            "node": name.clone(),
                            "ok": false,
                            "delayMs": 0,
                            "httpStatus": 0,
                            "checkedAt": 0,
                            "error": e,
                        }),
                    };
                let key = result["node"].as_str().unwrap_or(&name).to_owned();
                let current = self.status.get_untracked()["selectedNode"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned();
                if !current.is_empty() && key == current {
                    self.node_delay.set(result.clone());
                }
                self.store_node_delay(key, result);
            });
        });
    }

    pub fn test_all_node_delays(self) {
        if !is_desktop() || self.node_delays_busy.get_untracked() {
            return;
        }
        self.node_delays_busy.set(true);
        self.owner.run(|| {
            spawn(async move {
                let result = backend::post("/api/v1/nodes/delays", json!({})).await;
                self.node_delays_busy.set(false);
                let current = self.status.get_untracked()["selectedNode"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned();
                match result {
                    Ok(data) => {
                        let results = data["results"].as_array().cloned().unwrap_or_default();
                        let mut count = 0usize;
                        let mut ok_count = 0usize;
                        for item in results {
                            let key = item["node"].as_str().unwrap_or("").to_owned();
                            if key.is_empty() {
                                continue;
                            }
                            count += 1;
                            if item["ok"] == true {
                                ok_count += 1;
                            }
                            if !current.is_empty() && key == current {
                                self.node_delay.set(item.clone());
                            }
                            self.store_node_delay(key, item);
                        }
                        self.message
                            .set(format!("已完成 {count} 个节点测速 · {ok_count} 个可用"));
                    }
                    Err(e) => self.message.set(format!("批量测速失败 · {e}")),
                }
            });
        });
    }

    pub fn refresh_connections(self) {
        if !is_desktop() {
            return;
        }
        self.owner.run(|| {
            spawn(async move {
                match backend::get("/api/v1/connections").await {
                    Ok(data) => {
                        if data != self.connections.get() {
                            self.connections.set(data);
                        }
                    }
                    Err(e) => self.message.set(format!("读取连接失败 · {e}")),
                }
            });
        });
    }

    pub fn close_connection(self, id: u64) {
        if !is_desktop() {
            return;
        }
        self.owner.run(|| {
            spawn(async move {
                match backend::delete(&format!("/api/v1/connections/{id}")).await {
                    Ok(data) => {
                        if data["closed"] == true {
                            self.message.set(format!("已断开连接 #{id}"));
                        } else {
                            self.message.set(format!("连接 #{id} 已不存在"));
                        }
                        self.refresh_connections();
                    }
                    Err(e) => self.message.set(format!("断开连接失败 · {e}")),
                }
            });
        });
    }

    pub fn close_all_connections(self) {
        if !is_desktop() {
            return;
        }
        self.owner.run(|| {
            spawn(async move {
                match backend::delete("/api/v1/connections").await {
                    Ok(data) => {
                        let n = data["closed"].as_u64().unwrap_or(0);
                        self.confirm_close_conns.set(false);
                        self.message.set(format!("已断开 {n} 条连接"));
                        self.refresh_connections();
                    }
                    Err(e) => self.message.set(format!("断开全部连接失败 · {e}")),
                }
            });
        });
    }

    pub fn refresh_logs(self) {
        if !is_desktop() {
            return;
        }
        self.owner.run(|| {
            spawn(async move {
                match backend::get("/api/v1/logs?limit=200").await {
                    Ok(data) => self.logs.set(data),
                    Err(e) => self.message.set(format!("读取日志失败 · {e}")),
                }
            });
        });
    }

    pub fn probe_connectivity_one(self, key: String, body: Value) {
        if !is_desktop() {
            return;
        }
        self.owner.run(|| {
            spawn(async move {
                let result = match backend::post("/api/v1/connectivity", body).await {
                    Ok(v) => v,
                    Err(e) => json!({
                        "id": key.clone(),
                        "status": "failed",
                        "httpStatus": 0,
                        "latencyMs": 0,
                        "checkedAt": 0,
                        "detail": e,
                    }),
                };
                self.conn_results.update(|map| {
                    if !map.is_object() {
                        *map = json!({});
                    }
                    map[key.as_str()] = result;
                });
            });
        });
    }

    pub fn probe_connectivity_all(self) {
        if !is_desktop() || self.conn_busy.get_untracked() {
            return;
        }
        self.conn_busy.set(true);
        self.owner.run(|| {
            spawn(async move {
                let mut targets = self.conn_targets.get_untracked();
                if targets["targets"]
                    .as_array()
                    .is_none_or(|list| list.is_empty())
                {
                    if let Ok(data) = backend::get("/api/v1/connectivity").await {
                        self.conn_targets.set(data.clone());
                        targets = data;
                    }
                }
                let list: Vec<String> = targets["targets"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|t| t["id"].as_str().filter(|id| !id.is_empty()))
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                // Probe one target at a time so the local daemon's proxy is not
                // flooded, publishing each result as soon as it lands.
                for key in list {
                    let result =
                        match backend::post("/api/v1/connectivity", json!({"id": key.clone()}))
                            .await
                        {
                            Ok(v) => v,
                            Err(e) => json!({
                                "id": key.clone(),
                                "status": "failed",
                                "httpStatus": 0,
                                "latencyMs": 0,
                                "checkedAt": 0,
                                "detail": e,
                            }),
                        };
                    self.conn_results.update(|map| {
                        if !map.is_object() {
                            *map = json!({});
                        }
                        map[key.as_str()] = result;
                    });
                }
                self.conn_busy.set(false);
            });
        });
    }

    pub fn copy(self, ip: String) {
        self.owner.run(|| {
            spawn(async move {
                self.message.set(
                    match set_clipboard_text(ip).await {
                        ClipboardWrite::Failed => "无法访问剪贴板",
                        _ => "已复制内网地址",
                    }
                    .into(),
                );
            });
        });
    }

    pub fn copy_text(self, label: &'static str, text: String) {
        self.owner.run(|| {
            spawn(async move {
                let msg = match set_clipboard_text(text).await {
                    ClipboardWrite::Failed => "无法访问剪贴板".to_owned(),
                    _ => format!("已复制{label}"),
                };
                self.message.set(msg);
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_draft_defaults_fill_missing_optional_fields() {
        let compact = json!({"mixedPort": 7890, "apiPort": 9090});
        assert_eq!(
            settings_draft_defaults(&compact),
            (
                DEFAULT_LOG_LEVEL.to_owned(),
                DEFAULT_DELAY_URL.to_owned(),
                DEFAULT_DELAY_TIMEOUT.to_owned(),
            )
        );
        let full = json!({
            "logLevel": "debug",
            "delayTestUrl": "https://example.com/ping",
            "delayTestTimeout": 1200
        });
        assert_eq!(
            settings_draft_defaults(&full),
            (
                "debug".to_owned(),
                "https://example.com/ping".to_owned(),
                "1200".to_owned(),
            )
        );
        let blank = json!({"logLevel": " ", "delayTestUrl": "", "delayTestTimeout": null});
        assert_eq!(
            settings_draft_defaults(&blank),
            (
                DEFAULT_LOG_LEVEL.to_owned(),
                DEFAULT_DELAY_URL.to_owned(),
                DEFAULT_DELAY_TIMEOUT.to_owned(),
            )
        );
    }
}
