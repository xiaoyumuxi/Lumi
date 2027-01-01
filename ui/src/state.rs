use super::*;
use std::{
    ops::{Deref, DerefMut},
    sync::LazyLock,
    time::Duration,
};

#[cfg(target_os = "android")]
#[path = "mobile_bridge.rs"]
mod mobile_bridge;

const LOG_WINDOW: usize = 2000;

// The server returns an ascending tail. A new daemon may reuse the same IDs,
// and clearing an existing daemon advances firstId without changing lastId.
fn merge_logs(old: &mut Value, mut page: Value) {
    let first = page["firstId"].as_u64().unwrap_or(0);
    let last = page["lastId"].as_u64().unwrap_or(0);
    let same = old["streamId"] == page["streamId"] && old["lastId"].as_u64().unwrap_or(0) <= last;
    let mut rows = match old.take() {
        Value::Object(mut data) if same => match data.remove("entries") {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    rows.retain(|e| e["id"].as_u64().is_some_and(|id| id >= first));
    let mut cursor = rows.last().and_then(|e| e["id"].as_u64()).unwrap_or(0);
    if let Value::Array(incoming) = page["entries"].take() {
        for row in incoming {
            if let Some(id) = row["id"].as_u64() && id > cursor && id >= first {
                rows.push(row);
                cursor = id;
            }
        }
    }
    rows.drain(..rows.len().saturating_sub(LOG_WINDOW));
    page["entries"] = Value::Array(rows);
    *old = page;
}

pub(super) const DEFAULT_LOG_LEVEL: &str = "info";
pub(super) const DEFAULT_DELAY_URL: &str = "https://www.gstatic.com/generate_204";
pub(super) const DEFAULT_DELAY_TIMEOUT: &str = "5000";
pub(super) const DEFAULT_DNS_FAKE_RANGE: &str = "198.18.0.0/15";
pub(super) const DEFAULT_DNS_DIRECT: &str = "223.5.5.5:53";
pub(super) const DEFAULT_DNS_REMOTE: &str = "1.1.1.1:53";

/// An exit DISCO failure is independent of internet reachability. Keep
/// direct peer addresses out of the system notification and tray tooltip.
pub(crate) fn exit_warning(tail: &Value) -> Option<&str> {
    tail["exitWarning"].as_str().filter(|s| !s.is_empty()).or_else(|| {
        tail["directWarning"].as_str().filter(|s| !s.is_empty())
            .map(|_| "Tailscale 出口正在使用中继，已在后台尝试直连")
    })
}

pub(crate) fn network_alert(status: &Status, tail: &Value) -> String {
    if !status.running() { return String::new(); }
    let warning = status.network_health.as_ref().and_then(|h| h.warning());
    warning.or_else(|| if status.tailscale_exit_node { exit_warning(tail) } else { None })
        .unwrap_or_default().to_owned()
}

/// The last thing heard from the core: its status, or why there is none.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Core {
    status: Status,
    heard: bool,
    pub read_error: Option<String>,
}

impl Core {
    pub fn failed(error: String) -> Self {
        Self { read_error: Some(error), ..Self::default() }
    }
    /// Nothing has been heard yet, neither a status nor an error.
    pub fn loading(&self) -> bool {
        !self.heard && self.read_error.is_none()
    }
    /// The TUN service, empty when the core did not report one.
    pub fn tun(&self) -> &TunService {
        static NONE: LazyLock<TunService> = LazyLock::new(TunService::default);
        self.status.tun_service.as_ref().unwrap_or(&NONE)
    }
}

impl From<Status> for Core {
    fn from(status: Status) -> Self {
        Self { status, heard: true, read_error: None }
    }
}

impl Deref for Core {
    type Target = Status;
    fn deref(&self) -> &Status {
        &self.status
    }
}

impl DerefMut for Core {
    fn deref_mut(&mut self) -> &mut Status {
        &mut self.status
    }
}

/// Daemon settings may omit optional fields on a fresh install; fall back to
/// the same defaults the UI shows so the draft is always saveable.
pub(super) fn settings_draft_defaults(settings: &Settings) -> (String, String, String) {
    (
        text_or(&settings.log_level, DEFAULT_LOG_LEVEL),
        text_or(&settings.delay_test_url, DEFAULT_DELAY_URL),
        settings
            .delay_test_timeout
            .map(|v| v.to_string())
            .unwrap_or_else(|| DEFAULT_DELAY_TIMEOUT.to_owned()),
    )
}

fn text_or(value: &Option<String>, fallback: &str) -> String {
    value
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback)
        .to_owned()
}

/// DNS draft fields fall back to the same defaults the UI shows when the
/// daemon omits them; hosts render one entry per line.
pub(super) fn dns_draft_defaults(settings: &Settings) -> (String, String, String, String) {
    let dns = settings.dns.clone().unwrap_or_default();
    let hosts = match &dns.hosts {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n"),
        Some(Value::Object(map)) => map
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
        text_or(&dns.fake_ip_range, DEFAULT_DNS_FAKE_RANGE),
        text_or(&dns.direct_server, DEFAULT_DNS_DIRECT),
        text_or(&dns.remote_server, DEFAULT_DNS_REMOTE),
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
    /// The message that reports a failure; shown differently and for longer.
    pub failure: Signal<String>,
    /// The destructive action waiting for its second press.
    pub confirm: Signal<Option<String>>,
    /// "light", "dark" or "system".
    pub theme: Signal<String>,
    /// The shortcuts in effect: show window, connect.
    pub shortcuts: Signal<(String, String)>,
    pub status: Signal<Core>,
    pub tail: Signal<Value>,
    pub profiles: Signal<Profiles>,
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
    pub selected_rule_profile: Signal<String>,
    pub new_rp_name: Signal<String>,
    pub exit_choices: Signal<Option<(Vec<(String, String)>, String)>>,
    pub egress: Signal<Value>,
    pub egress_busy: Signal<bool>,
    pub egress_reveal: Signal<bool>,
    pub egress_auto: Signal<bool>,
    egress_at: Signal<Option<std::time::Instant>>,
    pub profile_link: Signal<Option<(String, String)>>,
    pub edit_profile_id: Signal<Option<String>>,
    pub edit_profile_name: Signal<String>,
    pub edit_profile_raw: Signal<String>,
    pub profile_url: Signal<String>,
    pub profile_agent: Signal<String>,
    pub profile_detach: Signal<bool>,
    pub profile_injection: Signal<Option<bool>>,
    pub loaded_injection: Signal<Option<bool>>,
    pub profile_description: Signal<String>,
    pub profile_timeout: Signal<String>,
    pub profile_minutes: Signal<String>,
    pub profile_reveal: Signal<bool>,
    pub profile_detail: Signal<Value>,
    profile_detail_epoch: Signal<u64>,
    pub profile_layer: Signal<Option<ProfileLayer>>,
    pub profile_epoch: Signal<u64>,
    pub draft: Signal<String>,
    pub preview: Signal<Value>,
    pub backup: Signal<String>,
    pub query: Signal<String>,
    pub devices: Signal<String>,
    pub confirm_direct: Signal<bool>,
    pub sidebar_collapsed: Signal<bool>,
    pub more_open: Signal<bool>,
    pub status_open: Signal<bool>,
    pub mixed_port: Signal<String>,
    pub api_port: Signal<String>,
    pub log_level: Signal<String>,
    pub delay_url: Signal<String>,
    pub delay_timeout: Signal<String>,
    pub settings_synced: Signal<bool>,
    pub tun_service: Signal<Option<TunService>>,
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
    pub conn_targets: Signal<Value>,
    pub conn_results: Signal<Value>,
    pub conn_custom_url: Signal<String>,
    pub conn_busy: Signal<bool>,
    pub logs: Signal<Value>,
    logs_polling: Signal<bool>,
    pub logs_error: Signal<String>,
    pub logs_level: Signal<String>,
    pub logs_query: Signal<String>,
    pub logs_paused: Signal<bool>,
    /// 最近 24 组 (uploadSpeed, downloadSpeed) 采样，随 refresh 轮询追加，不额外起定时器。
    pub traffic_history: Signal<Vec<(u64, u64)>>,
    pub selected_profile_id: Signal<String>,
    pub settings_tab: Signal<usize>,
    pub update_auto_check: Signal<bool>,
    #[cfg(windows)]
    pub update_auto_install: Signal<bool>,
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
            failure: signal(String::new()),
            confirm: signal(None),
            theme: signal("system".into()),
            shortcuts: signal(Default::default()),
            status: signal(Core::default()),
            tail: signal(Value::Null),
            profiles: signal(Profiles::default()),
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
            selected_rule_profile: signal(String::new()),
            new_rp_name: signal(String::new()),
            exit_choices: signal(None),
            egress: signal(Value::Null),
            egress_busy: signal(false),
            egress_reveal: signal(false),
            egress_auto: signal(false),
            egress_at: signal(None),
            profile_link: signal(None),
            edit_profile_id: signal(None),
            edit_profile_name: signal(String::new()),
            edit_profile_raw: signal(String::new()),
            profile_url: signal(String::new()),
            profile_agent: signal(String::new()),
            profile_detach: signal(false),
            profile_injection: signal(None),
            loaded_injection: signal(None),
            profile_description: signal(String::new()),
            profile_timeout: signal("15".into()),
            profile_minutes: signal("0".into()),
            profile_reveal: signal(false),
            profile_detail: signal(Value::Null),
            profile_detail_epoch: signal(0),
            profile_layer: signal(None),
            profile_epoch: signal(0),
            draft: signal(String::new()),
            preview: signal(Value::Null),
            backup: signal(String::new()),
            query: signal(String::new()),
            devices: signal(String::new()),
            confirm_direct: signal(false),
            sidebar_collapsed: signal(false),
            more_open: signal(false),
            status_open: signal(false),
            mixed_port: signal(String::new()),
            api_port: signal(String::new()),
            log_level: signal(String::new()),
            delay_url: signal(String::new()),
            delay_timeout: signal(String::new()),
            settings_synced: signal(false),
            tun_service: signal(None),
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
            conn_targets: signal(Value::Null),
            conn_results: signal(json!({})),
            conn_custom_url: signal(String::new()),
            conn_busy: signal(false),
            logs: signal(Value::Null),
            logs_polling: signal(false),
            logs_error: signal(String::new()),
            logs_level: signal("all".into()),
            logs_query: signal(String::new()),
            logs_paused: signal(false),
            traffic_history: signal(Vec::new()),
            selected_profile_id: signal(String::new()),
            settings_tab: signal(0),
            update_auto_check: signal(!is_desktop()),
            #[cfg(windows)]
            update_auto_install: signal(false),
            mobile_update: signal(Value::Null),
            #[cfg(windows)]
            release_status: nsh_core::element::global::<updates::Status>(),
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            release_status: signal(updates::Status::Idle),
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            update_pending: signal(false),
            #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
            update_mode: signal("delta".into()),
            #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
            update_status: signal("当前已是最新版本（待接入发布源检查接口）".into()),
        };
        if is_desktop() || cfg!(target_os = "android") {
            let route = ui.egress_route();
            let seen = std::cell::RefCell::new(route);
            effect(move || {
                ui.status.with(|_| ());
                ui.tail.with(|_| ());
                let next = ui.egress_route();
                if *seen.borrow() != next {
                    *seen.borrow_mut() = next;
                    ui.egress.set(Value::Null);
                    ui.egress_at.set(None);
                    ui.egress_reveal.set(false);
                }
            });
            ui.refresh();
            set_interval(Duration::from_secs(if cfg!(target_os = "android") { 1 } else { 6 }), move || ui.refresh());
        }
        ui
    }

    /// Report something that did not work or needs the user's attention.
    pub fn fail(self, message: impl Into<String>) {
        let message = message.into();
        self.failure.set(message.clone());
        self.message.set(message);
    }

    pub fn report(self, result: Result<impl Into<String>, impl Into<String>>) {
        match result {
            Ok(done) => self.message.set(done.into()),
            Err(problem) => self.fail(problem),
        }
    }

    pub fn navigate(self, tab: usize) {
        self.confirm_direct.set(false);
        self.close_profile_layer();
        self.confirm.set(None);
        self.exit_choices.set(None);
        self.profile_link.set(None);
        self.edit_profile_id.set(None);
        self.more_open.set(false);
        self.tun_plan_open.set(false);
        self.tab.set(tab);
        self.message.set(String::new());
        self.refresh();
    }

    fn egress_route(self) -> (bool,Option<u64>,String,String) {
        self.status.with_untracked(|s| (s.running(), s.started_at, s.selected_node.clone(),
            self.tail.with_untracked(|t| t["exitNode"].as_str().unwrap_or("").to_owned())))
    }

    pub fn fetch_egress(self) {
        if self.egress_busy.get_untracked() { return; }
        let route = self.egress_route();
        if !route.0 { self.egress.set(json!({"error":"连接后即可查询出口"})); return; }
        self.egress_busy.set(true);
        self.egress_at.set(Some(std::time::Instant::now()));
        self.owner.run(|| spawn(async move {
            #[cfg(target_os="android")]
            let result = mobile_bridge::call(json!({"op":"egress"})).await;
            #[cfg(not(target_os="android"))]
            let result = backend::post("/api/v1/egress", json!({})).await;
            self.egress_busy.set(false);
            if self.egress_route() == route {
                self.egress.set(result.unwrap_or_else(|_|json!({"error":"当前出口查询失败，请稍后重试"})));
            }
        }));
    }

    pub fn refresh(self) {
        if (!is_desktop() && !cfg!(target_os = "android"))
            || self.busy.get_untracked()
            || self.polling.get_untracked()
        {
            return;
        }
        if self.tab.get_untracked() == 0 && self.egress_auto.get_untracked()
            && self.status.with_untracked(|s|s.running())
            && self.egress_at.get_untracked().is_none_or(|t| t.elapsed() >= Duration::from_secs(300)) {
            self.fetch_egress();
        }
        #[cfg(target_os = "android")]
        if !is_desktop() {
            mobile_bridge::refresh(self);
            return;
        }
        let tab = self.tab.get_untracked();
        let tail = is_desktop() && (matches!(tab, 0 | 3) || self.status.with_untracked(|s| s.tailscale_exit_node));
        let want_nodes = matches!(tab, 0 | 1 | 4 | 8);
        let want_rules = matches!(tab, 2 | 4);
        let want_connectivity = tab == 7 && self.conn_targets.get_untracked().is_null();
        let want_connections = tab == 5;
        // Windows /status already includes the same named-pipe health snapshot.
        let want_tun_service = tab == 8 && !cfg!(windows);
        let rev = self.revision.get_untracked();
        self.polling.set(true);
        self.owner.run(|| {
            spawn(async move {
                let status = backend::get("/api/v1/status").await.map(read::<Status>);
                if status.as_ref().is_ok_and(|s| s.busy) {
                    // A command is running; everything else would wait for it.
                    self.polling.set(false);
                    return;
                }
                let result: Result<
                    (
                        Core,
                        Option<Result<Value, String>>,
                        Option<Profiles>,
                        Option<Value>,
                        Option<Value>,
                        Option<Value>,
                        Option<Value>,
                        Option<Value>,
                        Option<Value>,
                    ),
                    String,
                > = async move {
                    let status = Core::from(status?);
                    let peers = if tail {
                        Some(backend::get("/api/v1/tailscale/status").await)
                    } else {
                        None
                    };
                    let profiles = backend::get("/api/v1/profiles").await.ok().map(read::<Profiles>);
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
                        connectivity,
                        connections,
                        tun_service,
                    ))
                }
                .await;
                self.polling.set(false);
                // A mutation or a change of data source invalidates this snapshot.
                if self.revision.get() != rev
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
                    connectivity,
                    connections,
                    tun_service,
                ) = result.unwrap_or_else(|e| {
                    (
                        Core::failed(e.clone()),
                        Some(Err(e)),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                });
                let sample = if data.running() {
                    (
                        data.upload_speed.unwrap_or(0),
                        data.download_speed.unwrap_or(0),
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
                let tun = tun_service.map(read).or_else(|| data.tun_service.clone());
                if data != self.status.get() {
                    self.status.set(data);
                }
                if tun.is_some() && tun != self.tun_service.get() {
                    self.tun_service.set(tun);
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
                        let find = |list: &Profiles, id: &str| {
                            list.profiles.iter().flatten().find(|p| p.id == id).cloned()
                        };
                        let active = profiles.active_profile_id.as_deref().unwrap_or_default();
                        if let Some(p) = find(&profiles, &selected)
                            .or_else(|| find(&profiles, active))
                            .or_else(|| profiles.profiles.iter().flatten().next().cloned())
                            && (self.profile_detail.get_untracked()["id"] != p.id
                                || find(&self.profiles.get_untracked(), &p.id)
                                    .is_none_or(|old| old.updated != p.updated))
                        {
                            self.load_profile_detail(p.id);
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
                if let Some(connectivity) = connectivity {
                    if connectivity != self.conn_targets.get() {
                        self.conn_targets.set(connectivity);
                    }
                }
                if let Some(connections) = connections {
                    if self.connections.with_untracked(|old| old != &connections) {
                        self.connections.set(connections);
                    }
                }
            });
        });
    }

    /// Takes the status a command answered with.
    pub fn set_status(self, status: Value) {
        if status.is_object() {
            self.status.set(read::<Status>(status).into());
        }
    }

    /// Takes the settings a command answered with, until the next status.
    pub fn set_settings(self, settings: Value) {
        if settings.is_object() {
            self.status.update(|core| core.settings = Some(read(settings)));
        }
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
            self.set_status(status);
            self.message.set(format!("已切换到{label}模式"));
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
                self.set_status(status);
                self.message.set(format!("已切换到 {name}"));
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
        self.profile_description.set(String::new());
        self.profile_timeout.set("15".into());
        self.profile_minutes.set("0".into());
        self.profile_reveal.set(false);
        self.profile_link.set(None);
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
                        let injection = crate::pages::injection_choice(&pick(&data));
                        self.loaded_injection.set(injection);
                        self.profile_injection.set(injection);
                        self.profile_agent.set(data["userAgent"].as_str().unwrap_or_default().to_owned());
                        self.profile_description.set(data["description"].as_str().unwrap_or_default().to_owned());
                        self.profile_timeout.set(data["timeoutSeconds"].as_u64().unwrap_or(15).to_string());
                        self.profile_minutes.set(if data["autoUpdate"] == true {
                            data["intervalMinutes"].as_u64().unwrap_or(720).to_string()
                        } else { "0".into() });
                        self.edit_profile_name
                            .set(data["name"].as_str().unwrap_or_default().to_owned());
                        self.edit_profile_raw
                            .set(data["rawConfig"].as_str().unwrap_or_default().to_owned());
                    }
                    _ => self.fail("读取配置失败，请刷新后重试"),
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
                    Err(e) => self.fail(format!("操作失败 · {e}")),
                }
                self.refresh();
            });
        });
    }

    // Window reclamation must never discard edits. Compare against the same
    // defaults as the forms, not an empty string (an empty field can be an edit).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn needs_window(self) -> bool {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        if self.update_pending.get_untracked() { return true; }
        if self.busy.get_untracked() || self.confirm_direct.get_untracked()
            || self.confirm.with_untracked(Option::is_some)
            || self.profile_layer.with_untracked(Option::is_some)
            || self.edit_profile_id.with_untracked(Option::is_some)
            || self.preview.with_untracked(|p| !p.is_null())
            || self.profile_minutes.with_untracked(|s| s != "0")
            || self.profile_timeout.with_untracked(|s| s != "15")
            || [self.draft, self.edit_profile_name, self.edit_profile_raw, self.profile_description,
                self.profile_url, self.new_rule_payload, self.new_ruleset_name, self.new_ruleset_source,
                self.new_ruleset_url, self.new_rp_name].iter().any(|s|s.with_untracked(|v|!v.is_empty())) {
            return true;
        }
        let keys = self.shortcuts.get_untracked();
        if self.shortcut_show_window.with_untracked(|s|s.trim()!=keys.0)
            || self.shortcut_toggle_core.with_untracked(|s|s.trim()!=keys.1) { return true; }
        self.status.with_untracked(|s| {
            let Some(settings) = s.settings.as_ref() else {
                return self.settings_synced.get_untracked() || self.dns_synced.get_untracked();
            };
            if self.settings_synced.get_untracked() {
                let (level,url,timeout) = settings_draft_defaults(settings);
                if self.mixed_port.get_untracked() != settings.mixed_port.map(|n|n.to_string()).unwrap_or_default()
                    || self.api_port.get_untracked() != settings.api_port.map(|n|n.to_string()).unwrap_or_default()
                    || self.log_level.get_untracked() != level || self.delay_url.get_untracked() != url
                    || self.delay_timeout.get_untracked() != timeout { return true; }
            }
            if !self.dns_synced.get_untracked() { return false; }
            let (range,direct,remote,hosts) = dns_draft_defaults(settings);
            self.dns_fake_range.get_untracked() != range || self.dns_direct.get_untracked() != direct
                || self.dns_remote.get_untracked() != remote || self.dns_hosts.with_untracked(|s|s!=&hosts)
        })
    }

    /// Fills the settings draft from the first `status.settings` snapshot we
    /// see; fields the user already typed in are left untouched.
    pub fn sync_settings_draft(self) {
        let Some(settings) = self.status.get_untracked().settings.clone() else {
            return;
        };
        if !self.dns_synced.get_untracked() {
            self.fill_dns_draft(&settings);
            self.dns_synced.set(true);
        }
        if self.settings_synced.get_untracked() {
            return;
        }
        let (log_level, delay_url, delay_timeout) = settings_draft_defaults(&settings);
        if self.mixed_port.get_untracked().trim().is_empty()
            && let Some(v) = settings.mixed_port
        {
            self.mixed_port.set(v.to_string());
        }
        if self.api_port.get_untracked().trim().is_empty()
            && let Some(v) = settings.api_port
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
    fn fill_dns_draft(self, settings: &Settings) {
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
        let Some(settings) = self.status.get_untracked().settings.clone() else {
            return;
        };
        let (fake_range, direct, remote, hosts) = dns_draft_defaults(&settings);
        self.dns_fake_range.set(fake_range);
        self.dns_direct.set(direct);
        self.dns_remote.set(remote);
        self.dns_hosts.set(hosts);
        self.dns_synced.set(true);
    }

    /// Overwrites the settings draft with the current daemon values.
    pub fn reset_settings_draft(self) {
        let Some(settings) = self.status.get_untracked().settings.clone() else {
            return;
        };
        self.mixed_port.set(
            settings.mixed_port
                .map(|v| v.to_string())
                .unwrap_or_default(),
        );
        self.api_port.set(
            settings.api_port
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
        let running = self.status.get_untracked().running();
        let path = if running {
            "/api/v1/core/stop"
        } else {
            "/api/v1/core/start"
        };
        self.request(path, json!({}), move |status| {
            self.set_status(status);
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
            self.fail("配置标识无效");
            return;
        }
        self.request(
            format!("/api/v1/profiles/{id}/activate"),
            json!({}),
            move |status| {
                self.set_status(status);
                self.message.set("已切换订阅".into());
            },
        );
    }

    pub fn open(self, url: impl Into<String>) {
        let url = url.into();
        self.owner.run(|| {
            spawn(async move {
                if open_url(&url).await {
                    self.message.set(String::new());
                } else {
                    self.fail("无法打开，请检查系统配置");
                }
            });
        });
    }

    pub fn open_link(self, url: String) {
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            self.fail("登录链接无效");
            return;
        }
        self.owner.run(|| {
            spawn(async move {
                self.report(if open_url(url).await {
                    Ok("已打开 Tailscale 登录页面")
                } else {
                    Err("无法打开浏览器，请复制登录链接手动打开")
                });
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
                let current = self.status.get_untracked().selected_node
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
                let current = self.status.get_untracked().selected_node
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
                    Err(e) => self.fail(format!("批量测速失败 · {e}")),
                }
            });
        });
    }

    pub fn refresh_logs(self) {
        if !is_desktop() || self.tab.get_untracked() != 6 || self.busy.get_untracked()
            || self.logs_paused.get_untracked() || self.logs_polling.get_untracked() {
            return;
        }
        let rev = self.revision.get_untracked();
        let (after, stream) = self.logs.with_untracked(|old| (
            old["lastId"].as_u64().unwrap_or(0), old["streamId"].as_str().map(str::to_owned),
        ));
        self.logs_polling.set(true);
        self.owner.run(|| spawn(async move {
            let path = format!("/api/v1/logs?tail=1&after={after}&limit={LOG_WINDOW}");
            let mut result = backend::get(&path).await;
            if after > 0 && result.as_ref().is_ok_and(|p| {
                p["streamId"].as_str() != stream.as_deref() || p["lastId"].as_u64().unwrap_or(0) < after
            }) {
                result = backend::get(&format!("/api/v1/logs?tail=1&limit={LOG_WINDOW}")).await;
            }
            self.logs_polling.set(false);
            if self.revision.get_untracked() != rev || self.tab.get_untracked() != 6
                || self.logs_paused.get_untracked() || self.busy.get_untracked() {
                return;
            }
            match result {
                Ok(page) => {
                    if !self.logs_error.get_untracked().is_empty() {
                        self.logs_error.set(String::new());
                    }
                    if self.logs.with_untracked(|old| ["streamId", "firstId", "lastId", "captureLevel", "fileDropped"]
                        .iter().any(|key| old[*key] != page[*key])) {
                        self.logs.update(|old| merge_logs(old, page));
                    }
                }
                Err(e) => self.logs_error.set(format!("日志刷新失败 · {e}")),
            }
        }));
    }

    pub fn refresh_connections(self) {
        if !is_desktop() {
            return;
        }
        self.owner.run(|| {
            spawn(async move {
                match backend::get("/api/v1/connections").await {
                    Ok(data) => {
                        if self.connections.with_untracked(|old| old != &data) {
                            self.connections.set(data);
                        }
                    }
                    Err(e) => self.fail(format!("读取连接失败 · {e}")),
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
                    Err(e) => self.fail(format!("断开连接失败 · {e}")),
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
                                        self.message.set(format!("已断开 {n} 条连接"));
                        self.refresh_connections();
                    }
                    Err(e) => self.fail(format!("断开全部连接失败 · {e}")),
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
                self.report(match set_clipboard_text(ip).await {
                    ClipboardWrite::Failed => Err("无法访问剪贴板"),
                    _ => Ok("已复制地址"),
                });
            });
        });
    }

    pub fn copy_text(self, label: &'static str, text: String) {
        self.owner.run(|| {
            spawn(async move {
                self.report(match set_clipboard_text(text).await {
                    ClipboardWrite::Failed => Err("无法访问剪贴板"),
                    _ => Ok(format!("已复制{label}")),
                });
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_logs_bound_rows_and_respect_clear_and_restart() {
        let mut data = Value::Null;
        let page = |stream: &str, first: usize, last: usize, from: usize| {
            let rows = (from..=last).map(|id| json!({"id": id})).collect::<Vec<_>>();
            json!({"streamId":stream, "firstId":first, "lastId":last, "entries":rows})
        };
        merge_logs(&mut data, page("a", 1, 3, 1));
        merge_logs(&mut data, page("a", 1, 4, 3));
        assert_eq!(data["entries"].as_array().unwrap().len(), 4);
        merge_logs(&mut data, page("a", 1, LOG_WINDOW + 4, 5));
        assert_eq!(data["entries"].as_array().unwrap().len(), LOG_WINDOW);
        assert_eq!(data["entries"][0]["id"], 5);
        merge_logs(&mut data, page("a", LOG_WINDOW + 5, LOG_WINDOW + 4, LOG_WINDOW + 5));
        assert_eq!(data["entries"], json!([]));
        merge_logs(&mut data, page("b", 1, 2, 1));
        merge_logs(&mut data, page("c", 1, 2, 2));
        assert_eq!(data["entries"], json!([{"id":2}]));
    }

    #[test]
    fn settings_draft_defaults_fill_missing_optional_fields() {
        let compact = json!({"mixedPort": 7890, "apiPort": 9090});
        assert_eq!(
            settings_draft_defaults(&pick(&compact)),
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
            settings_draft_defaults(&pick(&full)),
            (
                "debug".to_owned(),
                "https://example.com/ping".to_owned(),
                "1200".to_owned(),
            )
        );
        let blank = json!({"logLevel": " ", "delayTestUrl": "", "delayTestTimeout": null});
        assert_eq!(
            settings_draft_defaults(&pick(&blank)),
            (
                DEFAULT_LOG_LEVEL.to_owned(),
                DEFAULT_DELAY_URL.to_owned(),
                DEFAULT_DELAY_TIMEOUT.to_owned(),
            )
        );
    }
}
