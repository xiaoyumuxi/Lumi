//! What the desktop daemon and the Android core tell the UI, as types.
//!
//! Every field is optional on the wire: one that is missing or malformed reads
//! as its default instead of failing the whole document. `Option` is used where
//! "not reported" means something different from the default.
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use std::{collections::VecDeque, sync::LazyLock};

/// Format of the built-in profile that only connects to Tailscale.
pub const TAILSCALE: &str = "Tailscale";

/// Reads a document, falling back to its default when it is not an object.
pub fn read<T: DeserializeOwned + Default>(value: Value) -> T {
    T::deserialize(value).unwrap_or_default()
}

/// Like [`read`], copying only the fields the type has.
pub fn pick<T: DeserializeOwned + Default>(value: &Value) -> T {
    T::deserialize(value).unwrap_or_default()
}

fn lenient<'de, D: Deserializer<'de>, T: DeserializeOwned + Default>(d: D) -> Result<T, D::Error> {
    Value::deserialize(d).map(read)
}

/// A field that is left out of the document while it holds its default.
fn unset<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

macro_rules! document {
    ($(#[$meta:meta])* $name:ident {
        $($(#[$field_meta:meta])* $field:ident: $type:ty,)*
    } $(optional { $($(#[$option_meta:meta])* $option:ident: $option_type:ty,)* })?
      $(rest $rest:ident)?) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        pub struct $name {
            $($(#[$field_meta])* #[serde(deserialize_with = "lenient")] pub $field: $type,)*
            $($($(#[$option_meta])*
                #[serde(deserialize_with = "lenient", skip_serializing_if = "unset")]
                pub $option: $option_type,)*)?
            $(
                /// Fields without a type here, passed on unchanged.
                #[serde(flatten)]
                pub $rest: Map<String, Value>,
            )?
        }
    };
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CoreState {
    Stopped,
    Running,
    Restarting,
    Error,
    #[default]
    #[serde(other)]
    Unknown,
}

document! {
    /// The state of the core, the same document on every platform. Each core
    /// leaves out what does not apply to it.
    Status {
        core_state: CoreState,
        supervisor: String,
        engine: String,
        version: String,
        selected_node: String,
        tailscale_state: String,
        tailscale_only: bool,
        tailscale_exit_node: bool,
        warnings: Vec<String>,
    } optional {
        /// The daemon is running a command and this is the state before it.
        busy: bool,
        /// Changes with every stored change, for stale-command detection.
        revision: Option<Value>,
        mode: Option<String>,
        active_profile_id: Option<String>,
        settings: Option<Settings>,
        started_at: Option<u64>,
        restart_count: Option<u32>,
        worker_pid: Option<u32>,
        last_error: Option<String>,
        rule_count: Option<u64>,
        tailscale_embedded: Option<bool>,
        tailscale_socks_addr: Option<String>,
        upload_total: Option<u64>,
        download_total: Option<u64>,
        upload_speed: Option<u64>,
        download_speed: Option<u64>,
        /// Recent (upload, download) speeds, oldest first.
        samples: VecDeque<(u64, u64)>,
        network_health: Option<NetworkHealth>,
        active_connections: Option<u64>,
        active_inbound_tasks: Option<u64>,
        goroutines: Option<u64>,
        memory_bytes: Option<u64>,
        shards: Option<u64>,
        pool_size: Option<u64>,
        system_proxy_active: Option<bool>,
        allow_lan: Option<bool>,
        fake_ip: Option<bool>,
        dns_listen: Option<String>,
        tun_service: Option<TunService>,
        tun_active: Option<bool>,
        tun_pending: Option<bool>,
        tun_error: Option<String>,
    }
}

document! {
    /// A completed network diagnosis. Missing latencies are not zeroes.
    NetworkHealth {
        state: String,
        direct_ms: Option<u64>,
        vpn_ms: Option<u64>,
    }
}

impl NetworkHealth {
    /// Shared by the home screen and the Android service notification.
    pub fn warning(&self) -> Option<&'static str> {
        match self.state.as_str() {
            "local_slow" => Some("当前网络较慢，建议切换网络"),
            "local_offline" => Some("当前网络不可用，请检查网络连接"),
            "vpn_slow" => Some("VPN 线路较慢，建议切换节点"),
            "vpn_down" => Some("VPN 线路不可用，请切换节点"),
            "exit_down" => Some("经 Tailscale 出口访问公网失败，请检查或切换出口"),
            "exit_slow" => Some("经 Tailscale 出口访问公网较慢，请检查出口线路"),
            "exit_unknown" => Some("Tailscale 出口与本地网络检测异常，请检查连通性"),
            "forwarding_error" => Some("Lumi 无法连接内置 Tailscale 转发服务，请检查组网状态"),
            "unknown" => Some("连接异常，请检测连通性"),
            _ => None,
        }
    }
}

impl Status {
    pub fn running(&self) -> bool {
        self.core_state == CoreState::Running
    }
    /// The settings, empty when the core did not report any.
    pub fn settings(&self) -> &Settings {
        static NONE: LazyLock<Settings> = LazyLock::new(Settings::default);
        self.settings.as_ref().unwrap_or(&NONE)
    }
    /// The routing mode in effect, empty when unknown.
    pub fn mode(&self) -> &str {
        self.mode
            .as_deref()
            .filter(|mode| !mode.is_empty())
            .or(self.settings().mode.as_deref())
            .unwrap_or_default()
    }
}

document! {
    /// The stored settings the UI shows. Credentials are never part of it.
    Settings {} optional {
        mode: Option<String>,
        active_profile_id: Option<String>,
        auto_switch: Option<bool>,
        backup_node: Option<String>,
        direct_fallback: Option<bool>,
        system_proxy: Option<bool>,
        allow_lan: Option<bool>,
        tun_mode: Option<bool>,
        fake_ip: Option<bool>,
        mixed_port: Option<u16>,
        api_port: Option<u16>,
        log_level: Option<String>,
        delay_test_url: Option<String>,
        delay_test_timeout: Option<u64>,
        dns: Option<Dns>,
    } rest other
}

document! {
    Dns {} optional {
        #[serde(rename = "override")]
        enabled: Option<bool>,
        fake_ip_range: Option<String>,
        direct_server: Option<String>,
        remote_server: Option<String>,
        /// Lines, or a map from name to address(es).
        hosts: Option<Value>,
    }
}

document! {
    /// The privileged TUN service of the desktop app.
    TunService {} optional {
        platform: Option<String>,
        supported: Option<bool>,
        installed: Option<bool>,
        running: Option<bool>,
        privileged: Option<bool>,
        active: Option<bool>,
        pending: Option<bool>,
        can_one_click_install: Option<bool>,
        helper_binary: Option<String>,
        socket_path: Option<String>,
        message: Option<String>,
        error: Option<String>,
        install_hint: Option<String>,
        install_plan: Option<InstallPlan>,
    }
}

document! {
    InstallPlan {
        title: String,
        commands: Vec<String>,
        uninstall_commands: Vec<String>,
    }
}

document! {
    Profiles {} optional {
        active_profile_id: Option<String>,
        /// Absent until the core has reported the list.
        profiles: Option<Vec<Profile>>,
    }
}

document! {
    /// A subscription without its credentials.
    Profile {
        id: String,
        name: String,
        format: String,
        has_url: bool,
    } optional {
        kind: Option<String>,
        selected_node: Option<String>,
        rule_profile_id: Option<String>,
        nodes: Option<u64>,
        skipped: Option<u64>,
        used: Option<u64>,
        total: Option<u64>,
        expire: Option<u64>,
        updated: Option<u64>,
        auto_update: Option<bool>,
        interval_hours: Option<u64>,
        inject_tailscale: Option<bool>,
        inject_tailscale_override: Option<bool>,
        source_stats: Option<SourceStats>,
        /// The nodes themselves, where the page needs them.
        items: Option<Vec<ProfileNode>>,
    }
}

impl Profile {
    pub fn is_tailscale(&self) -> bool {
        self.format == TAILSCALE
    }
}

document! {
    /// What the original subscription contained.
    SourceStats {} optional {
        groups: Option<u64>,
        rule_sets: Option<u64>,
        rules: Option<u64>,
    }
}

document! {
    ProfileNode {
        name: String,
        protocol: String,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn network_health_wire_and_warnings() {
        assert!(read::<Status>(json!({})).network_health.is_none());
        let raw = json!({"state":"healthy", "directMs":12, "vpnMs":57});
        let status: Status = read(json!({"networkHealth":raw}));
        assert_eq!(serde_json::to_value(&status).unwrap()["networkHealth"], raw);
        let mut health = status.network_health.unwrap();
        assert_eq!(health.warning(), None);
        for (state, expected) in [
            ("local_slow", Some("当前网络较慢，建议切换网络")),
            ("local_offline", Some("当前网络不可用，请检查网络连接")),
            ("vpn_slow", Some("VPN 线路较慢，建议切换节点")),
            ("vpn_down", Some("VPN 线路不可用，请切换节点")),
            ("unknown", Some("连接异常，请检测连通性")),
            ("future", None),
            ("", None),
        ] {
            health.state = state.into();
            assert_eq!(health.warning(), expected);
        }
    }

    #[test]
    fn malformed_fields_do_not_hide_the_rest() {
        let status: Status = read(json!({
            "coreState": "running", "selectedNode": null, "startedAt": "soon",
            "uploadSpeed": 7, "settings": {"mode": "rule", "mixedPort": 70000},
        }));
        assert!(status.running());
        assert_eq!(status.selected_node, "");
        assert_eq!(status.started_at, None);
        assert_eq!(status.upload_speed, Some(7));
        assert_eq!(status.mode(), "rule");
        assert_eq!(status.settings().mixed_port, None);
        assert_eq!(read::<Status>(json!("no")), Status::default());
        let future: Status = read(json!({"coreState": "paused"}));
        assert_eq!(future.core_state, CoreState::Unknown);
    }

    #[test]
    fn absent_is_not_reported_as_off() {
        let out = serde_json::to_value(Settings::default()).unwrap();
        assert_eq!(out, json!({}));
        let status = serde_json::to_value(Status::default()).unwrap();
        assert!(status.get("tunActive").is_none());
        assert!(status.get("busy").is_none());
        let off: Settings = read(json!({"tunMode": false}));
        assert_eq!(
            serde_json::to_value(off).unwrap(),
            json!({"tunMode": false})
        );
    }

    #[test]
    fn settings_keep_fields_without_a_type() {
        let raw = json!({"mode": "rule", "rules": ["MATCH,PROXY"], "dns": {"override": true},
            "exitRoute": {"kind": "node"}});
        let settings: Settings = read(raw.clone());
        assert_eq!(settings.dns.as_ref().unwrap().enabled, Some(true));
        assert_eq!(serde_json::to_value(settings).unwrap(), raw);
    }
}
