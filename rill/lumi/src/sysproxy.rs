//! System proxy integration for macOS (`networksetup`) and Windows (WinINet
//! registry settings). Other platforms report unsupported.
//!
//! `LUMI_SYSPROXY_DRY_RUN=1` runs the real state machine and port validation
//! while recording a simulated snapshot and never touches host settings.

use std::sync::Mutex;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ProxyState {
    pub enabled: bool,
    pub server: String,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceSnapshot {
    pub name: String,
    pub web: ProxyState,
    pub secure: ProxyState,
    pub socks: ProxyState,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RegistrySnapshot {
    pub enable: Option<u32>,
    pub server: Option<String>,
    pub override_value: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSnapshot {
    pub services: Vec<ServiceSnapshot>,
    pub port: u16,
    pub registry: Option<RegistrySnapshot>,
}

/// Parse `networksetup -listallnetworkservices` output: skip the leading
/// explanation, disabled (`*`) entries and virtual VPN/utun services.
#[cfg(any(target_os = "macos", test))]
pub fn parse_network_services(output: &str) -> Vec<String> {
    output
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|name| {
            if name.is_empty() || name.starts_with('*') {
                return false;
            }
            let lower = name.to_ascii_lowercase();
            ![
                "vpn",
                "utun",
                "tun",
                "tailscale",
                "wireguard",
                "ipsec",
                "ppp",
                "ikev2",
                "l2tp",
                "bridge",
                "zerotier",
            ]
            .iter()
            .any(|word| lower.contains(word))
        })
        .map(str::to_string)
        .collect()
}

/// Parse `networksetup -getwebproxy`-style output into a proxy state.
#[cfg(any(target_os = "macos", test))]
pub fn parse_proxy_state(output: &str) -> ProxyState {
    let mut state = ProxyState::default();
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "enabled" => {
                state.enabled = matches!(
                    value.to_ascii_lowercase().as_str(),
                    "yes" | "true" | "1" | "on"
                );
            }
            "server" => state.server = value.to_string(),
            "port" => state.port = value.parse().unwrap_or(0),
            _ => {}
        }
    }
    state
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

fn dry_snapshot(port: u16) -> SavedSnapshot {
    let state = ProxyState {
        enabled: false,
        server: String::new(),
        port: 0,
    };
    SavedSnapshot {
        services: vec![ServiceSnapshot {
            name: "Wi-Fi".into(),
            web: state.clone(),
            secure: state.clone(),
            socks: state,
        }],
        port,
        registry: None,
    }
}

pub struct SysProxyManager {
    snapshot: Mutex<Option<SavedSnapshot>>,
    dry_run: bool,
}

impl SysProxyManager {
    pub fn new() -> Self {
        Self {
            snapshot: Mutex::new(None),
            dry_run: env_flag("LUMI_SYSPROXY_DRY_RUN"),
        }
    }

    #[allow(dead_code)]
    pub fn with_dry_run(dry_run: bool) -> Self {
        Self {
            snapshot: Mutex::new(None),
            dry_run,
        }
    }

    pub fn is_supported(&self) -> bool {
        cfg!(any(target_os = "macos", target_os = "windows"))
    }

    #[allow(dead_code)]
    pub fn platform(&self) -> &'static str {
        if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else {
            "other"
        }
    }

    pub fn is_active(&self) -> bool {
        self.snapshot
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }

    pub fn apply(&self, mixed_port: u16) -> Result<(), String> {
        if mixed_port == 0 {
            return Err("无效的系统代理端口".into());
        }
        if !self.dry_run && !self.is_supported() {
            return Err("当前平台不支持系统代理".into());
        }
        let mut guard = self
            .snapshot
            .lock()
            .map_err(|_| "无法锁定系统代理状态".to_string())?;
        if self.dry_run {
            match guard.as_mut() {
                Some(saved) => saved.port = mixed_port,
                None => *guard = Some(dry_snapshot(mixed_port)),
            }
            return Ok(());
        }
        platform::apply(&mut guard, mixed_port)
    }

    pub fn clear(&self) -> Result<(), String> {
        if !self.dry_run && !self.is_supported() {
            return Ok(());
        }
        let mut guard = self
            .snapshot
            .lock()
            .map_err(|_| "无法锁定系统代理状态".to_string())?;
        if guard.is_none() {
            return Ok(());
        }
        if self.dry_run {
            *guard = None;
            return Ok(());
        }
        platform::restore(&mut guard)
    }
}

impl Default for SysProxyManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::process::Command;

    const NETWORKSETUP: &str = "/usr/sbin/networksetup";

    fn run(args: &[&str]) -> Result<(), String> {
        let output = Command::new(NETWORKSETUP)
            .args(args)
            .output()
            .map_err(|e| format!("执行 networksetup 失败: {e}"))?;
        if !output.status.success() {
            return Err(format!("networksetup {} 失败", args.first().unwrap_or(&"")));
        }
        Ok(())
    }

    fn query(args: &[&str]) -> Result<String, String> {
        let output = Command::new(NETWORKSETUP)
            .args(args)
            .output()
            .map_err(|e| format!("执行 networksetup 失败: {e}"))?;
        if !output.status.success() {
            return Err(format!("networksetup {} 失败", args.first().unwrap_or(&"")));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn apply_kind(service: &str, kind: Kind, server: &str, port: u16) -> Result<(), String> {
        match kind {
            Kind::Http => {
                run(&["-setwebproxy", service, server, &port.to_string()])?;
                run(&["-setwebproxystate", service, "on"])
            }
            Kind::Https => {
                run(&["-setsecurewebproxy", service, server, &port.to_string()])?;
                run(&["-setsecurewebproxystate", service, "on"])
            }
            Kind::Socks => {
                run(&["-setsocksfirewallproxy", service, server, &port.to_string()])?;
                run(&["-setsocksfirewallproxystate", service, "on"])
            }
        }
    }

    fn disable_kind(service: &str, kind: Kind) -> Result<(), String> {
        match kind {
            Kind::Http => run(&["-setwebproxystate", service, "off"]),
            Kind::Https => run(&["-setsecurewebproxystate", service, "off"]),
            Kind::Socks => run(&["-setsocksfirewallproxystate", service, "off"]),
        }
    }

    #[derive(Clone, Copy)]
    enum Kind {
        Http,
        Https,
        Socks,
    }

    fn restore_state(service: &str, kind: Kind, state: &ProxyState) -> Result<(), String> {
        if state.enabled && !state.server.is_empty() && state.port != 0 {
            apply_kind(service, kind, &state.server, state.port)
        } else {
            disable_kind(service, kind)
        }
    }

    fn read_state(service: &str, kind: Kind) -> Result<ProxyState, String> {
        let flag = match kind {
            Kind::Http => "-getwebproxy",
            Kind::Https => "-getsecurewebproxy",
            Kind::Socks => "-getsocksfirewallproxy",
        };
        Ok(parse_proxy_state(&query(&[flag, service])?))
    }

    fn restore_services(services: &[ServiceSnapshot]) -> Result<(), String> {
        let mut first_error = None;
        for svc in services {
            for (kind, state) in [
                (Kind::Http, &svc.web),
                (Kind::Https, &svc.secure),
                (Kind::Socks, &svc.socks),
            ] {
                if let Err(e) = restore_state(&svc.name, kind, state) {
                    first_error.get_or_insert(e);
                }
            }
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn apply(guard: &mut Option<SavedSnapshot>, port: u16) -> Result<(), String> {
        if let Some(saved) = guard.as_mut() {
            // Already active: re-point the existing saved snapshot at the new port.
            for svc in &saved.services {
                for kind in [Kind::Http, Kind::Https, Kind::Socks] {
                    if let Err(e) = apply_kind(&svc.name, kind, "127.0.0.1", port) {
                        let _ = restore_services(&saved.services);
                        *guard = None;
                        return Err(e);
                    }
                }
            }
            saved.port = port;
            return Ok(());
        }
        let listing = query(&["-listallnetworkservices"])?;
        let services = parse_network_services(&listing);
        if services.is_empty() {
            return Err("未找到可用的网络服务".into());
        }
        let mut snapshots = Vec::new();
        for service in &services {
            snapshots.push(ServiceSnapshot {
                name: service.clone(),
                web: read_state(service, Kind::Http)?,
                secure: read_state(service, Kind::Https)?,
                socks: read_state(service, Kind::Socks)?,
            });
        }
        for svc in &snapshots {
            for kind in [Kind::Http, Kind::Https, Kind::Socks] {
                if let Err(e) = apply_kind(&svc.name, kind, "127.0.0.1", port) {
                    let _ = restore_services(&snapshots);
                    return Err(e);
                }
            }
        }
        *guard = Some(SavedSnapshot {
            services: snapshots,
            port,
            registry: None,
        });
        Ok(())
    }

    pub fn restore(guard: &mut Option<SavedSnapshot>) -> Result<(), String> {
        let snapshot = guard.take().ok_or("没有需要还原的系统代理快照")?;
        restore_services(&snapshot.services)
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use std::process::Command;

    const REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    #[link(name = "wininet")]
    unsafe extern "system" {
        fn InternetSetOptionW(
            internet: *mut core::ffi::c_void,
            option: u32,
            buffer: *mut core::ffi::c_void,
            length: u32,
        ) -> i32;
    }

    fn refresh_wininet() {
        // SAFETY: WinINet accepts NULL handles/buffers for global refresh.
        unsafe {
            InternetSetOptionW(
                std::ptr::null_mut(),
                39, // INTERNET_OPTION_SETTINGS_CHANGED
                std::ptr::null_mut(),
                0,
            );
            InternetSetOptionW(
                std::ptr::null_mut(),
                37, // INTERNET_OPTION_REFRESH
                std::ptr::null_mut(),
                0,
            );
        }
    }

    fn query_value(name: &str) -> Option<String> {
        let output = Command::new("reg")
            .args(["query", REG_KEY, "/v", name])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix(name) {
                let mut parts = rest.split_whitespace();
                let _kind = parts.next()?;
                return parts.next().map(str::to_string);
            }
        }
        None
    }

    fn set_string(name: &str, value: &str) {
        let _ = Command::new("reg")
            .args([
                "add", REG_KEY, "/v", name, "/t", "REG_SZ", "/d", value, "/f",
            ])
            .status();
    }

    fn set_dword(name: &str, value: u32) {
        let _ = Command::new("reg")
            .args([
                "add",
                REG_KEY,
                "/v",
                name,
                "/t",
                "REG_DWORD",
                "/d",
                &value.to_string(),
                "/f",
            ])
            .status();
    }

    fn delete_value(name: &str) {
        let _ = Command::new("reg")
            .args(["delete", REG_KEY, "/v", name, "/f"])
            .status();
    }

    fn parse_dword(raw: &str) -> Option<u32> {
        let raw = raw.trim().to_ascii_lowercase();
        if let Some(hex) = raw.strip_prefix("0x") {
            u32::from_str_radix(hex, 16).ok()
        } else {
            raw.parse().ok()
        }
    }

    pub fn apply(guard: &mut Option<SavedSnapshot>, port: u16) -> Result<(), String> {
        if guard.is_none() {
            let registry = RegistrySnapshot {
                enable: query_value("ProxyEnable").as_deref().and_then(parse_dword),
                server: query_value("ProxyServer"),
                override_value: query_value("ProxyOverride"),
            };
            *guard = Some(SavedSnapshot {
                services: Vec::new(),
                port,
                registry: Some(registry),
            });
        }
        let server = format!("127.0.0.1:{port}");
        set_string("ProxyServer", &server);
        set_dword("ProxyEnable", 1);
        if query_value("ProxyOverride").is_none() {
            set_string("ProxyOverride", "<local>");
        }
        if let Some(saved) = guard.as_mut() {
            saved.port = port;
        }
        refresh_wininet();
        Ok(())
    }

    pub fn restore(guard: &mut Option<SavedSnapshot>) -> Result<(), String> {
        let snapshot = guard.take().ok_or("没有需要还原的系统代理快照")?;
        let registry = snapshot.registry.unwrap_or_default();
        match registry.enable {
            Some(value) => set_dword("ProxyEnable", value),
            None => delete_value("ProxyEnable"),
        }
        match registry.server {
            Some(value) => set_string("ProxyServer", &value),
            None => delete_value("ProxyServer"),
        }
        match registry.override_value {
            Some(value) => set_string("ProxyOverride", &value),
            None => delete_value("ProxyOverride"),
        }
        refresh_wininet();
        Ok(())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    use super::*;

    pub fn apply(_guard: &mut Option<SavedSnapshot>, _port: u16) -> Result<(), String> {
        Err("当前平台不支持系统代理".into())
    }

    pub fn restore(_guard: &mut Option<SavedSnapshot>) -> Result<(), String> {
        Err("当前平台不支持系统代理".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_network_services_filters_disabled_and_virtual() {
        let output = "An asterisk (*) denotes that a network service is disabled.\n\
Wi-Fi\n\
*Bluetooth PAN\n\
Thunderbolt Ethernet\n\
Tailscale\n\
utun3\n\
My VPN\n\
USB 10/100/1000 LAN\n\
";
        assert_eq!(
            parse_network_services(output),
            vec![
                "Wi-Fi".to_string(),
                "Thunderbolt Ethernet".to_string(),
                "USB 10/100/1000 LAN".to_string()
            ]
        );
    }

    #[test]
    fn parse_proxy_state_handles_enabled_and_disabled() {
        let on = parse_proxy_state(
            "Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n",
        );
        assert_eq!(
            on,
            ProxyState {
                enabled: true,
                server: "127.0.0.1".into(),
                port: 7890
            }
        );
        let off = parse_proxy_state("Enabled: No\nServer: \nPort: 0\n");
        assert!(!off.enabled && off.server.is_empty() && off.port == 0);
    }

    #[test]
    fn dry_run_state_machine_is_side_effect_free() {
        let manager = SysProxyManager::with_dry_run(true);
        assert!(!manager.is_active());
        assert!(manager.apply(0).is_err());
        manager.apply(7890).unwrap();
        assert!(manager.is_active());
        manager.apply(7891).unwrap();
        assert!(manager.is_active());
        manager.clear().unwrap();
        assert!(!manager.is_active());
        manager.clear().unwrap();
        assert!(!manager.is_active());
    }

    #[test]
    fn support_matches_platform() {
        let manager = SysProxyManager::with_dry_run(true);
        let expected = cfg!(any(target_os = "macos", target_os = "windows"));
        assert_eq!(manager.is_supported(), expected);
        if !expected {
            let manager = SysProxyManager::with_dry_run(false);
            assert!(manager.apply(7890).is_err());
            assert!(!manager.is_active());
        }
    }
}
