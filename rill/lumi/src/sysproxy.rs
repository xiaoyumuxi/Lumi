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

// Preserve the registry type and exact bytes (including empty, unterminated
// or non-REG_SZ values). None means absent, never a query failure.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RegistryValue {
    kind: u32,
    data: Vec<u8>,
}

type Values = [Option<RegistryValue>; 3];

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegistrySnapshot {
    original: Values,
    applied: Values,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSnapshot {
    pub services: Vec<ServiceSnapshot>,
    pub port: u16,
    registry: Option<RegistrySnapshot>,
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

#[cfg(any(windows, test))]
mod registry {
    use super::*;

    // Enable last; undo in reverse so a disabled proxy stays disabled while
    // its original endpoint is being restored.
    const SERVER: usize = 0;
    const BYPASS: usize = 1;
    const ENABLE: usize = 2;
    const NAMES: [&str; 3] = ["ProxyServer", "ProxyOverride", "ProxyEnable"];

    pub(super) trait Registry {
        fn read(&self, name: &str) -> Result<Option<RegistryValue>, String>;
        fn write(&self, name: &str, value: Option<&RegistryValue>) -> Result<(), String>;
        fn refresh(&self) -> Result<(), String>;

        fn snapshot(&self) -> Result<Values, String> {
            let [server, bypass, enable] = NAMES;
            Ok([self.read(server)?, self.read(bypass)?, self.read(enable)?])
        }
    }

    fn string(value: &str) -> RegistryValue {
        RegistryValue {
            kind: 1, // REG_SZ
            data: value
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect(),
        }
    }

    // Check just before each write, including on retry. A replacement
    // endpoint and its enabled bit belong together; bypass is independent.
    fn unchanged(key: &impl Registry, expected: &Values, i: usize) -> Result<bool, String> {
        if i == BYPASS {
            return Ok(key.read(NAMES[i])? == expected[i]);
        }
        Ok(key.read(NAMES[SERVER])? == expected[SERVER]
            && key.read(NAMES[ENABLE])? == expected[ENABLE])
    }

    // Also used for failed applies. Track each successful undo so a retry
    // after partial failure compares against the actual intermediate state.
    fn undo(key: &impl Registry, target: &Values, applied: &mut Values) -> Result<(), String> {
        let mut errors = Vec::new();
        for i in (0..NAMES.len()).rev() {
            if applied[i] == target[i] {
                continue;
            }
            match unchanged(key, applied, i) {
                Ok(true) => match key.write(NAMES[i], target[i].as_ref()) {
                    Ok(()) => applied[i] = target[i].clone(),
                    Err(e) => errors.push(e),
                },
                Ok(false) => continue,
                Err(e) => errors.push(e),
            }
        }
        if let Err(e) = key.refresh() {
            errors.push(e);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    pub(super) fn apply(
        key: &impl Registry,
        guard: &mut Option<SavedSnapshot>,
        port: u16,
    ) -> Result<(), String> {
        let before = key.snapshot()?;
        if let Some(previous) = guard.as_ref().and_then(|s| s.registry.as_ref())
            && previous.applied != before
        {
            return Err("系统代理已被外部修改，未覆盖当前设置".into());
        }
        let desired = [
            Some(string(&format!("127.0.0.1:{port}"))),
            before[BYPASS].clone().or_else(|| Some(string("<local>"))),
            Some(RegistryValue {
                kind: 4,
                data: 1u32.to_le_bytes().to_vec(),
            }), // REG_DWORD
        ];
        let mut applied = before.clone();
        let result = (|| {
            for (i, name) in NAMES.iter().enumerate() {
                if desired[i] != before[i] {
                    if !unchanged(key, &applied, i)? {
                        return Err(format!("{name} 已被外部修改，未覆盖当前设置"));
                    }
                    key.write(name, desired[i].as_ref())?;
                    applied[i] = desired[i].clone();
                }
            }
            key.refresh()
        })();
        let result = match result {
            Ok(()) => Ok(()),
            Err(error) => {
                if applied == before {
                    return Err(error);
                }
                match undo(key, &before, &mut applied) {
                    Ok(()) => return Err(error),
                    Err(rollback) => Err(format!("{error}; 回滚系统代理失败: {rollback}")),
                }
            }
        };
        // Keep the first baseline through port changes and failed rollbacks.
        // clear()/Drop can retry any remaining writes or WinINet refresh.
        let saved = guard.get_or_insert_with(|| SavedSnapshot {
            services: Vec::new(),
            port,
            registry: None,
        });
        if let Some(previous) = &mut saved.registry {
            previous.applied = applied;
        } else {
            saved.registry = Some(RegistrySnapshot {
                original: before,
                applied,
            });
        }
        if result.is_ok() {
            saved.port = port;
        }
        result
    }

    pub(super) fn restore(
        key: &impl Registry,
        guard: &mut Option<SavedSnapshot>,
    ) -> Result<(), String> {
        let saved = guard
            .as_mut()
            .and_then(|s| s.registry.as_mut())
            .ok_or("没有需要还原的系统代理快照")?;
        undo(key, &saved.original, &mut saved.applied)?;
        *guard = None;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::cell::{Cell, RefCell};

        #[derive(Default)]
        struct Fake {
            values: RefCell<Values>,
            fail_read: Cell<bool>,
            fail_writes: RefCell<Vec<usize>>,
            writes: Cell<usize>,
            fail_refresh: Cell<bool>,
        }

        impl Registry for Fake {
            fn read(&self, name: &str) -> Result<Option<RegistryValue>, String> {
                if self.fail_read.get() {
                    return Err(format!("read {name}"));
                }
                Ok(self.values.borrow()[NAMES.iter().position(|n| *n == name).unwrap()].clone())
            }

            fn write(&self, name: &str, value: Option<&RegistryValue>) -> Result<(), String> {
                self.writes.set(self.writes.get() + 1);
                if self.fail_writes.borrow().contains(&self.writes.get()) {
                    return Err(format!("write {name}"));
                }
                self.values.borrow_mut()[NAMES.iter().position(|n| *n == name).unwrap()] =
                    value.cloned();
                Ok(())
            }

            fn refresh(&self) -> Result<(), String> {
                if self.fail_refresh.replace(false) {
                    Err("refresh".into())
                } else {
                    Ok(())
                }
            }
        }

        #[test]
        fn restores_absence_raw_types_and_unicode_across_port_changes() {
            for original in [
                Values::default(),
                [
                    Some(RegistryValue {
                        kind: 2,
                        data: string(" 代理 服务器; %HOST% ").data,
                    }),
                    Some(string("*.局域网; <local>; example.org ")),
                    Some(RegistryValue {
                        kind: 4,
                        data: vec![0; 4],
                    }),
                ],
                [
                    Some(RegistryValue {
                        kind: 3,
                        data: vec![],
                    }),
                    Some(string("")),
                    None,
                ],
            ] {
                let key = Fake::default();
                key.values.replace(original.clone());
                let mut guard = None;
                apply(&key, &mut guard, 7890).unwrap();
                apply(&key, &mut guard, 7891).unwrap();
                let current = key.snapshot().unwrap();
                assert_eq!(current[SERVER], Some(string("127.0.0.1:7891")));
                assert_eq!(
                    current[BYPASS],
                    original[BYPASS].clone().or_else(|| Some(string("<local>")))
                );
                assert_eq!(current[ENABLE].as_ref().unwrap().data, [1, 0, 0, 0]);
                restore(&key, &mut guard).unwrap();
                assert_eq!(key.snapshot().unwrap(), original);
                assert!(guard.is_none());
            }
        }

        #[test]
        fn preserves_external_edits_and_does_not_disable_a_replacement() {
            let key = Fake::default();
            let mut guard = None;
            apply(&key, &mut guard, 7890).unwrap();
            key.values.borrow_mut()[BYPASS] = Some(string("用户 例外"));
            restore(&key, &mut guard).unwrap();
            assert_eq!(
                key.snapshot().unwrap(),
                [None, Some(string("用户 例外")), None]
            );
            apply(&key, &mut guard, 7890).unwrap();
            key.values.borrow_mut()[SERVER] = Some(string("custom:8080"));
            let edited = key.snapshot().unwrap();
            assert!(apply(&key, &mut guard, 7891).is_err());
            restore(&key, &mut guard).unwrap();
            assert_eq!(key.snapshot().unwrap(), edited);
        }

        #[test]
        fn read_errors_never_mean_absent_and_write_errors_roll_back() {
            let key = Fake::default();
            let mut guard = None;
            key.fail_read.set(true);
            assert!(
                apply(&key, &mut guard, 7890)
                    .unwrap_err()
                    .contains("read ProxyServer")
            );
            assert_eq!(key.writes.get(), 0);
            for i in 1..=3 {
                let key = Fake::default();
                key.fail_writes.replace(vec![i]);
                let error = apply(&key, &mut guard, 7890).unwrap_err();
                assert!(error.contains(NAMES[i - 1]));
                assert!(guard.is_none());
                assert_eq!(key.snapshot().unwrap(), Values::default());
            }
        }

        #[test]
        fn failed_repoint_restores_active_port_and_retains_original_snapshot() {
            let key = Fake::default();
            let mut guard = None;
            apply(&key, &mut guard, 7890).unwrap();
            let active = key.snapshot().unwrap();
            key.fail_refresh.set(true);
            assert!(
                apply(&key, &mut guard, 7891)
                    .unwrap_err()
                    .contains("refresh")
            );
            assert_eq!(key.snapshot().unwrap(), active);
            assert_eq!(guard.as_ref().unwrap().port, 7890);
            restore(&key, &mut guard).unwrap();
            assert_eq!(key.snapshot().unwrap(), Values::default());
        }

        #[test]
        fn partial_rollback_and_restore_failures_remain_retryable() {
            let key = Fake::default();
            let mut guard = None;
            key.fail_writes.replace(vec![3, 5]);
            let error = apply(&key, &mut guard, 7890).unwrap_err();
            assert!(error.contains("ProxyEnable") && error.contains("ProxyServer"));
            assert!(guard.is_some());
            restore(&key, &mut guard).unwrap();
            assert_eq!(key.snapshot().unwrap(), Values::default());
            apply(&key, &mut guard, 7890).unwrap();
            key.fail_writes.replace(vec![key.writes.get() + 3]);
            assert!(
                restore(&key, &mut guard)
                    .unwrap_err()
                    .contains("ProxyServer")
            );
            assert!(guard.is_some());
            key.fail_refresh.set(true);
            assert!(restore(&key, &mut guard).is_err());
            assert!(guard.is_some());
            restore(&key, &mut guard).unwrap();
            assert!(guard.is_none());
            assert_eq!(key.snapshot().unwrap(), Values::default());
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::{registry::Registry, *};
    use std::{
        ffi::c_void,
        io,
        ptr::{null, null_mut},
    };

    type HKey = *mut c_void;
    const HKEY_CURRENT_USER: HKey = -2147483647isize as HKey;
    const KEY_QUERY_VALUE: u32 = 1;
    const KEY_SET_VALUE: u32 = 2;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_MORE_DATA: u32 = 234;
    const REG_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            root: HKey,
            path: *const u16,
            options: u32,
            access: u32,
            key: *mut HKey,
        ) -> u32;
        fn RegCloseKey(key: HKey) -> u32;
        fn RegQueryValueExW(
            key: HKey,
            name: *const u16,
            reserved: *const u32,
            kind: *mut u32,
            data: *mut u8,
            size: *mut u32,
        ) -> u32;
        fn RegSetValueExW(
            key: HKey,
            name: *const u16,
            reserved: u32,
            kind: u32,
            data: *const u8,
            size: u32,
        ) -> u32;
        fn RegDeleteValueW(key: HKey, name: *const u16) -> u32;
    }

    #[link(name = "wininet")]
    unsafe extern "system" {
        fn InternetSetOptionW(
            internet: *mut c_void,
            option: u32,
            buffer: *mut c_void,
            length: u32,
        ) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn error(operation: &str, name: &str, status: u32) -> String {
        format!(
            "{operation} {name}: {}",
            io::Error::from_raw_os_error(status as i32)
        )
    }

    struct Key(HKey);
    impl Key {
        fn open() -> Result<Self, String> {
            let mut key = null_mut();
            // SAFETY: the path is NUL-terminated and key is a writable out parameter.
            let status = unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    wide(REG_KEY).as_ptr(),
                    0,
                    KEY_QUERY_VALUE | KEY_SET_VALUE,
                    &mut key,
                )
            };
            if status != 0 {
                return Err(error("RegOpenKeyExW", REG_KEY, status));
            }
            Ok(Self(key))
        }
    }

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: this is the sole owner of a successfully opened key.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    impl Registry for Key {
        fn read(&self, name: &str) -> Result<Option<RegistryValue>, String> {
            let mut data = vec![0u8; 256];
            let mut kind = 0;
            loop {
                let mut size = data.len() as u32;
                // SAFETY: data has size writable bytes, and name lives through the call.
                let status = unsafe {
                    RegQueryValueExW(
                        self.0,
                        wide(name).as_ptr(),
                        null(),
                        &mut kind,
                        data.as_mut_ptr(),
                        &mut size,
                    )
                };
                match status {
                    0 => {
                        data.truncate(size as usize);
                        return Ok(Some(RegistryValue { kind, data }));
                    }
                    ERROR_FILE_NOT_FOUND => return Ok(None),
                    ERROR_MORE_DATA if size as usize > data.len() => data.resize(size as usize, 0),
                    _ => return Err(error("RegQueryValueExW", name, status)),
                }
            }
        }

        fn write(&self, name: &str, value: Option<&RegistryValue>) -> Result<(), String> {
            // SAFETY: buffers live through the call. Values come from a DWORD-sized
            // registry read or a short, NUL-terminated local proxy setting.
            let (op, status) = unsafe {
                match value {
                    Some(v) => (
                        "RegSetValueExW",
                        RegSetValueExW(
                            self.0,
                            wide(name).as_ptr(),
                            0,
                            v.kind,
                            v.data.as_ptr(),
                            v.data.len() as u32,
                        ),
                    ),
                    None => (
                        "RegDeleteValueW",
                        RegDeleteValueW(self.0, wide(name).as_ptr()),
                    ),
                }
            };
            if status == 0 || (value.is_none() && status == ERROR_FILE_NOT_FOUND) {
                Ok(())
            } else {
                Err(error(op, name, status))
            }
        }

        fn refresh(&self) -> Result<(), String> {
            // INTERNET_OPTION_SETTINGS_CHANGED and INTERNET_OPTION_REFRESH.
            for option in [39, 37] {
                // SAFETY: WinINet accepts null handles and buffers for these options.
                if unsafe { InternetSetOptionW(null_mut(), option, null_mut(), 0) } == 0 {
                    return Err(format!(
                        "InternetSetOptionW({option}): {}",
                        io::Error::last_os_error()
                    ));
                }
            }
            Ok(())
        }
    }

    pub fn apply(guard: &mut Option<SavedSnapshot>, port: u16) -> Result<(), String> {
        registry::apply(&Key::open()?, guard, port)
    }

    pub fn restore(guard: &mut Option<SavedSnapshot>) -> Result<(), String> {
        registry::restore(&Key::open()?, guard)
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
