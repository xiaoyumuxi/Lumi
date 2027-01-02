//! One snapshot per network service and protocol. networksetup's endpoint
//! setters also enable the proxy, even for an endpoint saved while disabled.
use super::{SavedSnapshot, parse_network_services};

#[cfg(test)]
mod tests;

type NetworkSetup<'a> = dyn FnMut(&[&str]) -> Result<String, String> + 'a;
const KINDS: [&str; 3] = ["webproxy", "securewebproxy", "socksfirewallproxy"];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    enabled: bool,
    server: String,
    port: u16,
}

impl State {
    fn local(port: u16) -> Self {
        Self {
            enabled: true,
            server: "127.0.0.1".into(),
            port,
        }
    }

    fn parse(output: &str) -> Result<Self, String> {
        let field = |key: &str| {
            output
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case(key))
                .map(|(_, value)| value.trim())
                .ok_or_else(|| format!("networksetup 缺少 {key}"))
        };
        let enabled = match field("Enabled")?.to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" | "on" => true,
            "no" | "false" | "0" | "off" => false,
            _ => return Err("无法读取系统代理开关".into()),
        };
        let server = field("Server")?.to_string();
        let port = field("Port")?.parse().map_err(|_| "无法读取系统代理端口")?;
        if enabled && (server.is_empty() || port == 0) {
            return Err("无法读取已启用的系统代理地址".into());
        }
        Ok(Self {
            enabled,
            server,
            port,
        })
    }

    fn read(setup: &mut NetworkSetup, service: &str, kind: &str) -> Result<Self, String> {
        Self::parse(&setup(&[&format!("-get{kind}"), service])?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Proxy {
    service: String,
    kind: &'static str,
    original: State,
    applied: State,
}

impl Proxy {
    fn unchanged(&self, setup: &mut NetworkSetup) -> Result<bool, String> {
        Ok(State::read(setup, &self.service, self.kind)? == self.applied)
    }

    fn write(&mut self, setup: &mut NetworkSetup, target: State) -> Result<(), String> {
        let set = format!("-set{}", self.kind);
        let enabled = target.enabled;
        if !target.server.is_empty()
            && target.port != 0
            && (self.applied.server != target.server || self.applied.port != target.port)
        {
            setup(&[
                &set,
                &self.service,
                &target.server,
                &target.port.to_string(),
            ])?;
            // Keep the intermediate state if the following disable fails.
            self.applied = target;
            self.applied.enabled = true;
        }
        if self.applied.enabled != enabled {
            let flag = if enabled { "on" } else { "off" };
            setup(&[&format!("{set}state"), &self.service, flag])?;
            self.applied.enabled = enabled;
        }
        Ok(())
    }

    fn restore(&mut self, setup: &mut NetworkSetup) -> Result<(), String> {
        // Someone may have switched providers or turned off just one protocol.
        if self.applied != self.original && self.unchanged(setup)? {
            self.write(setup, self.original.clone())?;
        }
        Ok(())
    }
}

fn capture(setup: &mut NetworkSetup, port: u16) -> Result<SavedSnapshot, String> {
    let services = parse_network_services(&setup(&["-listallnetworkservices"])?);
    if services.is_empty() {
        return Err("未找到可用的网络服务".into());
    }
    let mut proxies = Vec::new();
    for service in services {
        for kind in KINDS {
            let applied = State::read(setup, &service, kind)?;
            let mut original = applied.clone();
            // The worker already owns this listener. A prior Lumi session may
            // have left it enabled, but it will be gone when the worker exits.
            if original == State::local(port) {
                original.enabled = false;
            }
            proxies.push(Proxy {
                service: service.clone(),
                kind,
                original,
                applied,
            });
        }
    }
    Ok(SavedSnapshot {
        proxies,
        port,
        registry: None,
    })
}

pub(super) fn apply(
    guard: &mut Option<SavedSnapshot>,
    port: u16,
    setup: &mut NetworkSetup,
) -> Result<(), String> {
    let saved = match guard {
        Some(saved) => saved,
        None => guard.insert(capture(setup, port)?),
    };
    let target = State::local(port);
    for proxy in &mut saved.proxies {
        let result = match proxy.unchanged(setup) {
            Ok(true) => proxy.write(setup, target.clone()),
            Ok(false) => Err("系统代理已被外部修改，未覆盖当前设置".into()),
            Err(e) => Err(e),
        };
        if let Err(error) = result {
            return match restore(guard, setup) {
                Ok(()) => Err(error),
                Err(rollback) => Err(format!("{error}; 回滚系统代理失败: {rollback}")),
            };
        }
    }
    saved.port = port;
    Ok(())
}

pub(super) fn restore(
    guard: &mut Option<SavedSnapshot>,
    setup: &mut NetworkSetup,
) -> Result<(), String> {
    let Some(saved) = guard else { return Ok(()) };
    let mut errors = Vec::new();
    for proxy in &mut saved.proxies {
        if let Err(error) = proxy.restore(setup) {
            errors.push(format!("{}: {error}", proxy.kind));
        }
    }
    if !errors.is_empty() {
        // Keep the snapshot so a subsequent stop or Drop can retry.
        return Err(errors.join("; "));
    }
    *guard = None;
    Ok(())
}
