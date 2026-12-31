//! Outbound pool: multiple loaded outbounds, atomic hot switching, policy
//! groups, and direct per-node delay probes.
use crate::{
    dispatch::Driver,
    outbound::{Outbound, model::NodeConfig},
    socks::{Host, Target},
    tracker::now_ms,
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    path::Path,
    sync::{Arc, OnceLock, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{self, ClientConfig, pki_types::ServerName},
};

pub const DEFAULT_DELAY_URL: &str = "https://www.gstatic.com/generate_204";
pub const DEFAULT_DELAY_TIMEOUT_MS: u64 = 5000;
const MAX_HISTORY: usize = 5;
const PROBE_CONCURRENCY: usize = 16;
const MAX_POOL_JSON: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupKind {
    Selector,
    UrlTest,
    Fallback,
}

impl GroupKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Selector => "Selector",
            Self::UrlTest => "UrlTest",
            Self::Fallback => "Fallback",
        }
    }

    pub fn parse(value: &str) -> Result<Self, &'static str> {
        let normalized: String = value
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .flat_map(char::to_lowercase)
            .collect();
        match normalized.as_str() {
            "selector" | "select" => Ok(Self::Selector),
            "urltest" => Ok(Self::UrlTest),
            "fallback" => Ok(Self::Fallback),
            _ => Err("invalid group kind"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DelaySample {
    pub time_ms: u64,
    pub delay_ms: u64,
    pub ok: bool,
    pub http_status: Option<u16>,
}

impl DelaySample {
    pub fn to_json(&self) -> Value {
        json!({
            "timeMs": self.time_ms,
            "delayMs": self.delay_ms,
            "ok": self.ok,
            "httpStatus": self.http_status,
        })
    }
}

pub struct PoolEntry {
    pub name: String,
    pub protocol: &'static str,
    pub udp: bool,
    pub driver: Arc<Outbound>,
    pub history: VecDeque<DelaySample>,
}

pub struct GroupEntry {
    pub name: String,
    pub kind: GroupKind,
    pub now: String,
    pub all: Vec<String>,
}

pub struct PoolState {
    primary: String,
    nodes: HashMap<String, PoolEntry>,
    order: Vec<String>,
    groups: HashMap<String, GroupEntry>,
    group_order: Vec<String>,
}

/// Clash-like node name validation, matching the Lumi control plane.
pub fn valid_node_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.trim() == name
        && name.chars().any(char::is_alphanumeric)
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '/' | '\\'
                        | '%'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        && !matches!(
            name.to_ascii_lowercase().as_str(),
            "global"
                | "direct"
                | "reject"
                | "reject-drop"
                | "pass"
                | "compatible"
                | "__proto__"
                | "prototype"
                | "constructor"
                | "tostring"
                | "valueof"
                | "hasownproperty"
        )
}

/// A named outbound.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub name: String,
    pub config: NodeConfig,
}

/// What to try when the selected node cannot be reached, and destinations
/// pinned to another exit. Nodes carry credentials.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Failover {
    pub auto_switch: bool,
    pub direct_fallback: bool,
    #[serde(default)]
    pub backup: Option<Node>,
    #[serde(default)]
    pub direct: Option<NodeConfig>,
    #[serde(default)]
    pub exit_route: Value,
    #[serde(default)]
    pub route_nodes: Vec<Node>,
}

/// The bounded startup document read through `--lumi-pool-stdin`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolDocument {
    primary: String,
    nodes: Vec<NodeSpec>,
    #[serde(default)]
    groups: Vec<GroupSpec>,
    #[serde(default)]
    routing: Option<Map<String, Value>>,
    #[serde(default)]
    pub failover: Option<Failover>,
    /// Read separately by the resolver.
    #[serde(default)]
    #[allow(dead_code)]
    dns: serde::de::IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeSpec {
    name: String,
    /// Decoded per node, so that one bad node does not take the others down.
    config: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupSpec {
    name: String,
    kind: String,
    all: Vec<String>,
    #[serde(default)]
    now: Option<String>,
}

impl PoolDocument {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        if raw.len() > MAX_POOL_JSON {
            return Err("pool document too large");
        }
        let doc: Self = serde_json::from_str(raw).map_err(|_| "invalid pool JSON")?;
        if doc.nodes.is_empty() || !valid_node_name(&doc.primary) {
            return Err("invalid pool primary");
        }
        let mut seen = std::collections::HashSet::new();
        for node in &doc.nodes {
            if !valid_node_name(&node.name) {
                return Err("invalid node name");
            }
            if !seen.insert(node.name.as_str()) {
                return Err("duplicate pool node");
            }
        }
        if !seen.contains(doc.primary.as_str()) {
            return Err("primary node not in pool");
        }
        for group in &doc.groups {
            if !valid_node_name(&group.name) {
                return Err("invalid group name");
            }
            GroupKind::parse(&group.kind)?;
        }
        Ok(doc)
    }

    pub fn primary(&self) -> &str {
        &self.primary
    }

    /// Configuration of the primary node, when it is well formed.
    pub fn primary_config(&self) -> Option<NodeConfig> {
        let node = self.nodes.iter().find(|n| n.name == self.primary)?;
        serde_json::from_value(node.config.clone()).ok()
    }

    pub fn build(self) -> Result<Arc<OutboundPool>, &'static str> {
        OutboundPool::from_document(self, NodeConfig::build)
    }
}

pub struct OutboundPool {
    state: Arc<RwLock<PoolState>>,
    router: crate::router::Router,
    selection: tokio::sync::watch::Sender<()>,
}

impl Clone for OutboundPool {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            router: self.router.clone(),
            selection: self.selection.clone(),
        }
    }
}

impl OutboundPool {
    pub fn new(
        primary: String,
        protocol: &'static str,
        udp: bool,
        driver: Arc<Outbound>,
    ) -> Arc<Self> {
        let entry = PoolEntry {
            name: primary.clone(),
            protocol,
            udp,
            driver,
            history: VecDeque::new(),
        };
        let mut nodes = HashMap::new();
        nodes.insert(primary.clone(), entry);
        let mut groups = HashMap::new();
        groups.insert(
            "GLOBAL".to_string(),
            GroupEntry {
                name: "GLOBAL".to_string(),
                kind: GroupKind::Selector,
                now: primary.clone(),
                all: vec![primary.clone()],
            },
        );
        Arc::new(Self {
            state: Arc::new(RwLock::new(PoolState {
                order: vec![primary.clone()],
                primary,
                nodes,
                groups,
                group_order: vec!["GLOBAL".to_string()],
            })),
            router: crate::router::Router::default(),
            selection: tokio::sync::watch::Sender::new(()),
        })
    }

    /// Construct a pool from the bounded `--lumi-pool-stdin` document.
    pub fn from_json(raw: &str) -> Result<Arc<Self>, &'static str> {
        PoolDocument::parse(raw)?.build()
    }

    fn from_document(
        spec: PoolDocument,
        build: fn(NodeConfig) -> Result<Outbound, &'static str>,
    ) -> Result<Arc<Self>, &'static str> {
        let mut built: Vec<(String, &'static str, bool, Arc<Outbound>)> = Vec::new();
        let mut primary_built = false;
        for node in &spec.nodes {
            let is_primary = node.name == spec.primary;
            let node_config = serde_json::from_value::<NodeConfig>(node.config.clone())
                .map_err(|_| "invalid node configuration");
            match node_config.and_then(|config| {
                let (protocol, udp) = (config.protocol(), config.udp());
                Ok((protocol, udp, build(config)?))
            }) {
                Ok((protocol, udp, driver)) => {
                    if is_primary {
                        primary_built = true;
                    }
                    built.push((node.name.clone(), protocol, udp, Arc::new(driver)));
                }
                Err(error) => {
                    if is_primary {
                        return Err("invalid primary node");
                    }
                    eprintln!("pool node skipped: {error}");
                }
            }
        }
        if !primary_built {
            return Err("invalid primary node");
        }

        let primary_driver = built
            .iter()
            .find(|(name, ..)| name == &spec.primary)
            .map(|(_, protocol, udp, driver)| (*protocol, *udp, driver.clone()))
            .ok_or("invalid primary node")?;
        let pool = Self::new(
            spec.primary.clone(),
            primary_driver.0,
            primary_driver.1,
            primary_driver.2,
        );

        let mut loaded_names = vec![spec.primary.clone()];
        for (name, protocol, udp, driver) in built {
            if name == spec.primary {
                continue;
            }
            pool.add_node(name.clone(), driver, protocol, udp)?;
            loaded_names.push(name);
        }
        {
            let mut state = pool.state.write().unwrap_or_else(|e| e.into_inner());
            state.order = loaded_names.clone();
            if let Some(global) = state.groups.get_mut("GLOBAL") {
                global.all = loaded_names.clone();
                global.now = spec.primary.clone();
            }
        }

        for group in spec.groups {
            if group.name == "GLOBAL" {
                continue;
            }
            let kind = GroupKind::parse(&group.kind)?;
            let mut members = Vec::new();
            for member in group.all {
                if loaded_names.iter().any(|name| name == &member) && !members.contains(&member) {
                    members.push(member);
                }
            }
            if members.is_empty() {
                return Err("empty pool group");
            }
            let now = match group.now {
                Some(now) if members.contains(&now) => now,
                Some(_) => return Err("invalid group now"),
                None => members[0].clone(),
            };
            let mut state = pool.state.write().unwrap_or_else(|e| e.into_inner());
            if state.groups.contains_key(&group.name) || state.nodes.contains_key(&group.name) {
                return Err("duplicate pool group");
            }
            state.group_order.push(group.name.clone());
            state.groups.insert(
                group.name.clone(),
                GroupEntry {
                    name: group.name,
                    kind,
                    now,
                    all: members,
                },
            );
        }
        if let Some(routing) = spec.routing {
            let plan = crate::router::compile_routing_value(
                &Value::Object(routing),
                crate::router::RoutingMode::Global,
                false,
            )
            .map_err(|_| "invalid routing")?;
            pool.router.replace_plan(plan);
        }
        Ok(pool)
    }

    /// Access the shared routing plan controller.
    pub fn router(&self) -> crate::router::Router {
        self.router.clone()
    }

    /// Resolve a rule target name: policy groups map to their currently
    /// selected node, while direct node names resolve to themselves.
    pub fn resolve(&self, name: &str) -> Option<(String, Arc<Outbound>)> {
        self.resolve_entry(name)
            .map(|(name, driver, _)| (name, driver))
    }

    pub(crate) fn subscribe_selection(&self) -> tokio::sync::watch::Receiver<()> {
        self.selection.subscribe()
    }

    pub(crate) fn resolve_entry(&self, name: &str) -> Option<(String, Arc<Outbound>, bool)> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if let Some(group) = state.groups.get(name) {
            let mut current = group.now.clone();
            for _ in 0..4 {
                if let Some(entry) = state.nodes.get(&current) {
                    return Some((current, entry.driver.clone(), entry.udp));
                }
                if let Some(next) = state.groups.get(&current) {
                    current = next.now.clone();
                    continue;
                }
                break;
            }
            return None;
        }
        state
            .nodes
            .get(name)
            .map(|entry| (entry.name.clone(), entry.driver.clone(), entry.udp))
    }

    pub fn add_node(
        &self,
        name: String,
        driver: Arc<Outbound>,
        protocol: &'static str,
        udp: bool,
    ) -> Result<(), &'static str> {
        if !valid_node_name(&name) {
            return Err("invalid node name");
        }
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if state.nodes.contains_key(&name) || state.groups.contains_key(&name) {
            return Err("duplicate node");
        }
        state.nodes.insert(
            name.clone(),
            PoolEntry {
                name: name.clone(),
                protocol,
                udp,
                driver,
                history: VecDeque::new(),
            },
        );
        state.order.push(name.clone());
        if let Some(global) = state.groups.get_mut("GLOBAL") {
            global.all.push(name);
        }
        Ok(())
    }

    pub fn size(&self) -> usize {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state.nodes.len()
    }

    pub fn active_name(&self) -> String {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state.primary.clone()
    }

    pub(crate) fn tailscale_driver(&self) -> Option<Arc<Outbound>> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let node = state.nodes.get("TAILSCALE")?;
        (node.protocol == "Tailscale").then(|| node.driver.clone())
    }

    pub fn primary_protocol(&self) -> &'static str {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state
            .nodes
            .get(&state.primary)
            .map(|entry| entry.protocol)
            .unwrap_or("Other")
    }

    pub fn primary_udp(&self) -> bool {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state
            .nodes
            .get(&state.primary)
            .map(|entry| entry.udp)
            .unwrap_or(false)
    }

    /// Snapshot the selected outbound once per new connection.
    pub fn active(&self) -> (String, Arc<Outbound>) {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state.nodes.get(&state.primary) {
            return (state.primary.clone(), entry.driver.clone());
        }
        if let Some(name) = state.order.first()
            && let Some(entry) = state.nodes.get(name)
        {
            return (name.clone(), entry.driver.clone());
        }
        let (name, entry) = state
            .nodes
            .iter()
            .next()
            .expect("pool always contains at least one node");
        (name.clone(), entry.driver.clone())
    }

    pub fn node_names(&self) -> Vec<String> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if state.order.is_empty() {
            state.nodes.keys().cloned().collect()
        } else {
            state.order.clone()
        }
    }

    /// Atomically switch a group's selected node. Established connections keep
    /// the `Arc<Outbound>` they already snapshotted.
    pub fn select(&self, group: &str, name: &str) -> Result<String, &'static str> {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if !state.nodes.contains_key(name) {
            return Err("unknown node");
        }
        let is_global = group == "GLOBAL";
        {
            let entry = state.groups.get_mut(group).ok_or("unknown group")?;
            if !entry.all.iter().any(|member| member == name) {
                return Err("node not in group");
            }
            if entry.now != name {
                entry.now = name.to_string();
                self.selection.send_replace(());
            }
        }
        if is_global {
            state.primary = name.to_string();
        }
        Ok(name.to_string())
    }

    fn group_json(group: &GroupEntry) -> Value {
        json!({
            "name": group.name,
            "type": group.kind.as_str(),
            "now": group.now,
            "all": group.all,
        })
    }

    fn node_json(entry: &PoolEntry) -> Value {
        let history: Vec<Value> = entry.history.iter().map(DelaySample::to_json).collect();
        json!({
            "name": entry.name,
            "type": entry.protocol,
            "udp": entry.udp,
            "history": history,
        })
    }

    pub fn proxies_value(&self) -> Value {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut map = Map::new();
        for name in &state.group_order {
            if let Some(group) = state.groups.get(name) {
                map.insert(name.clone(), Self::group_json(group));
            }
        }
        let order: Vec<String> = if state.order.is_empty() {
            state.nodes.keys().cloned().collect()
        } else {
            state.order.clone()
        };
        for name in order {
            if let Some(entry) = state.nodes.get(&name) {
                map.insert(name.clone(), Self::node_json(entry));
            }
        }
        Value::Object(map)
    }

    pub fn proxy_value(&self, name: &str) -> Option<Value> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if let Some(group) = state.groups.get(name) {
            return Some(Self::group_json(group));
        }
        state.nodes.get(name).map(Self::node_json)
    }

    fn record(&self, name: &str, sample: DelaySample) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state.nodes.get_mut(name) {
            entry.history.push_back(sample);
            while entry.history.len() > MAX_HISTORY {
                entry.history.pop_front();
            }
        }
    }

    /// Probe one node directly, without changing GLOBAL selection.
    pub async fn probe_delay(
        &self,
        name: &str,
        url: &str,
        timeout_ms: u64,
    ) -> Result<Value, &'static str> {
        self.probe_delay_inner(name, url, timeout_ms, false, None)
            .await
    }

    /// Probe one node with an explicit loopback policy and optional trust root.
    pub async fn probe_delay_with_policy(
        &self,
        name: &str,
        url: &str,
        timeout_ms: u64,
        allow_loopback: bool,
        ca: Option<&Path>,
    ) -> Result<Value, &'static str> {
        self.probe_delay_inner(name, url, timeout_ms, allow_loopback, ca)
            .await
    }

    /// Like a delay probe, but read the bounded JSON reply from the fixed
    /// exit lookup service. This never falls back to a device socket.
    pub async fn egress_info(&self, via_exit: bool) -> Result<Vec<u8>, &'static str> {
        let err = "当前出站无法获取出口信息";
        let (_, driver) = if via_exit {
            self.resolve("TAILSCALE").ok_or(err)?
        } else {
            self.active()
        };
        let parsed = parse_probe_url("https://api.ip.sb/geoip", false)?;
        timeout(Duration::from_secs(10), async move {
            let remote = driver.open(&parsed.target).await.map_err(|_|err)?;
            let (client, proxy) = tokio::io::duplex(16 * 1024);
            let _relay = AbortOnDrop(tokio::spawn(async move { driver.relay_duplex(proxy, remote).await }));
            let host = ServerName::try_from(parsed.host).map_err(|_|err)?;
            let mut tls = TlsConnector::from(strict_tls_config()).connect(host,client).await.map_err(|_|err)?;
            tls.write_all(b"GET /geoip HTTP/1.0\r\nHost: api.ip.sb\r\nAccept: application/json\r\nUser-Agent: Lumi\r\nConnection: close\r\n\r\n").await.map_err(|_|err)?;
            let mut buf = Vec::new();
            tls.take(24 * 1024 + 1).read_to_end(&mut buf).await.map_err(|_|err)?;
            let end = buf.windows(4).position(|p| p == b"\r\n\r\n").ok_or(err)?;
            if end > 8192 || buf.len() > 24 * 1024 || parse_http_status_line(&buf[..end]).ok() != Some(200) { return Err(err); }
            Ok(buf.split_off(end+4))
        }).await.map_err(|_|err)?
    }

    async fn probe_delay_inner(
        &self,
        name: &str,
        url: &str,
        timeout_ms: u64,
        allow_loopback: bool,
        ca: Option<&Path>,
    ) -> Result<Value, &'static str> {
        let driver = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            state
                .nodes
                .get(name)
                .map(|entry| entry.driver.clone())
                .ok_or("unknown node")?
        };
        let parsed = parse_probe_url(url, allow_loopback)?;
        if timeout_ms == 0 {
            return Err("invalid timeout");
        }
        let result = timeout(
            Duration::from_millis(timeout_ms),
            probe_once(driver, parsed, ca, Some(timeout_ms)),
        )
        .await;
        let (ok, delay_ms, status, error) = match result {
            Ok(Ok((delay_ms, status))) => (true, delay_ms, Some(status), None),
            Ok(Err(message)) => (false, 0, None, Some(message)),
            Err(_) => (false, 0, None, Some("timeout".to_string())),
        };
        self.record(
            name,
            DelaySample {
                time_ms: now_ms(),
                delay_ms,
                ok,
                http_status: status,
            },
        );
        Ok(json!({
            "node": name,
            "ok": ok,
            "delayMs": delay_ms,
            "httpStatus": status,
            "error": error,
        }))
    }

    pub async fn probe_delays(
        &self,
        names: Option<Vec<String>>,
        url: &str,
        timeout_ms: u64,
    ) -> Value {
        self.probe_delays_inner(names, url, timeout_ms, false, None)
            .await
    }

    #[cfg(test)]
    async fn probe_delays_with_policy(
        &self,
        names: Option<Vec<String>>,
        url: &str,
        timeout_ms: u64,
        allow_loopback: bool,
        ca: Option<&Path>,
    ) -> Value {
        self.probe_delays_inner(names, url, timeout_ms, allow_loopback, ca)
            .await
    }

    async fn probe_delays_inner(
        &self,
        names: Option<Vec<String>>,
        url: &str,
        timeout_ms: u64,
        allow_loopback: bool,
        ca: Option<&Path>,
    ) -> Value {
        let list = match names {
            Some(names) if !names.is_empty() => names,
            _ => self.node_names(),
        };
        let semaphore = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
        let mut futures = FuturesUnordered::new();
        for (index, name) in list.into_iter().enumerate() {
            let semaphore = semaphore.clone();
            let url = url.to_string();
            futures.push(async move {
                let _permit = semaphore.acquire_owned().await;
                let value = match self
                    .probe_delay_inner(&name, &url, timeout_ms, allow_loopback, ca)
                    .await
                {
                    Ok(value) => value,
                    Err(error) => json!({
                        "node": name,
                        "ok": false,
                        "delayMs": 0,
                        "httpStatus": null,
                        "error": error,
                    }),
                };
                (index, value)
            });
        }
        let mut results = Vec::new();
        while let Some(item) = futures.next().await {
            results.push(item);
        }
        results.sort_by_key(|(index, _)| *index);
        json!({
            "results": results.into_iter().map(|(_, value)| value).collect::<Vec<_>>(),
        })
    }

    /// Explicit policy-group test/optimisation. Never runs in the background.
    pub async fn test_group(
        &self,
        group: &str,
        url: &str,
        timeout_ms: u64,
    ) -> Result<Value, &'static str> {
        self.test_group_inner(group, url, timeout_ms, false, None)
            .await
    }

    #[cfg(test)]
    pub async fn test_group_with_policy(
        &self,
        group: &str,
        url: &str,
        timeout_ms: u64,
        allow_loopback: bool,
        ca: Option<&Path>,
    ) -> Result<Value, &'static str> {
        self.test_group_inner(group, url, timeout_ms, allow_loopback, ca)
            .await
    }

    async fn test_group_inner(
        &self,
        group: &str,
        url: &str,
        timeout_ms: u64,
        allow_loopback: bool,
        ca: Option<&Path>,
    ) -> Result<Value, &'static str> {
        let (name, kind, all, current) = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            let entry = state.groups.get(group).ok_or("unknown group")?;
            (
                entry.name.clone(),
                entry.kind,
                entry.all.clone(),
                entry.now.clone(),
            )
        };
        let response = self
            .probe_delays_inner(Some(all.clone()), url, timeout_ms, allow_loopback, ca)
            .await;
        let results = response["results"].as_array().cloned().unwrap_or_default();
        let mut chosen: Option<String> = None;
        match kind {
            GroupKind::Selector => {}
            GroupKind::UrlTest => {
                let mut best: Option<(u64, String)> = None;
                for item in &results {
                    if item["ok"] == Value::Bool(true) {
                        let delay = item["delayMs"].as_u64().unwrap_or(u64::MAX);
                        let node = item["node"].as_str().unwrap_or("");
                        let better = match &best {
                            None => true,
                            Some((best_delay, _)) => delay < *best_delay,
                        };
                        if better {
                            best = Some((delay, node.to_string()));
                        }
                    }
                }
                chosen = best.map(|(_, node)| node);
            }
            GroupKind::Fallback => {
                for member in &all {
                    let available = results.iter().any(|item| {
                        item["node"].as_str() == Some(member.as_str())
                            && item["ok"] == Value::Bool(true)
                    });
                    if available {
                        chosen = Some(member.clone());
                        break;
                    }
                }
            }
        }
        let now = if let Some(selected) = &chosen {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            if state.nodes.contains_key(selected) {
                if let Some(entry) = state.groups.get_mut(group)
                    && entry.now != *selected
                {
                    entry.now = selected.clone();
                    self.selection.send_replace(());
                }
                if group == "GLOBAL" {
                    state.primary = selected.clone();
                }
            }
            selected.clone()
        } else {
            current
        };
        Ok(json!({
            "group": name,
            "kind": kind.as_str(),
            "now": now,
            "selected": chosen,
            "results": results,
        }))
    }
}

struct ProbeUrl {
    target: Target,
    host: String,
    host_header: String,
    path: String,
}

fn parse_probe_url(url: &str, allow_loopback: bool) -> Result<ProbeUrl, &'static str> {
    let invalid = "invalid url";
    if url.len() > 2048 || !url.is_ascii() {
        return Err(invalid);
    }
    let prefix = url.get(..8).ok_or(invalid)?;
    if !prefix.eq_ignore_ascii_case("https://") {
        return Err(invalid);
    }
    let rest = &url[8..];
    if rest.is_empty() || rest.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(invalid);
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let remainder = &rest[end..];
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid);
    }
    if remainder.contains('#') {
        return Err(invalid);
    }
    let path = if remainder.is_empty() {
        "/".to_string()
    } else if remainder.starts_with('?') {
        format!("/{remainder}")
    } else {
        remainder.to_string()
    };
    if path.is_empty() || !path.starts_with('/') {
        return Err(invalid);
    }

    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let close = inner.find(']').ok_or(invalid)?;
        let host = &inner[..close];
        if host.is_empty() || host.contains('%') {
            return Err(invalid);
        }
        let rest = &inner[close + 1..];
        let port = if rest.is_empty() {
            443
        } else {
            let raw = rest.strip_prefix(':').ok_or(invalid)?;
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid);
            }
            raw.parse::<u16>().map_err(|_| invalid)?
        };
        (host.to_string(), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, raw)) => {
                if host.contains(':') || raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(invalid);
                }
                (host, raw.parse::<u16>().map_err(|_| invalid)?)
            }
            None => (authority, 443),
        };
        if host.is_empty() {
            return Err(invalid);
        }
        (host.to_string(), port)
    };
    if port == 0 {
        return Err(invalid);
    }
    if host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b':')
    {
        return Err(invalid);
    }

    let is_localhost =
        host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost");
    let ip: Option<IpAddr> = host.parse().ok();
    if is_localhost {
        if !allow_loopback {
            return Err("invalid url");
        }
    } else if let Some(ip) = ip
        && is_non_public_ip(ip)
        && !(allow_loopback && ip.is_loopback())
    {
        return Err("invalid url");
    }

    let target = Target {
        host: match ip {
            Some(ip) => Host::Ip(ip),
            None => Host::Domain(host.clone()),
        },
        port,
    };
    let display_host = if host.contains(':') && ip.is_some() {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == 443 {
        display_host
    } else {
        format!("{display_host}:{port}")
    };
    Ok(ProbeUrl {
        target,
        host,
        host_header,
        path,
    })
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || o[0] >= 224
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xff00) == 0xff00
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_non_public_ip(IpAddr::V4(v4)))
        }
    }
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn strict_tls_config() -> Arc<ClientConfig> {
    static STRICT: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    STRICT
        .get_or_init(|| {
            #[allow(deprecated)]
            let builder = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("ring supports TLS 1.3");
            let (roots, _) = crate::outbound::trust(None).expect("webpki roots");
            Arc::new(builder.with_root_certificates(roots).with_no_client_auth())
        })
        .clone()
}

fn tls_config(ca: Option<&Path>) -> Result<Arc<ClientConfig>, &'static str> {
    let Some(path) = ca else {
        return Ok(strict_tls_config());
    };
    #[allow(deprecated)]
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring supports TLS 1.3");
    let (roots, _) = crate::outbound::trust(Some(path.to_path_buf()))?;
    Ok(Arc::new(
        builder.with_root_certificates(roots).with_no_client_auth(),
    ))
}

fn parse_http_status_line(buf: &[u8]) -> Result<u16, String> {
    let line_end = buf
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or_else(|| "invalid http response".to_string())?;
    let line =
        std::str::from_utf8(&buf[..line_end]).map_err(|_| "invalid http response".to_string())?;
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err("invalid http response".to_string());
    }
    parts
        .next()
        .and_then(|raw| raw.parse::<u16>().ok())
        .filter(|code| (100..=999).contains(code))
        .ok_or_else(|| "invalid http response".to_string())
}

fn header_requests_close(header_bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(header_bytes) else {
        return true;
    };
    for line in text.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("connection")
            && value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        {
            return true;
        }
    }
    false
}

async fn send_head_probe<S>(
    stream: &mut S,
    parsed: &ProbeUrl,
    keep_alive: bool,
    wait_full_headers: bool,
) -> Result<(u64, u16, bool), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let request = format!(
        "HEAD {} HTTP/1.1\r\nHost: {}\r\nConnection: {}\r\n\r\n",
        parsed.path, parsed.host_header, connection
    );
    let started = Instant::now();
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| format!("write failed: {error}"))?;
    stream
        .flush()
        .await
        .map_err(|error| format!("flush failed: {error}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut eof = false;
    let mut first_line_ms: Option<u64> = None;
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|error| format!("read failed: {error}"))?;
        if n == 0 {
            eof = true;
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if first_line_ms.is_none() && buf.windows(2).any(|window| window == b"\r\n") {
            first_line_ms = Some(started.elapsed().as_millis() as u64);
            if !wait_full_headers {
                break;
            }
        }
        if wait_full_headers && buf.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if buf.len() >= 8192 {
            break;
        }
    }
    let status = parse_http_status_line(&buf)?;
    let delay_ms = first_line_ms.unwrap_or_else(|| started.elapsed().as_millis() as u64);
    let can_reuse = keep_alive
        && !eof
        && buf
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .is_some_and(|end| !header_requests_close(&buf[..end]));
    Ok((delay_ms, status, can_reuse))
}

/// Bypass rule matching and delay history. No user target is accepted here.
pub(crate) async fn health_probe(
    driver: Arc<Outbound>,
    target: crate::network_health::Target,
) -> crate::network_health::Sample {
    use crate::network_health::{Sample, Target};
    let (url, expected) = match target {
        Target::Primary => ("https://www.apple.com/library/test/success.html", 200),
        Target::Confirmation => ("https://cp.cloudflare.com/generate_204", 204),
    };
    let Ok(parsed) = parse_probe_url(url, false) else {
        return Sample::Unavailable;
    };
    match timeout(Duration::from_secs(3), async {
        let started = Instant::now();
        let remote = driver.open(&parsed.target).await.map_err(|e| {
            if e.get_ref()
                .is_some_and(|cause| cause.is::<crate::outbound::socks5::HelperHandshake>())
            {
                Sample::HelperFailed
            } else {
                Sample::Failed
            }
        })?;
        probe_connected(driver, remote, parsed, None, None, started)
            .await
            .map_err(|_| Sample::Failed)
    })
    .await
    {
        Ok(Ok((delay, code))) if code == expected => Sample::Success(delay as u32),
        Ok(Ok(_)) => Sample::Unavailable,
        Ok(Err(sample)) => sample,
        Err(_) => Sample::Timeout,
    }
}

async fn probe_once(
    driver: Arc<Outbound>,
    parsed: ProbeUrl,
    ca: Option<&Path>,
    warmup_ms: Option<u64>,
) -> Result<(u64, u16), String> {
    // Diagnostics include DNS, transport setup, the tunnel and TLS. Manual
    // benchmarks below still report only the warmed-up request latency.
    let started = Instant::now();
    let remote = driver
        .open(&parsed.target)
        .await
        .map_err(|error| format!("open failed: {error}"))?;
    probe_connected(driver, remote, parsed, ca, warmup_ms, started).await
}

async fn probe_connected(
    driver: Arc<Outbound>,
    remote: Box<dyn crate::outbound::Stream>,
    parsed: ProbeUrl,
    ca: Option<&Path>,
    warmup_ms: Option<u64>,
    started: Instant,
) -> Result<(u64, u16), String> {
    let connector = TlsConnector::from(tls_config(ca)?);
    let server_name =
        ServerName::try_from(parsed.host.clone()).map_err(|_| "invalid server name".to_string())?;
    // Run the driver's own framing relay over a duplex stream, then perform
    // TLS on the other side. Protocols with response headers (VLESS) strip
    // them before the TLS handshake sees any bytes.
    let (client_side, proxy_side) = tokio::io::duplex(16 * 1024);
    let relay_driver = driver.clone();
    let mut relay = AbortOnDrop(tokio::spawn(async move {
        relay_driver.relay_duplex(proxy_side, remote).await
    }));
    let probe = async move {
        let mut tls = connector
            .connect(server_name, client_side)
            .await
            .map_err(|error| format!("tls failed: {error}"))?;
        // Health checks need one bounded request, not a warmed-up benchmark.
        let Some(timeout_ms) = warmup_ms else {
            let (_, code, _) = send_head_probe(&mut tls, &parsed, false, false).await?;
            return Ok((started.elapsed().as_millis() as u64, code));
        };
        let second_timeout = Duration::from_millis((timeout_ms / 2).clamp(500, 2000));
        // Mihomo-style unified delay: warm up the proxy tunnel and TLS session
        // with a first keep-alive HEAD request, then measure a second HEAD on
        // the established stream so protocol/TLS handshakes do not inflate RTT.
        let (first_delay, first_status, can_reuse) =
            send_head_probe(&mut tls, &parsed, true, true).await?;
        if can_reuse
            && let Ok(Ok((second_delay, second_status, _))) = timeout(
                second_timeout,
                send_head_probe(&mut tls, &parsed, false, false),
            )
            .await
        {
            return Ok::<(u64, u16), String>((second_delay, second_status));
        }
        Ok::<(u64, u16), String>((first_delay, first_status))
    };
    tokio::pin!(probe);
    let outcome = tokio::select! {
        biased;
        result = &mut probe => result,
        result = &mut relay.0 => match result {
            Ok(Ok(())) => Err("relay closed before response".to_string()),
            Ok(Err(error)) => Err(format!("relay failed: {error}")),
            Err(error) => Err(format!("relay failed: {error}")),
        },
    };
    relay.0.abort();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write as _,
        net::SocketAddr,
        sync::atomic::{AtomicBool, Ordering as AtomicOrdering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;

    fn test_pool_from_json(raw: &str) -> Result<Arc<OutboundPool>, &'static str> {
        OutboundPool::from_document(PoolDocument::parse(raw)?, NodeConfig::build_in_process)
    }

    fn vless(server: impl std::fmt::Display) -> Value {
        json!({"type": "vless", "server": server.to_string(),
            "uuid": "11111111-1111-1111-1111-111111111111"})
    }

    #[test]
    fn production_pool_respects_static_features() {
        for (config, available) in [
            (json!({"type": "direct"}), cfg!(feature = "static-direct")),
            (vless("127.0.0.1:1"), cfg!(feature = "static-vless")),
        ] {
            let raw =
                json!({"primary": "A", "nodes": [{"name": "A", "config": config}]}).to_string();
            let pool = OutboundPool::from_json(&raw);
            if available {
                assert_eq!(pool.unwrap().size(), 1);
            } else {
                assert_eq!(pool.err(), Some("invalid primary node"));
            }
        }
    }

    fn direct_driver() -> Arc<Outbound> {
        let driver = NodeConfig::Direct { module_dir: None }
            .build_in_process()
            .unwrap();
        Arc::new(driver)
    }

    fn direct_pool() -> Arc<OutboundPool> {
        OutboundPool::new("A".into(), "Other", false, direct_driver())
    }

    async fn spawn_tls_http(
        status: &'static str,
        delay: Duration,
    ) -> (
        SocketAddr,
        tempfile::NamedTempFile,
        tokio::task::JoinHandle<()>,
    ) {
        // Direct connects to the IPv4 listener; VLESS also tests domain forwarding.
        let key = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let mut ca = tempfile::NamedTempFile::new().unwrap();
        ca.write_all(key.cert.pem().as_bytes()).unwrap();
        ca.flush().unwrap();
        let cert = key.cert.der().clone();
        let private = PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into();
        #[allow(deprecated)]
        let config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], private)
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buf = vec![0u8; 2048];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]);
                    assert!(request.starts_with("HEAD /probe HTTP/1.1\r\n"), "{request}");
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let _ = tls
                        .write_all(
                            format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n").as_bytes(),
                        )
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        (addr, ca, handle)
    }

    async fn spawn_vless_forwarder(
        target: SocketAddr,
        setup_delay: Duration,
    ) -> (SocketAddr, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let validated = Arc::new(AtomicBool::new(false));
        let flag = validated.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                let flag = flag.clone();
                tokio::spawn(async move {
                    let mut head = [0u8; 22];
                    if client.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let uuid =
                        uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
                    if head[0] != 0
                        || head[1..17] != *uuid.as_bytes()
                        || head[17] != 0
                        || head[18] != 1
                    {
                        return;
                    }
                    let port = u16::from_be_bytes([head[19], head[20]]);
                    let host = match head[21] {
                        1 => {
                            let mut ip = [0u8; 4];
                            if client.read_exact(&mut ip).await.is_err() {
                                return;
                            }
                            std::net::Ipv4Addr::from(ip).to_string()
                        }
                        2 => {
                            let mut len = [0u8; 1];
                            if client.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut name = vec![0u8; usize::from(len[0])];
                            if client.read_exact(&mut name).await.is_err() {
                                return;
                            }
                            String::from_utf8(name).unwrap_or_default()
                        }
                        _ => return,
                    };
                    if port != target.port() || host != "localhost" {
                        return;
                    }
                    flag.store(true, AtomicOrdering::SeqCst);
                    let Ok(upstream) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    if !setup_delay.is_zero() {
                        tokio::time::sleep(setup_delay).await;
                    }
                    // VLESS response header must be stripped by relay_stream before TLS.
                    if client.write_all(&[0, 0]).await.is_err() {
                        return;
                    }
                    let (mut cr, mut cw) = tokio::io::split(client);
                    let (mut ur, mut uw) = tokio::io::split(upstream);
                    let _ = tokio::join!(
                        async {
                            let _ = tokio::io::copy(&mut cr, &mut uw).await;
                            let _ = uw.shutdown().await;
                        },
                        async {
                            let _ = tokio::io::copy(&mut ur, &mut cw).await;
                            let _ = cw.shutdown().await;
                        },
                    );
                });
            }
        });
        (addr, validated, handle)
    }

    #[test]
    fn hot_switch_updates_active_and_keeps_old_driver() {
        let pool = direct_pool();
        let (name, old) = pool.active();
        assert_eq!(name, "A");
        let b = direct_driver();
        pool.add_node("B".into(), b.clone(), "Other", false)
            .unwrap();
        assert_eq!(pool.size(), 2);
        assert_eq!(pool.select("GLOBAL", "B").unwrap(), "B");
        let (name, current) = pool.active();
        assert_eq!(name, "B");
        assert!(Arc::ptr_eq(&current, &b));
        // The existing connection's snapshot remains a valid, distinct driver.
        assert!(!Arc::ptr_eq(&old, &current));
        assert_eq!(pool.active_name(), "B");
        assert_eq!(pool.proxies_value()["GLOBAL"]["now"], "B");
        assert_eq!(
            pool.select("GLOBAL", "missing").unwrap_err(),
            "unknown node"
        );
        assert_eq!(pool.select("missing", "B").unwrap_err(), "unknown group");
    }

    #[test]
    fn pool_json_nodes_groups_and_validation() {
        let raw = json!({
            "primary": "A",
            "nodes": [
                {"name": "A", "config": {"type": "direct"}},
                {"name": "B", "config": {"type": "direct"}},
                {"name": "Broken", "config": {"type": "vless", "server": "bad"}}
            ],
            "groups": [
                {"name": "Auto", "kind": "UrlTest", "all": ["A", "B"]},
                {"name": "Backup", "kind": "fallback", "all": ["B", "A"], "now": "B"}
            ]
        })
        .to_string();
        let pool = test_pool_from_json(&raw).unwrap();
        assert_eq!(pool.size(), 2);
        let proxies = pool.proxies_value();
        assert_eq!(proxies["GLOBAL"]["all"], json!(["A", "B"]));
        assert_eq!(proxies["Auto"]["type"], "UrlTest");
        assert_eq!(proxies["Backup"]["type"], "Fallback");
        assert_eq!(proxies["Backup"]["now"], "B");
        assert_eq!(pool.select("Backup", "A").unwrap(), "A");
        assert_eq!(pool.active_name(), "A");
        assert_eq!(pool.select("Auto", "B").unwrap(), "B");
        assert_eq!(pool.active_name(), "A");

        let bad_primary = json!({
            "primary": "A",
            "nodes": [{"name": "A", "config": {"type": "vless", "server": "bad"}}]
        })
        .to_string();
        assert!(test_pool_from_json(&bad_primary).is_err());
        let missing_primary = json!({
            "primary": "C",
            "nodes": [{"name": "A", "config": {"type": "direct"}}]
        })
        .to_string();
        assert!(test_pool_from_json(&missing_primary).is_err());
        let duplicate = json!({
            "primary": "A",
            "nodes": [
                {"name": "A", "config": {"type": "direct"}},
                {"name": "A", "config": {"type": "direct"}}
            ]
        })
        .to_string();
        assert!(test_pool_from_json(&duplicate).is_err());
    }

    #[tokio::test]
    async fn strict_url_policy_rejects_unsafe_targets() {
        let pool = direct_pool();
        for url in [
            "http://example.com/",
            "ftp://example.com/",
            "https://user@example.com/",
            "https://localhost/",
            "https://sub.localhost/",
            "https://127.0.0.1/",
            "https://10.0.0.1/",
            "https://192.168.1.1/",
            "https://169.254.169.254/",
            "https://[::1]/",
            "https://[fe80::1]/",
            "https://example.com:0/",
            "https://example.com/#frag",
            "https://example.com/ bad",
            "",
        ] {
            assert_eq!(
                pool.probe_delay("A", url, 500).await.unwrap_err(),
                "invalid url",
                "{url}"
            );
        }
        assert_eq!(
            pool.probe_delay("missing", "https://example.com/", 500)
                .await
                .unwrap_err(),
            "unknown node"
        );
        assert_eq!(
            pool.probe_delay("A", "https://example.com/", 0)
                .await
                .unwrap_err(),
            "invalid timeout"
        );
        // allow_loopback bypasses only the loopback restriction, not the scheme.
        assert_eq!(
            pool.probe_delay_with_policy("A", "http://127.0.0.1/", 500, true, None)
                .await
                .unwrap_err(),
            "invalid url"
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let value = pool
            .probe_delay_with_policy("A", &format!("https://127.0.0.1:{port}/"), 500, true, None)
            .await
            .unwrap();
        assert_eq!(value["ok"], false);
        assert!(value["error"].is_string());
    }

    #[tokio::test]
    async fn diagnostic_head_does_not_modify_selection_or_delay_history() {
        let (addr, ca, server) = spawn_tls_http("204 No Content", Duration::ZERO).await;
        let pool = direct_pool();
        let target = parse_probe_url(&format!("https://{addr}/probe"), true).unwrap();
        let (_, code) = probe_once(pool.active().1, target, Some(ca.path()), None)
            .await
            .unwrap();
        assert_eq!(code, 204);
        assert_eq!(pool.active_name(), "A");
        assert_eq!(pool.proxies_value()["A"]["history"], json!([]));
        server.abort();
    }

    #[tokio::test]
    async fn direct_probe_records_history_and_never_switches_global() {
        let (addr, ca, server) = spawn_tls_http("204 No Content", Duration::ZERO).await;
        let pool = direct_pool();
        let url = format!("https://{addr}/probe");
        let value = pool
            .probe_delay_with_policy("A", &url, 2000, true, Some(ca.path()))
            .await
            .unwrap();
        assert_eq!(value["node"], "A");
        assert_eq!(value["ok"], true);
        assert_eq!(value["httpStatus"], 204);
        assert!(value["delayMs"].is_u64());
        assert_eq!(value["error"], Value::Null);
        let proxies = pool.proxies_value();
        assert_eq!(proxies["A"]["history"].as_array().unwrap().len(), 1);
        assert_eq!(proxies["A"]["history"][0]["httpStatus"], 204);
        assert_eq!(proxies["A"]["history"][0]["ok"], true);
        assert_eq!(pool.active_name(), "A");

        // Strict policy rejects the same loopback target.
        assert_eq!(
            pool.probe_delay("A", &url, 2000).await.unwrap_err(),
            "invalid url"
        );

        // History is bounded to the newest five samples.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        for _ in 0..6 {
            let _ = pool
                .probe_delay_with_policy(
                    "A",
                    &format!("https://127.0.0.1:{port}/"),
                    500,
                    true,
                    Some(ca.path()),
                )
                .await
                .unwrap();
        }
        let proxies = pool.proxies_value();
        assert_eq!(proxies["A"]["history"].as_array().unwrap().len(), 5);
        assert_eq!(proxies["A"]["history"][4]["ok"], false);
        server.abort();
    }

    #[tokio::test]
    async fn policy_groups_select_lowest_and_first_available() {
        let (addr, ca, server) = spawn_tls_http("204 No Content", Duration::ZERO).await;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let raw = json!({
            "primary": "A",
            "nodes": [
                {"name": "A", "config": {"type": "direct"}},
                {"name": "B", "config": {"type": "direct"}},
                {
                    "name": "Dead",
                    "config": vless(format!("127.0.0.1:{closed_port}"))
                }
            ],
            "groups": [
                {"name": "Auto", "kind": "UrlTest", "all": ["Dead", "A", "B"]},
                {"name": "Backup", "kind": "Fallback", "all": ["Dead", "A", "B"], "now": "Dead"},
                {"name": "Pick", "kind": "Selector", "all": ["A", "B"], "now": "B"}
            ]
        })
        .to_string();
        let pool = test_pool_from_json(&raw).unwrap();
        assert_eq!(pool.size(), 3);
        let url = format!("https://{addr}/probe");

        let auto = pool
            .test_group_with_policy("Auto", &url, 2000, true, Some(ca.path()))
            .await
            .unwrap();
        let selected = auto["selected"].as_str().unwrap();
        assert!(selected == "A" || selected == "B");
        assert_eq!(auto["now"], selected);
        assert_eq!(pool.proxies_value()["Auto"]["now"], selected);
        assert_eq!(pool.active_name(), "A");

        let backup = pool
            .test_group_with_policy("Backup", &url, 2000, true, Some(ca.path()))
            .await
            .unwrap();
        assert_eq!(backup["selected"], "A");
        assert_eq!(backup["now"], "A");
        assert_eq!(pool.proxies_value()["Backup"]["now"], "A");

        let pick = pool
            .test_group_with_policy("Pick", &url, 2000, true, Some(ca.path()))
            .await
            .unwrap();
        assert_eq!(pick["selected"], Value::Null);
        assert_eq!(pick["now"], "B");
        assert_eq!(
            pool.test_group("Missing", &url, 2000).await.unwrap_err(),
            "unknown group"
        );
        let delays = pool
            .probe_delays_with_policy(Some(vec!["Dead".into()]), &url, 2000, true, Some(ca.path()))
            .await;
        assert_eq!(delays["results"][0]["ok"], false);
        assert_eq!(delays["results"][0]["node"], "Dead");
        server.abort();
    }

    #[tokio::test]
    async fn vless_probe_strips_response_header_before_tls() {
        let (https_addr, ca, server) = spawn_tls_http("204 No Content", Duration::ZERO).await;
        let (vless_addr, validated, forwarder) =
            spawn_vless_forwarder(https_addr, Duration::ZERO).await;
        let driver = serde_json::from_value::<NodeConfig>(vless(vless_addr))
            .unwrap()
            .build_in_process()
            .unwrap();
        let pool = OutboundPool::new("V".into(), "VLESS", true, Arc::new(driver));
        let url = format!("https://localhost:{}/probe", https_addr.port());
        let value = pool
            .probe_delay_with_policy("V", &url, 3000, true, Some(ca.path()))
            .await
            .unwrap();
        assert_eq!(value["ok"], true, "{value}");
        assert_eq!(value["httpStatus"], 204);
        assert!(validated.load(AtomicOrdering::SeqCst));
        forwarder.abort();
        server.abort();
    }

    #[tokio::test]
    async fn diagnostic_latency_includes_slow_vless_setup_before_tls() {
        let setup = Duration::from_millis(1_200);
        let (https, ca, server) = spawn_tls_http("204 No Content", Duration::ZERO).await;
        let (proxy, validated, forwarder) = spawn_vless_forwarder(https, setup).await;
        let driver = serde_json::from_value::<NodeConfig>(vless(proxy))
            .unwrap()
            .build_in_process()
            .unwrap();
        let url = format!("https://localhost:{}/probe", https.port());
        let target = parse_probe_url(&url, true).unwrap();
        let (elapsed, status) = timeout(
            Duration::from_secs(3),
            probe_once(Arc::new(driver), target, Some(ca.path()), None),
        )
        .await
        .unwrap()
        .unwrap();
        forwarder.abort();
        server.abort();
        assert!(validated.load(AtomicOrdering::SeqCst));
        assert_eq!(status, 204);
        assert!(Duration::from_millis(elapsed) >= setup, "got {elapsed} ms");
    }

    #[tokio::test]
    async fn unified_delay_measures_second_request_on_keep_alive() {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let mut ca = tempfile::NamedTempFile::new().unwrap();
        ca.write_all(key.cert.pem().as_bytes()).unwrap();
        ca.flush().unwrap();
        let cert = key.cert.der().clone();
        let private = PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into();
        #[allow(deprecated)]
        let config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], private)
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = requests.clone();
        let server = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut tls) = acceptor.accept(stream).await else {
                return;
            };
            let mut buf = vec![0u8; 2048];
            let n1 = tls.read(&mut buf).await.unwrap_or(0);
            assert!(String::from_utf8_lossy(&buf[..n1]).starts_with("HEAD /probe HTTP/1.1\r\n"));
            counter.fetch_add(1, AtomicOrdering::SeqCst);
            // Simulate slow initial tunnel/remote setup on the warmup request.
            tokio::time::sleep(Duration::from_millis(160)).await;
            let _ = tls
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                .await;
            let _ = tls.flush().await;

            let n2 = tls.read(&mut buf).await.unwrap_or(0);
            if n2 > 0 {
                assert!(
                    String::from_utf8_lossy(&buf[..n2]).starts_with("HEAD /probe HTTP/1.1\r\n")
                );
                counter.fetch_add(1, AtomicOrdering::SeqCst);
                let _ = tls
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = tls.shutdown().await;
            }
        });

        let pool = direct_pool();
        let url = format!("https://{addr}/probe");
        let value = pool
            .probe_delay_with_policy("A", &url, 3000, true, Some(ca.path()))
            .await
            .unwrap();
        assert_eq!(value["ok"], true, "{value}");
        assert_eq!(value["httpStatus"], 204);
        assert_eq!(requests.load(AtomicOrdering::SeqCst), 2);
        let delay = value["delayMs"].as_u64().unwrap();
        assert!(
            delay < 100,
            "unified delay should reflect the second RTT, got {delay}ms"
        );
        server.abort();
    }
}
