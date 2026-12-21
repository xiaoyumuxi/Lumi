//! Independent compiled rule engine (no Tailscale-specific exit_route reuse):
//! routing modes, compiled rule plans, the `.rrs` rule-set format, external
//! format conversion, and zero-downtime hot swapping.
#![forbid(unsafe_code)]

pub mod builtin;
pub mod convert;
pub mod rrs;

pub use builtin::{
    BUILTIN_CN_DIRECT_PROFILE, BUILTIN_CN_DIRECT_SET, builtin_rule_profiles, builtin_rule_set,
    builtin_rule_set_bytes, builtin_rule_set_summaries, is_builtin_rule_set,
};
pub use convert::{ConvertReport, convert_bytes_to_rrs, convert_to_rrs};
pub use rrs::{
    MAX_RRS_BYTES, RrsBuilder, RrsStats, RuleSet, compress_rrs, decode_base64, decompress_rrs,
    encode_base64,
};

use crate::{
    dispatch::Driver,
    forward::udp,
    outbound::Outbound,
    pool::OutboundPool,
    socks::Target,
    tracker::{ConnCounters, ConnGuard, Tracker, wait_cancel},
};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, OnceLock, RwLock},
    time::Duration,
};
use tokio::{
    net::{TcpStream, UdpSocket, lookup_host},
    sync::{Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};

pub const MAX_RULES_PER_PLAN: usize = 4096;
const MAX_RULE_SETS: usize = 512;
const ROUTED_UDP_TARGETS: usize = 64;
const ROUTED_UDP_QUEUE: usize = 8;
static ROUTED_UDP_FLOWS: Semaphore = Semaphore::const_new(512);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutingMode {
    Global,
    Rule,
    Direct,
}

impl RoutingMode {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        match value.trim().to_ascii_lowercase().as_str() {
            "global" => Ok(Self::Global),
            "rule" => Ok(Self::Rule),
            "direct" => Ok(Self::Direct),
            _ => Err("invalid mode"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Rule => "rule",
            Self::Direct => "direct",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetProto {
    Tcp,
    Udp,
}

impl NetProto {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        match value.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            _ => Err("invalid network"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleAction {
    Direct,
    Reject,
    Outbound(String),
}

impl RuleAction {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        parse_action(value).map_err(|_| "invalid rule target")
    }

    pub fn as_str(&self) -> &str {
        self.label()
    }

    pub fn label(&self) -> &str {
        match self {
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
            Self::Outbound(name) => name.as_str(),
        }
    }
}

fn parse_action(raw: &str) -> Result<RuleAction, String> {
    if raw.is_empty() || raw.len() > 128 || raw.trim() != raw {
        return Err("invalid rule target".to_string());
    }
    if raw.eq_ignore_ascii_case("DIRECT") {
        return Ok(RuleAction::Direct);
    }
    if raw.eq_ignore_ascii_case("REJECT") {
        return Ok(RuleAction::Reject);
    }
    if !raw.chars().any(char::is_alphanumeric)
        || !raw
            .chars()
            .all(|c| c.is_alphanumeric() || " -_.()".contains(c))
    {
        return Err("invalid rule target".to_string());
    }
    Ok(RuleAction::Outbound(raw.to_string()))
}

fn deserialize_payload<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, deserialize_with = "deserialize_payload")]
    pub payload: String,
    pub target: String,
}

impl RuleSpec {
    pub fn new(
        kind: impl Into<String>,
        payload: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            payload: payload.into(),
            target: target.into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct CompiledRule {
    pub rule_type: String,
    pub payload: String,
    pub action: RuleAction,
    pub label: String,
    matcher: Arc<RuleSet>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub action: RuleAction,
    pub rule_index: Option<usize>,
    pub rule_label: String,
}

fn compile_rule(
    spec: &RuleSpec,
    rule_sets: &HashMap<String, Arc<RuleSet>>,
) -> Result<CompiledRule, String> {
    let kind = spec.kind.trim().to_ascii_uppercase();
    let payload = spec.payload.as_str();
    if payload.trim() != payload {
        return Err("invalid rule payload".to_string());
    }
    let action = parse_action(&spec.target)?;
    // Compile once per plan, never per connection. Actions and order remain
    // on the plan: an RRS represents a predicate, not a routing destination.
    let mut b = RrsBuilder::new();
    let normalized = match kind.as_str() {
        "DOMAIN" => {
            b.add_domain(payload)?;
            rrs::normalize_domain(payload)?
        }
        "DOMAIN-SUFFIX" => {
            b.add_domain_suffix(payload)?;
            rrs::normalize_domain(payload)?
        }
        "DOMAIN-KEYWORD" => {
            b.add_domain_keyword(payload)?;
            rrs::normalize_keyword(payload)?
        }
        "IP-CIDR" | "IP-CIDR6" => {
            if matches!(rrs::parse_cidr(payload)?, rrs::Cidr::V4(..)) != (kind == "IP-CIDR") {
                return Err("CIDR address family mismatch".into());
            }
            b.add_ip_cidr(payload)?;
            payload.to_owned()
        }
        "DST-PORT" => {
            let (a, z) = rrs::parse_port_range(payload)?;
            b.add_port_range(a, z)?;
            payload.to_owned()
        }
        "NETWORK" => {
            let net = NetProto::parse(payload)?;
            b.add_network(net);
            net.as_str().to_owned()
        }
        "MATCH" => {
            if !payload.is_empty() {
                return Err("MATCH takes no payload".into());
            }
            b.add_network(NetProto::Tcp);
            b.add_network(NetProto::Udp);
            String::new()
        }
        "RULE-SET" => {
            if !valid_rule_set_name(payload) {
                return Err("invalid RULE-SET name".into());
            }
            payload.to_owned()
        }
        other => return Err(format!("unsupported rule type: {other}")),
    };
    let matcher = if kind == "RULE-SET" {
        rule_sets
            .get(payload)
            .ok_or_else(|| format!("unknown rule set: {payload}"))?
            .clone()
    } else {
        Arc::new(RuleSet::from_bytes(&b.compile()?)?)
    };
    let label = if kind == "MATCH" {
        kind.clone()
    } else {
        format!("{kind},{normalized}")
    };
    Ok(CompiledRule {
        rule_type: kind,
        payload: normalized,
        action,
        label,
        matcher,
    })
}

pub fn parse_rules_value(value: &Value) -> Result<Vec<RuleSpec>, String> {
    let array = value.as_array().ok_or("rules must be an array")?;
    if array.len() > MAX_RULES_PER_PLAN {
        return Err("too many rules".to_string());
    }
    let mut rules = Vec::with_capacity(array.len());
    for item in array {
        let spec: RuleSpec = serde_json::from_value(item.clone())
            .map_err(|error| format!("invalid rule: {error}"))?;
        rules.push(spec);
    }
    Ok(rules)
}

fn valid_rule_set_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub fn parse_rule_sets_value(value: &Value) -> Result<HashMap<String, Arc<RuleSet>>, String> {
    let object = value.as_object().ok_or("ruleSets must be an object")?;
    if object.len() > MAX_RULE_SETS {
        return Err("too many rule sets".to_string());
    }
    let mut sets = HashMap::with_capacity(object.len());
    for (name, encoded) in object {
        if !valid_rule_set_name(name) {
            return Err(format!("invalid rule set name: {name}"));
        }
        let encoded = encoded
            .as_str()
            .ok_or_else(|| "rule set bytes must be base64".to_string())?;
        if encoded.len() > MAX_RRS_BYTES * 2 {
            return Err("rule set too large".to_string());
        }
        let bytes = decode_base64(encoded).map_err(str::to_string)?;
        let set = RuleSet::from_bytes(&bytes)
            .map_err(|error| format!("invalid rule set {name}: {error}"))?;
        sets.insert(name.clone(), Arc::new(set));
    }
    Ok(sets)
}

pub fn compile_routing_value(
    value: &Value,
    default_mode: RoutingMode,
    rules_required: bool,
) -> Result<RulePlan, String> {
    let object = value.as_object().ok_or("routing must be an object")?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "mode" | "rules" | "ruleSets" | "protocolRouting"
        ) {
            return Err(format!("unknown routing field: {key}"));
        }
    }
    let mode = match object.get("mode") {
        None | Some(Value::Null) => default_mode,
        Some(Value::String(text)) => RoutingMode::parse(text).map_err(str::to_string)?,
        Some(_) => return Err("invalid mode".to_string()),
    };
    let specs = match object.get("rules") {
        None | Some(Value::Null) => {
            if rules_required {
                return Err("missing rules".to_string());
            }
            Vec::new()
        }
        Some(value) => parse_rules_value(value)?,
    };
    let rule_sets = match object.get("ruleSets") {
        None | Some(Value::Null) => HashMap::new(),
        Some(value) => parse_rule_sets_value(value)?,
    };
    let mut plan = RulePlan::compile(mode, &specs, &rule_sets)?;
    plan.protocol_routing = protocol_routing(value)?;
    Ok(plan)
}

pub const ROUTABLE_PROTOCOLS: [&str; 6] = [
    "VLESS",
    "Hysteria2",
    "Shadowsocks",
    "Trojan",
    "VMess",
    "WireGuard",
];
pub fn protocol_routing(settings: &Value) -> Result<HashMap<String, bool>, String> {
    let Some(value) = settings.get("protocolRouting") else {
        return Ok(HashMap::new());
    };
    let map = value.as_object().ok_or("invalid protocolRouting")?;
    let mut result = HashMap::new();
    for (key, v) in map {
        if !ROUTABLE_PROTOCOLS.contains(&key.as_str()) {
            return Err("unsupported routing protocol".into());
        }
        result.insert(key.clone(), v.as_bool().ok_or("expected routing switch")?);
    }
    Ok(result)
}

#[derive(Clone, Debug)]
pub struct RulePlan {
    protocol_routing: HashMap<String, bool>,
    pub mode: RoutingMode,
    pub rules: Vec<CompiledRule>,
    pub default_action: RuleAction,
}

impl Default for RulePlan {
    fn default() -> Self {
        Self::empty(RoutingMode::Global)
    }
}

impl RulePlan {
    pub fn empty(mode: RoutingMode) -> Self {
        Self {
            mode,
            rules: Vec::new(),
            protocol_routing: HashMap::new(),
            default_action: RuleAction::Outbound("GLOBAL".to_string()),
        }
    }

    pub fn compile(
        mode: RoutingMode,
        specs: &[RuleSpec],
        rule_sets: &HashMap<String, Arc<RuleSet>>,
    ) -> Result<Self, String> {
        if specs.len() > MAX_RULES_PER_PLAN {
            return Err("too many rules".to_string());
        }
        let mut rules = Vec::with_capacity(specs.len());
        for spec in specs {
            rules.push(compile_rule(spec, rule_sets)?);
        }
        Ok(Self {
            mode,
            rules,
            protocol_routing: HashMap::new(),
            default_action: RuleAction::Outbound("GLOBAL".to_string()),
        })
    }

    pub fn evaluate(&self, network: NetProto, target: &Target) -> Decision {
        self.evaluate_for("", network, target)
    }
    pub fn evaluate_for(&self, protocol: &str, network: NetProto, target: &Target) -> Decision {
        if self.mode == RoutingMode::Rule && self.protocol_routing.get(protocol) == Some(&false) {
            return Decision {
                action: RuleAction::Outbound("GLOBAL".into()),
                rule_index: None,
                rule_label: "PROTOCOL-BYPASS".into(),
            };
        }
        match self.mode {
            RoutingMode::Global => {
                return Decision {
                    action: RuleAction::Outbound("GLOBAL".to_string()),
                    rule_index: None,
                    rule_label: "GLOBAL".to_string(),
                };
            }
            RoutingMode::Direct => {
                return Decision {
                    action: RuleAction::Direct,
                    rule_index: None,
                    rule_label: "DIRECT".to_string(),
                };
            }
            RoutingMode::Rule => {}
        }
        for (index, rule) in self.rules.iter().enumerate() {
            if rule
                .matcher
                .matches_network(network, &target.host, target.port)
            {
                return Decision {
                    action: rule.action.clone(),
                    rule_index: Some(index),
                    rule_label: rule.label.clone(),
                };
            }
        }
        Decision {
            action: self.default_action.clone(),
            rule_index: None,
            rule_label: "MATCH".to_string(),
        }
    }

    pub fn describe_rules(&self) -> Vec<Value> {
        self.rules
            .iter()
            .enumerate()
            .map(|(index, rule)| {
                json!({
                    "index": index,
                    "type": rule.rule_type,
                    "payload": rule.payload,
                    "label": rule.label,
                    "target": rule.action.label(),
                    "action": rule.action.label(),
                })
            })
            .collect()
    }
}

#[derive(Clone)]
pub struct Router {
    inner: Arc<RwLock<Arc<RulePlan>>>,
}

impl Default for Router {
    fn default() -> Self {
        Self::new(RulePlan::default())
    }
}

impl Router {
    pub fn new(plan: RulePlan) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(plan))),
        }
    }

    pub fn snapshot(&self) -> Arc<RulePlan> {
        self.inner
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// Atomically switch mode while preserving existing rules and rule sets.
    pub fn set_mode(&self, mode: RoutingMode) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if guard.mode == mode {
            return;
        }
        let mut next = (**guard).clone();
        next.mode = mode;
        *guard = Arc::new(next);
    }

    pub fn replace_plan(&self, plan: RulePlan) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner());
        *guard = Arc::new(plan);
    }

    pub fn mode(&self) -> RoutingMode {
        self.snapshot().mode
    }
}

struct OpenState {
    driver: Arc<Outbound>,
    guard: ConnGuard,
}

/// Per-connection routed driver. Preserves the existing Global path at caller
/// sites; Rule/Direct modes evaluate the compiled plan once per TCP connection
/// and per UDP destination datagram.
pub struct RoutedDriver {
    router: Router,
    pool: Arc<OutboundPool>,
    direct: Arc<Outbound>,
    direct_available: bool,
    tracker: Arc<Tracker>,
    shard: usize,
    source: String,
    opened: OnceLock<OpenState>,
}

impl RoutedDriver {
    pub fn new(
        router: Router,
        pool: Arc<OutboundPool>,
        direct: Arc<Outbound>,
        tracker: Arc<Tracker>,
        shard: usize,
        source: String,
    ) -> Self {
        Self::new_checked(router, pool, direct, true, tracker, shard, source)
    }

    /// Same as [`Self::new`], but records whether the built-in Direct driver is
    /// available (when `static-direct` is disabled we fail closed on Direct).
    pub fn new_checked(
        router: Router,
        pool: Arc<OutboundPool>,
        direct: Arc<Outbound>,
        direct_available: bool,
        tracker: Arc<Tracker>,
        shard: usize,
        source: String,
    ) -> Self {
        Self {
            router,
            pool,
            direct,
            direct_available,
            tracker,
            shard,
            source,
            opened: OnceLock::new(),
        }
    }
}

impl Driver for RoutedDriver {
    type Connection = <Outbound as Driver>::Connection;

    async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
        let plan = self.router.snapshot();
        let decision = plan.evaluate_for(self.pool.primary_protocol(), NetProto::Tcp, target);
        let (driver, outbound_name) = match &decision.action {
            RuleAction::Reject => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "rejected by routing rule",
                ));
            }
            RuleAction::Direct if !self.direct_available => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "direct outbound unavailable",
                ));
            }
            RuleAction::Direct => (self.direct.clone(), "DIRECT".to_string()),
            RuleAction::Outbound(name) => match self.pool.resolve(name) {
                Some((resolved, driver)) => (driver, resolved),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::HostUnreachable,
                        "routing target not found",
                    ));
                }
            },
        };
        let guard = self.tracker.register(
            self.shard,
            "tcp",
            self.source.clone(),
            target.address(),
            outbound_name,
            decision.rule_label,
        );
        let remote = driver.open(target).await?;
        if self.opened.set(OpenState { driver, guard }).is_err() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(remote)
    }

    async fn relay(&self, local: TcpStream, remote: Self::Connection) -> io::Result<()> {
        let state = self.opened.get().ok_or(io::ErrorKind::NotConnected)?;
        let counted = crate::tracker::CountedStream::new(local, state.guard.counters.clone());
        let cancelled = wait_cancel(&state.guard.cancel);
        tokio::pin!(cancelled);
        tokio::select! {
            biased;
            _ = &mut cancelled => Ok(()),
            result = state.driver.relay_counted(counted, remote) => result,
        }
    }

    async fn associate(
        &self,
        control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        let plan = self.router.snapshot();
        if plan.mode == RoutingMode::Global
            || (plan.mode == RoutingMode::Rule
                && plan.protocol_routing.get(self.pool.primary_protocol()) == Some(&false))
        {
            let (name, driver) = self.pool.active();
            let guard = self.tracker.register(
                self.shard,
                "udp",
                self.source.clone(),
                hint.address(),
                name,
                "GLOBAL".to_string(),
            );
            let cancelled = wait_cancel(&guard.cancel);
            tokio::pin!(cancelled);
            let future = crate::tracker::scope_udp_counters(
                guard.counters.clone(),
                driver.associate(control, hint, deadline),
            );
            tokio::pin!(future);
            return tokio::select! {
                biased;
                _ = &mut cancelled => Ok(()),
                result = &mut future => result,
            };
        }
        let router = self.router.clone();
        let pool = self.pool.clone();
        let tracker = self.tracker.clone();
        let shard = self.shard;
        let source = self.source.clone();
        let direct_available = self.direct_available;
        udp::serve(
            control,
            hint,
            move |relay, client| {
                routed_udp_flows(
                    router,
                    pool,
                    direct_available,
                    tracker,
                    shard,
                    source,
                    relay,
                    client,
                    deadline,
                )
            },
            deadline,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn routed_udp_flows(
    router: Router,
    pool: Arc<OutboundPool>,
    direct_available: bool,
    tracker: Arc<Tracker>,
    shard: usize,
    source: String,
    relay: UdpSocket,
    mut client: SocketAddr,
    deadline: Duration,
) -> io::Result<()> {
    let relay = Arc::new(relay);
    let mut buf = vec![0; udp::BUFFER];
    let mut flows: HashMap<Target, (mpsc::Sender<Vec<u8>>, Arc<ConnCounters>)> = HashMap::new();
    let mut workers = JoinSet::new();
    loop {
        let (n, from) = tokio::select! {
            biased;
            _ = workers.join_next(), if !workers.is_empty() => {
                flows.retain(|_, (tx, _)| !tx.is_closed());
                continue;
            }
            packet = relay.recv_from(&mut buf) => packet?,
        };
        let Some((dst, data)) = udp::accept(&mut client, from, &buf[..n]) else {
            continue;
        };
        if let Some((tx, counters)) = flows.get(&dst) {
            if let Ok(slot) = tx.try_reserve() {
                counters.add_upload(data.len() as u64);
                slot.send(data.to_vec());
            }
            continue;
        }
        if workers.len() >= ROUTED_UDP_TARGETS {
            continue;
        }
        let plan = router.snapshot();
        let decision = plan.evaluate_for(pool.primary_protocol(), NetProto::Udp, &dst);
        match decision.action {
            RuleAction::Reject => continue,
            RuleAction::Direct => {
                if !direct_available {
                    continue;
                }
            }
            RuleAction::Outbound(name) => {
                // Per-target UDP splitting through opaque outbound drivers is
                // not supported yet. Drop safely instead of leaking direct.
                let _ = pool.resolve(&name);
                continue;
            }
        }
        let Ok(permit) = ROUTED_UDP_FLOWS.try_acquire() else {
            continue;
        };
        let guard = tracker.register(
            shard,
            "udp",
            source.clone(),
            dst.address(),
            "DIRECT".to_string(),
            decision.rule_label,
        );
        guard.counters.add_upload(data.len() as u64);
        let counters = guard.counters.clone();
        let (tx, rx) = mpsc::channel(ROUTED_UDP_QUEUE);
        let _ = tx.try_send(data.to_vec());
        flows.insert(dst.clone(), (tx, counters.clone()));
        let relay = relay.clone();
        let flow_dst = dst.clone();
        workers.spawn(async move {
            let _permit = permit;
            let work = crate::tracker::scope_udp_counters(
                counters,
                direct_udp_flow(relay, client, flow_dst, rx, deadline),
            );
            tokio::pin!(work);
            let cancelled = wait_cancel(&guard.cancel);
            tokio::pin!(cancelled);
            let _ = tokio::select! {
                biased;
                _ = &mut cancelled => Ok(()),
                result = &mut work => result,
            };
            let _ = guard;
        });
    }
}

async fn direct_udp_flow(
    relay: Arc<UdpSocket>,
    client: SocketAddr,
    dst: Target,
    mut queue: mpsc::Receiver<Vec<u8>>,
    deadline: Duration,
) -> io::Result<()> {
    let socket = timeout(deadline, async move {
        let peer = lookup_host(dst.address())
            .await?
            .next()
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        let bind = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(peer).await?;
        Ok::<_, io::Error>(socket)
    })
    .await??;
    let src = Target::from(socket.peer_addr()?);
    let mut buf = vec![0; udp::BUFFER];
    loop {
        tokio::select! {
            _ = tokio::time::sleep(udp::IDLE) => return Ok(()),
            data = queue.recv() => {
                let Some(data) = data else { return Ok(()) };
                timeout(udp::IDLE, socket.send(&data)).await??;
            }
            result = socket.recv(&mut buf) => {
                let n = result?;
                udp::respond(&relay, client, &src, &buf[..n]).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn target(address: &str) -> Target {
        Target::from_address(address).unwrap()
    }

    fn rules(specs: &[(&str, &str, &str)]) -> Vec<RuleSpec> {
        specs
            .iter()
            .map(|(kind, payload, target)| RuleSpec::new(*kind, *payload, *target))
            .collect()
    }

    fn plan(mode: RoutingMode, specs: &[(&str, &str, &str)]) -> RulePlan {
        RulePlan::compile(mode, &rules(specs), &HashMap::new()).unwrap()
    }

    #[test]
    fn protocol_switches_apply_to_new_flows_and_preserve_rrs() {
        let mut doc = json!({"mode":"rule","rules":[
            {"type":"NETWORK","payload":"udp","target":"REJECT"},
            {"type":"DOMAIN-SUFFIX","payload":"example.org","target":"DIRECT"},
            {"type":"MATCH","target":"REJECT"}
        ]});
        let compile = |v: &Value| compile_routing_value(v, RoutingMode::Global, true).unwrap();
        let router = Router::new(compile(&doc));
        let old = router.snapshot();
        let dst = target("www.example.org:443");
        for rule in &old.rules {
            let bytes = rule.matcher.to_bytes().unwrap();
            assert_eq!(&bytes[..4], b"RRS1");
            let decoded = RuleSet::from_bytes(&bytes).unwrap();
            assert_eq!(decoded.to_bytes().unwrap(), bytes);
        }
        for protocol in ROUTABLE_PROTOCOLS {
            doc["protocolRouting"] = json!({(protocol):false});
            router.replace_plan(compile(&doc));
            for net in [NetProto::Tcp, NetProto::Udp] {
                assert_eq!(
                    router
                        .snapshot()
                        .evaluate_for(protocol, net, &dst)
                        .action
                        .label(),
                    "GLOBAL"
                );
                assert_eq!(
                    old.evaluate_for(protocol, net, &dst).action.label(),
                    if net == NetProto::Tcp {
                        "DIRECT"
                    } else {
                        "REJECT"
                    }
                );
            }
            router.set_mode(RoutingMode::Direct);
            assert_eq!(
                router
                    .snapshot()
                    .evaluate_for(protocol, NetProto::Tcp, &dst)
                    .action
                    .label(),
                "DIRECT"
            );
        }
        doc["protocolRouting"] = json!({"WireGuard":"false"});
        assert!(compile_routing_value(&doc, RoutingMode::Rule, true).is_err());
    }

    #[test]
    fn mode_and_network_parse_and_format() {
        assert_eq!(RoutingMode::parse("global").unwrap(), RoutingMode::Global);
        assert_eq!(RoutingMode::parse(" RULE ").unwrap(), RoutingMode::Rule);
        assert_eq!(RoutingMode::parse("Direct").unwrap(), RoutingMode::Direct);
        assert!(RoutingMode::parse("nope").is_err());
        assert_eq!(RoutingMode::Global.as_str(), "global");
        assert_eq!(RoutingMode::Rule.as_str(), "rule");
        assert_eq!(RoutingMode::Direct.as_str(), "direct");
        assert_eq!(NetProto::parse("tcp").unwrap(), NetProto::Tcp);
        assert_eq!(NetProto::parse("UDP").unwrap(), NetProto::Udp);
        assert!(NetProto::parse("icmp").is_err());
        assert_eq!(NetProto::Tcp.as_str(), "tcp");
        assert_eq!(NetProto::Udp.as_str(), "udp");
    }

    #[test]
    fn global_and_direct_modes_skip_rules() {
        let mut plan = plan(RoutingMode::Rule, &[("DOMAIN", "example.com", "REJECT")]);
        plan.mode = RoutingMode::Global;
        let decision = plan.evaluate(NetProto::Tcp, &target("example.com:443"));
        assert_eq!(decision.action, RuleAction::Outbound("GLOBAL".into()));
        assert_eq!(decision.rule_index, None);
        assert_eq!(decision.rule_label, "GLOBAL");

        plan.mode = RoutingMode::Direct;
        let decision = plan.evaluate(NetProto::Udp, &target("example.com:443"));
        assert_eq!(decision.action, RuleAction::Direct);
        assert_eq!(decision.rule_index, None);
        assert_eq!(decision.rule_label, "DIRECT");
    }

    #[test]
    fn rule_mode_first_match_and_default() {
        let plan = plan(
            RoutingMode::Rule,
            &[
                ("DOMAIN", "exact.example", "DIRECT"),
                ("DOMAIN-SUFFIX", "example.com", "REJECT"),
                ("DOMAIN-KEYWORD", "ads", "Blocked"),
                ("IP-CIDR", "10.0.0.0/8", "Direct4"),
                ("IP-CIDR6", "2001:db8::/32", "Direct6"),
                ("DST-PORT", "8000-8080", "Ports"),
                ("NETWORK", "udp", "Udp"),
                ("DOMAIN-SUFFIX", "later.example", "Later"),
            ],
        );
        let d = plan.evaluate(NetProto::Tcp, &target("exact.example:80"));
        assert_eq!(d.action, RuleAction::Direct);
        assert_eq!(d.rule_index, Some(0));
        assert_eq!(d.rule_label, "DOMAIN,exact.example");

        let d = plan.evaluate(NetProto::Tcp, &target("www.example.com:443"));
        assert_eq!(d.action, RuleAction::Reject);
        assert_eq!(d.rule_index, Some(1));
        assert_eq!(d.rule_label, "DOMAIN-SUFFIX,example.com");

        let d = plan.evaluate(NetProto::Tcp, &target("notexample.com:443"));
        assert_eq!(d.action, RuleAction::Outbound("GLOBAL".into()));
        assert_eq!(d.rule_index, None);
        assert_eq!(d.rule_label, "MATCH");

        let d = plan.evaluate(NetProto::Tcp, &target("myads.test:80"));
        assert_eq!(d.action, RuleAction::Outbound("Blocked".into()));
        assert_eq!(d.rule_index, Some(2));

        let d = plan.evaluate(NetProto::Tcp, &target("10.1.2.3:80"));
        assert_eq!(d.action, RuleAction::Outbound("Direct4".into()));
        assert_eq!(d.rule_index, Some(3));
        let d = plan.evaluate(NetProto::Tcp, &target("10.1.2.3:8000"));
        assert_eq!(d.action, RuleAction::Outbound("Direct4".into()));

        let d = plan.evaluate(NetProto::Udp, &target("[2001:db8::1]:80"));
        assert_eq!(d.action, RuleAction::Outbound("Direct6".into()));
        assert_eq!(d.rule_index, Some(4));

        let d = plan.evaluate(NetProto::Tcp, &target("plain.test:8080"));
        assert_eq!(d.action, RuleAction::Outbound("Ports".into()));
        assert_eq!(d.rule_index, Some(5));
        let d = plan.evaluate(NetProto::Tcp, &target("plain.test:8081"));
        assert_eq!(d.rule_index, None);
        assert_eq!(d.action, RuleAction::Outbound("GLOBAL".into()));
        let d = plan.evaluate(NetProto::Udp, &target("plain.test:8081"));
        assert_eq!(d.rule_index, Some(6));
        assert_eq!(d.action, RuleAction::Outbound("Udp".into()));

        let d = plan.evaluate(NetProto::Tcp, &target("sub.later.example:80"));
        assert_eq!(d.action, RuleAction::Outbound("Later".into()));
        assert_eq!(d.rule_index, Some(7));

        // TCP network rule does not match UDP-only rule; falls back to MATCH.
        let d = plan.evaluate(NetProto::Tcp, &target("later.test:80"));
        assert_eq!(d.rule_index, None);
        assert_eq!(d.rule_label, "MATCH");
        assert_eq!(d.action, RuleAction::Outbound("GLOBAL".into()));
    }

    #[test]
    fn match_rule_and_rule_set() {
        let mut builder = RrsBuilder::new();
        builder.add_domain_suffix("set.example").unwrap();
        builder.add_ip_cidr("192.0.2.0/24").unwrap();
        builder.add_port(53).unwrap();
        let set = Arc::new(RuleSet::from_bytes(&builder.compile().unwrap()).unwrap());
        let mut sets = HashMap::new();
        sets.insert("cn".to_string(), set);
        let specs = rules(&[("RULE-SET", "cn", "DIRECT"), ("MATCH", "", "Fallback")]);
        let plan = RulePlan::compile(RoutingMode::Rule, &specs, &sets).unwrap();
        let d = plan.evaluate(NetProto::Tcp, &target("www.set.example:80"));
        assert_eq!(d.action, RuleAction::Direct);
        assert_eq!(d.rule_index, Some(0));
        assert_eq!(d.rule_label, "RULE-SET,cn");

        let d = plan.evaluate(NetProto::Tcp, &target("192.0.2.7:443"));
        assert_eq!(d.action, RuleAction::Direct);
        assert_eq!(d.rule_index, Some(0));

        let d = plan.evaluate(NetProto::Tcp, &target("other.test:53"));
        assert_eq!(d.action, RuleAction::Direct);
        assert_eq!(d.rule_index, Some(0));

        let d = plan.evaluate(NetProto::Tcp, &target("other.test:80"));
        assert_eq!(d.action, RuleAction::Outbound("Fallback".into()));
        assert_eq!(d.rule_index, Some(1));
        assert_eq!(d.rule_label, "MATCH");

        let described = plan.describe_rules();
        assert_eq!(described.len(), 2);
        assert_eq!(described[0]["type"], "RULE-SET");
        assert_eq!(described[0]["payload"], "cn");
        assert_eq!(described[0]["target"], "DIRECT");
        assert_eq!(described[1]["type"], "MATCH");
    }

    #[test]
    fn rejects_invalid_rule_specs_and_limits() {
        let empty = HashMap::new();
        let bad = [
            ("DOMAIN", "", "DIRECT"),
            ("DOMAIN", "not a domain", "DIRECT"),
            ("DOMAIN-SUFFIX", ".example.com", "DIRECT"),
            ("DOMAIN-KEYWORD", "", "DIRECT"),
            ("IP-CIDR", "", "DIRECT"),
            ("IP-CIDR", "10.0.0.0/33", "DIRECT"),
            ("IP-CIDR", "2001:db8::/32", "DIRECT"),
            ("IP-CIDR6", "10.0.0.0/8", "DIRECT"),
            ("IP-CIDR6", "nope", "DIRECT"),
            ("DST-PORT", "", "DIRECT"),
            ("DST-PORT", "0", "DIRECT"),
            ("DST-PORT", "9-3", "DIRECT"),
            ("DST-PORT", "70000", "DIRECT"),
            ("NETWORK", "icmp", "DIRECT"),
            ("NETWORK", "", "DIRECT"),
            ("RULE-SET", "missing", "DIRECT"),
            ("RULE-SET", "", "DIRECT"),
            ("MATCH", "payload", "DIRECT"),
            ("UNKNOWN", "x", "DIRECT"),
            ("DOMAIN", "example.com", ""),
            ("DOMAIN", "example.com", "bad/target"),
            ("DOMAIN", "example.com", "a/b"),
            ("DOMAIN", " example.com", "DIRECT"),
        ];
        for (kind, payload, target) in bad {
            let specs = rules(&[(kind, payload, target)]);
            assert!(
                RulePlan::compile(RoutingMode::Rule, &specs, &empty).is_err(),
                "{kind},{payload},{target}"
            );
        }
        // Exceeding the per-plan rule cap is rejected.
        let mut many = Vec::new();
        for index in 0..=MAX_RULES_PER_PLAN {
            many.push(RuleSpec::new("DOMAIN", format!("d{index}.test"), "DIRECT"));
        }
        assert!(RulePlan::compile(RoutingMode::Rule, &many, &empty).is_err());
        // MATCH accepts a missing (null) payload via JSON.
        let spec: RuleSpec =
            serde_json::from_str(r#"{"type":"MATCH","payload":null,"target":"GLOBAL"}"#).unwrap();
        assert_eq!(spec.payload, "");
        assert!(
            serde_json::from_str::<RuleSpec>(
                r#"{"type":"DOMAIN","payload":"a.com","target":"DIRECT","extra":1}"#
            )
            .is_err()
        );
        // Only uppercase/known target mapping.
        assert_eq!(RuleAction::parse("direct").unwrap(), RuleAction::Direct);
        assert_eq!(RuleAction::parse("REJECT").unwrap(), RuleAction::Reject);
        assert_eq!(
            RuleAction::parse("HK-01").unwrap(),
            RuleAction::Outbound("HK-01".into())
        );
    }

    #[test]
    fn router_mode_swap_preserves_rules_and_old_snapshots() {
        let router = Router::new(plan(
            RoutingMode::Rule,
            &[("DOMAIN", "example.com", "REJECT")],
        ));
        let old = router.snapshot();
        assert_eq!(old.mode, RoutingMode::Rule);
        assert_eq!(old.rules.len(), 1);

        router.set_mode(RoutingMode::Direct);
        let after = router.snapshot();
        assert_eq!(after.mode, RoutingMode::Direct);
        assert_eq!(after.rules.len(), 1);
        assert_eq!(router.mode(), RoutingMode::Direct);
        // Old snapshot is immutable and keeps its original mode and rules.
        assert_eq!(old.mode, RoutingMode::Rule);
        assert_eq!(
            old.evaluate(NetProto::Tcp, &target("example.com:80"))
                .action,
            RuleAction::Reject
        );
        assert_eq!(
            after
                .evaluate(NetProto::Tcp, &target("example.com:80"))
                .action,
            RuleAction::Direct
        );
        // Switching back keeps rules intact.
        router.set_mode(RoutingMode::Rule);
        assert_eq!(router.mode(), RoutingMode::Rule);
        assert_eq!(router.snapshot().rules.len(), 1);

        router.replace_plan(plan(
            RoutingMode::Rule,
            &[
                ("DOMAIN", "a.test", "DIRECT"),
                ("DOMAIN", "b.test", "REJECT"),
            ],
        ));
        let current = router.snapshot();
        assert_eq!(current.rules.len(), 2);
        assert_eq!(
            current.evaluate(NetProto::Tcp, &target("a.test:80")).action,
            RuleAction::Direct
        );
        assert_eq!(old.rules.len(), 1);
    }

    struct CountingDriver {
        opens: Arc<AtomicUsize>,
    }

    impl Driver for CountingDriver {
        type Connection = tokio::io::DuplexStream;

        async fn open(&self, _: &Target) -> io::Result<Self::Connection> {
            self.opens.fetch_add(1, Ordering::SeqCst);
            Ok(tokio::io::duplex(64).0)
        }
    }

    #[tokio::test]
    async fn routed_driver_never_leaks_direct_for_unknown_target() {
        let opens = Arc::new(AtomicUsize::new(0));
        let node_driver = Arc::new(Outbound::new(CountingDriver {
            opens: opens.clone(),
        }));
        let direct_opens = Arc::new(AtomicUsize::new(0));
        let direct = Arc::new(Outbound::new(CountingDriver {
            opens: direct_opens.clone(),
        }));
        let pool = OutboundPool::new("A".into(), "Other", true, node_driver);
        let tracker = Tracker::new(1);

        let specs = rules(&[
            ("DOMAIN", "missing.test", "Missing"),
            ("DOMAIN", "ok.test", "A"),
            ("DOMAIN", "direct.test", "DIRECT"),
            ("DOMAIN", "blocked.test", "REJECT"),
        ]);
        let plan = RulePlan::compile(RoutingMode::Rule, &specs, &HashMap::new()).unwrap();
        let router = Router::new(plan);
        let routed = RoutedDriver::new(
            router.clone(),
            pool,
            direct,
            tracker.clone(),
            0,
            "127.0.0.1:1234".into(),
        );

        let err = routed.open(&target("missing.test:80")).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::HostUnreachable);
        assert_eq!(direct_opens.load(Ordering::SeqCst), 0);
        assert_eq!(opens.load(Ordering::SeqCst), 0);

        let err = routed.open(&target("blocked.test:80")).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(direct_opens.load(Ordering::SeqCst), 0);

        routed.open(&target("ok.test:80")).await.unwrap();
        assert_eq!(opens.load(Ordering::SeqCst), 1);
        let snapshot = tracker.snapshot();
        let entry = &snapshot["connections"][0];
        assert_eq!(entry["outbound"], "A");
        assert_eq!(entry["rule"], "DOMAIN,ok.test");

        let routed2 = RoutedDriver::new(
            router,
            pool_placeholder(&opens),
            Arc::new(Outbound::new(CountingDriver {
                opens: direct_opens.clone(),
            })),
            tracker.clone(),
            0,
            "127.0.0.1:1235".into(),
        );
        routed2.open(&target("direct.test:80")).await.unwrap();
        assert_eq!(direct_opens.load(Ordering::SeqCst), 1);
    }

    fn pool_placeholder(opens: &Arc<AtomicUsize>) -> Arc<OutboundPool> {
        let driver = Arc::new(Outbound::new(CountingDriver {
            opens: opens.clone(),
        }));
        OutboundPool::new("A".into(), "Other", true, driver)
    }

    #[test]
    fn routing_document_parsing_and_rule_sets() {
        let mut builder = RrsBuilder::new();
        builder.add_domain_suffix("set.test").unwrap();
        let bytes = builder.compile().unwrap();
        let encoded = encode_base64(&bytes);
        let value = json!({
            "mode": "rule",
            "rules": [{"type": "RULE-SET", "payload": "cn", "target": "DIRECT"}],
            "ruleSets": {"cn": encoded}
        });
        let plan = compile_routing_value(&value, RoutingMode::Global, false).unwrap();
        assert_eq!(plan.mode, RoutingMode::Rule);
        assert_eq!(plan.rules.len(), 1);
        let d = plan.evaluate(NetProto::Tcp, &target("a.set.test:443"));
        assert_eq!(d.action, RuleAction::Direct);

        // Mode-only routing keeps the default Global action.
        let plan =
            compile_routing_value(&json!({"mode": "direct"}), RoutingMode::Global, false).unwrap();
        assert_eq!(plan.mode, RoutingMode::Direct);
        assert!(plan.rules.is_empty());

        // Missing rules rejected when required; unknown fields rejected.
        assert!(compile_routing_value(&json!({}), RoutingMode::Rule, true).is_err());
        assert!(
            compile_routing_value(
                &json!({"rules": [], "extra": 1}),
                RoutingMode::Global,
                false
            )
            .is_err()
        );
        // Invalid base64 or invalid rule set bytes rejected.
        assert!(
            compile_routing_value(
                &json!({"rules": [], "ruleSets": {"bad": "!!!!"}}),
                RoutingMode::Global,
                false
            )
            .is_err()
        );
        let bad_bytes = encode_base64(b"not an rrs");
        assert!(
            compile_routing_value(
                &json!({"rules": [], "ruleSets": {"bad": bad_bytes}}),
                RoutingMode::Global,
                false
            )
            .is_err()
        );
    }
}
