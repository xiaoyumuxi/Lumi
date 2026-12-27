//! Opt-in Lumi policy. Only startup sees the plan and its credentials.
mod exit;

use super::lumi::valid_node;
use rill::exit_route::{Route, first_match, parse_routes};
use rill::{
    Target,
    builtin::Outbound,
    dispatch::{self, Driver},
    http,
    model::NodeConfig,
    pool::Failover,
    tracker::{ConnGuard, CountedStream, TrackContext},
};
use std::{
    collections::{HashMap, HashSet},
    io::{self, ErrorKind},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout},
};

const INVALID: &str = "invalid failover policy";

pub(crate) struct Plan {
    policy: Failover,
    routes: Vec<Route>,
    last: Arc<LastExit>,
}

pub(crate) struct LastExit {
    names: Vec<String>,
    index: AtomicUsize,
}

impl LastExit {
    pub(super) fn name(&self) -> &str {
        &self.names[self.index.load(Ordering::Relaxed)]
    }
}

impl Plan {
    pub(crate) fn new(mut policy: Failover, primary: &str) -> Result<Self, &'static str> {
        let routes = parse_routes(&std::mem::take(&mut policy.exit_route))?;
        if policy.auto_switch != policy.backup.is_some()
            || policy.direct_fallback != policy.direct.is_some()
            || (!policy.auto_switch && !policy.direct_fallback && routes.is_empty())
        {
            return Err(INVALID);
        }
        let mut required: HashSet<_> = routes.iter().filter_map(|r| r.node.as_deref()).collect();
        if policy
            .backup
            .as_ref()
            .is_some_and(|node| node.name == primary)
        {
            return Err(INVALID);
        }
        // A route may explicitly pin the primary name. Its supplied descriptor
        // builds a standalone driver, never the primary's fallback chain.
        for node in policy.backup.iter().chain(&policy.route_nodes) {
            if !valid_node(&node.name) || matches!(node.config, NodeConfig::Direct { .. }) {
                return Err(INVALID);
            }
        }
        for node in &policy.route_nodes {
            if !required.remove(node.name.as_str())
                || policy
                    .backup
                    .as_ref()
                    .is_some_and(|b| b.name == node.name && b != node)
            {
                return Err(INVALID);
            }
        }
        if !required.is_empty() {
            return Err(INVALID);
        }
        let mut names = vec![String::new(), primary.to_owned()];
        if let Some(node) = &policy.backup {
            names.push(node.name.clone());
        }
        if let Some(config) = &policy.direct {
            if !matches!(config, NodeConfig::Direct { .. }) {
                return Err(INVALID);
            }
            names.push("DIRECT".into());
        }
        names.extend(
            routes
                .iter()
                .map(|r| r.node.clone().unwrap_or_else(|| "TAILSCALE".into())),
        );
        Ok(Self {
            policy,
            routes,
            last: Arc::new(LastExit {
                names,
                index: AtomicUsize::new(0),
            }),
        })
    }

    pub(crate) fn last(&self) -> Arc<LastExit> {
        self.last.clone()
    }

    pub(crate) fn build(self) -> Result<Fallbacks, &'static str> {
        let mut drivers = Vec::new();
        let build = |config: NodeConfig| config.build().map(Arc::new).map_err(|_| INVALID);
        let mut nodes = HashMap::new();
        if let Some(node) = self.policy.backup {
            let driver = build(node.config)?;
            nodes.insert(node.name, driver.clone());
            drivers.push(driver);
        }
        if let Some(config) = self.policy.direct {
            drivers.push(build(config)?);
        }
        for node in self.policy.route_nodes {
            if let std::collections::hash_map::Entry::Vacant(entry) = nodes.entry(node.name) {
                entry.insert(build(node.config)?);
            }
        }
        let mut routes = Vec::new();
        let first_index = self.last.names.len() - self.routes.len();
        for (i, route) in self.routes.into_iter().enumerate() {
            let driver = match &route.node {
                Some(name) => nodes.get(name).ok_or(INVALID)?.clone(),
                None => Arc::new(Outbound::new(exit::Socks(route.port.ok_or(INVALID)?))),
            };
            routes.push((
                route,
                Destination {
                    driver,
                    index: first_index + i,
                },
            ));
        }
        Ok(Fallbacks {
            drivers,
            routes,
            last: self.last,
        })
    }
}

struct Destination {
    driver: Arc<Outbound>,
    index: usize,
}

pub(crate) struct Fallbacks {
    drivers: Vec<Arc<Outbound>>,
    routes: Vec<(Route, Destination)>,
    last: Arc<LastExit>,
}

// One instance per accepted socket. Never use global telemetry to select a relay.
struct Attempt<'a> {
    primary: &'a Outbound,
    primary_name: &'a str,
    fallbacks: &'a Fallbacks,
    deadline: Duration,
    opened: OnceLock<&'a Outbound>,
    track: Option<TrackContext>,
    guard: OnceLock<ConnGuard>,
}

impl Attempt<'_> {
    fn register(
        &self,
        network: &'static str,
        target: &Target,
        name: String,
        rule: &'static str,
    ) -> io::Result<()> {
        if let Some(track) = &self.track {
            let guard = track.register(network, target.address(), name, rule.to_string());
            self.guard
                .set(guard)
                .map_err(|_| ErrorKind::AlreadyExists)?;
        }
        Ok(())
    }
}

fn network(error: &io::Error) -> bool {
    // HY2 erases its typed errors into Other. Never infer permission from text.
    #[cfg(feature = "static-hy2")]
    let error = match error
        .get_ref()
        .and_then(|e| e.downcast_ref::<rsteria2::Error>())
    {
        Some(rsteria2::Error::Io(inner)) => inner,
        Some(_) => return false,
        None => error,
    };
    matches!(
        error.kind(),
        ErrorKind::TimedOut
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkDown
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
    )
}

impl Driver for Attempt<'_> {
    async fn open_forward<'a>(
        &'a self,
        target: &Target,
        local: tokio::io::DuplexStream,
    ) -> io::Result<dispatch::Forward<'a>> {
        let request = Self {
            opened: OnceLock::new(),
            guard: OnceLock::new(),
            track: self.track.clone(),
            ..*self
        };
        let remote = request.open(target).await?;
        let opened = request.opened.into_inner().ok_or(ErrorKind::NotConnected)?;
        let guard = request.guard.into_inner();
        Ok(Box::pin(async move {
            let Some(guard) = guard else {
                return opened.relay_duplex(local, remote).await;
            };
            let counted = CountedStream::new(local, guard.counters.clone());
            tokio::select! {
                biased;
                _ = rill::tracker::wait_cancel(&guard.cancel) => Ok(()),
                result = opened.relay_boxed(Box::new(counted), remote) => result.inspect_err(|e| guard.failed("转发", e)),
            }
        }))
    }

    type Connection = <Outbound as Driver>::Connection;

    async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
        // A matched route owns the entire attempt, including failures.
        if let Some(dest) = first_match(&self.fallbacks.routes, target) {
            let stream = timeout(self.deadline, dest.driver.open(target))
                .await
                .unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()))
                .inspect_err(|e| {
                    rill::diagnostics::emit(rill::diagnostics::Level::Error, "rill", || {
                        format!(
                            "指定出口拨号失败 · {} · {:?}",
                            rill::diagnostics::field(&target.address()),
                            e.kind()
                        )
                    })
                })?;
            self.opened
                .set(&dest.driver)
                .map_err(|_| ErrorKind::AlreadyExists)?;
            self.fallbacks
                .last
                .index
                .store(dest.index, Ordering::Relaxed);
            let name = self
                .fallbacks
                .last
                .names
                .get(dest.index)
                .cloned()
                .unwrap_or_default();
            self.register("tcp", target, name, "exit_route")?;
            return Ok(stream);
        }
        let end = Instant::now() + self.deadline;
        let extra = &self.fallbacks.drivers;
        for (i, driver) in std::iter::once(self.primary)
            .chain(extra.iter().map(Arc::as_ref))
            .enumerate()
        {
            let left = extra.len() + 1 - i;
            let budget = end.saturating_duration_since(Instant::now()) / left as u32;
            if budget.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            match timeout(budget, driver.open(target))
                .await
                .unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()))
                .inspect_err(|error| {
                    if i == 0
                        && let Some(track) = &self.track
                    {
                        track.tracker.primary_dial_failed(self.primary_name, error);
                    }
                }) {
                Ok(stream) => {
                    self.opened
                        .set(driver)
                        .map_err(|_| ErrorKind::AlreadyExists)?;
                    self.fallbacks.last.index.store(i + 1, Ordering::Relaxed);
                    let name = if i == 0 && !self.primary_name.is_empty() {
                        self.primary_name.to_string()
                    } else {
                        self.fallbacks
                            .last
                            .names
                            .get(i + 1)
                            .cloned()
                            .unwrap_or_default()
                    };
                    self.register("tcp", target, name, "failover")?;
                    return Ok(stream);
                }
                Err(e) => {
                    use rill::diagnostics::{Level, emit, field};
                    let terminal = left == 1 || !network(&e);
                    emit(
                        if terminal { Level::Error } else { Level::Warn },
                        "rill",
                        || {
                            let action = if terminal {
                                "拨号失败"
                            } else {
                                "切换备用出站"
                            };
                            format!(
                                "{} · {action} · 第 {} 次尝试 · {:?}",
                                field(&target.address()),
                                i + 1,
                                e.kind()
                            )
                        },
                    );
                    if terminal {
                        return Err(e);
                    }
                }
            }
        }
        unreachable!("primary is always present")
    }

    async fn relay(&self, local: TcpStream, remote: Self::Connection) -> io::Result<()> {
        let opened = self.opened.get().ok_or(ErrorKind::NotConnected)?;
        match self.guard.get() {
            Some(guard) => {
                let counted = CountedStream::new(local, guard.counters.clone());
                let cancelled = rill::tracker::wait_cancel(&guard.cancel);
                tokio::pin!(cancelled);
                tokio::select! {
                    biased;
                    _ = &mut cancelled => Ok(()),
                    result = opened.relay_counted(counted, remote) => result.inspect_err(|e| guard.failed("转发", e)),
                }
            }
            None => opened.relay(local, remote).await,
        }
    }

    async fn associate(
        &self,
        mut control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        // UDP destinations can change on every datagram, regardless of the hint.
        if !self.fallbacks.routes.is_empty() {
            return rill::socks::reply(&mut control, 7).await;
        }
        let Some(track) = &self.track else {
            return self.primary.associate(control, hint, deadline).await;
        };
        let name = if !self.primary_name.is_empty() {
            self.primary_name.to_string()
        } else {
            self.fallbacks
                .last
                .names
                .get(1)
                .cloned()
                .unwrap_or_default()
        };
        let guard = track.register("udp", hint.address(), name, "failover".to_string());
        let cancelled = rill::tracker::wait_cancel(&guard.cancel);
        tokio::pin!(cancelled);
        let future = rill::tracker::scope_udp_counters(
            guard.counters.clone(),
            self.primary.associate(control, hint, deadline),
        );
        tokio::pin!(future);
        tokio::select! {
            biased;
            _ = &mut cancelled => Ok(()),
            result = &mut future => result.inspect_err(|e| guard.failed("UDP", e)),
        }
    }
}

impl Fallbacks {
    #[allow(dead_code)]
    pub(crate) async fn handle(
        &self,
        socket: TcpStream,
        primary: &Outbound,
        deadline: Duration,
    ) -> io::Result<()> {
        self.handle_tracked(socket, primary, "", deadline, None, false)
            .await
    }

    pub(crate) async fn handle_tracked(
        &self,
        socket: TcpStream,
        primary: &Outbound,
        primary_name: &str,
        deadline: Duration,
        track: Option<TrackContext>,
        allow_lan: bool,
    ) -> io::Result<()> {
        // Match mixed::handle, passing the post-peek budget to both the inbound
        // timeout and the open attempts. Driver::open itself has no deadline arg.
        rill::socks::check_inbound(&socket, allow_lan)?;
        let start = Instant::now();
        let mut first = [0];
        if timeout(deadline, socket.peek(&mut first)).await?? == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        let deadline = deadline
            .checked_sub(start.elapsed())
            .ok_or(ErrorKind::TimedOut)?;
        let driver = Attempt {
            primary,
            primary_name,
            fallbacks: self,
            deadline,
            opened: OnceLock::new(),
            track,
            guard: OnceLock::new(),
        };
        match first[0] {
            5 => dispatch::handle_with_lan(socket, &driver, deadline, allow_lan).await,
            b'A'..=b'Z' => http::handle_with_lan(socket, &driver, deadline, allow_lan).await,
            _ => Err(ErrorKind::InvalidData.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::{io::DuplexStream, net::TcpListener};

    #[test]
    fn rejects_implicit_or_mismatched_permissions() {
        let direct = json!({"autoSwitch":false,"directFallback":true,"backup":null,"direct":{"type":"direct"}});
        assert!(plan(&direct, "A").is_ok());
        for (key, value) in [
            ("autoSwitch", json!(true)),
            ("directFallback", json!(false)),
            ("unknown", json!(true)),
            ("direct", json!({"type":"direct","extra":1})),
            ("direct", json!({"type":"socks5","server":"127.0.0.1:1"})),
            ("direct", json!(null)),
        ] {
            let mut changed = direct.clone();
            changed[key] = value;
            assert!(plan(&changed, "A").is_err());
        }
        let backup = json!({"autoSwitch":true,"directFallback":false,"backup":{"name":"B","config":{"type":"direct"}}});
        assert!(plan(&backup, "A").is_err());
    }

    #[test]
    fn a_node_without_its_own_credential_is_rejected() {
        let build = |mut config: serde_json::Value, uuid: Option<&str>| {
            if let Some(uuid) = uuid {
                config["uuid"] = json!(uuid);
            }
            plan(
                &json!({"autoSwitch":true,"directFallback":false,"backup":{"name":"B","config":config}}),
                "A",
            )
        };
        let vless = json!({"type":"vless","server":"127.0.0.1:1234"});
        assert!(build(vless.clone(), Some("11111111-2222-4333-8444-555555555555")).is_ok());
        assert!(build(vless, None).is_err());
    }

    pub(super) fn plan(raw: &serde_json::Value, primary: &str) -> Result<Plan, &'static str> {
        Plan::new(
            serde_json::from_value(raw.clone()).map_err(|_| INVALID)?,
            primary,
        )
    }

    pub(super) struct Probe {
        pub(super) failure: Option<ErrorKind>,
        pub(super) opens: Arc<AtomicUsize>,
    }
    impl Driver for Probe {
        type Connection = DuplexStream;
        async fn open(&self, _: &Target) -> io::Result<DuplexStream> {
            if self.opens.fetch_add(1, Ordering::Relaxed) == 0
                && let Some(kind) = self.failure
            {
                if kind == ErrorKind::TimedOut {
                    return std::future::pending().await;
                }
                return Err(kind.into());
            }
            Ok(tokio::io::duplex(1).0)
        }
        async fn relay(&self, _: TcpStream, _: DuplexStream) -> io::Result<()> {
            assert_eq!(self.failure, Some(ErrorKind::ConnectionRefused));
            Err(ErrorKind::ConnectionReset.into())
        }
        async fn associate(&self, _: TcpStream, _: Target, _: Duration) -> io::Result<()> {
            assert_eq!(self.failure, Some(ErrorKind::TimedOut));
            Err(ErrorKind::TimedOut.into())
        }
    }

    #[tokio::test]
    async fn timeout_then_refusal_then_direct_and_primary_recovery() {
        timeout(Duration::from_secs(3), async {
            let probe = |failure| {
                Outbound::new(Probe {
                    failure,
                    opens: Arc::default(),
                })
            };
            let primary = probe(Some(ErrorKind::TimedOut));
            let direct = Arc::new(AtomicUsize::new(0));
            let fallbacks = Fallbacks {
                routes: vec![],
                drivers: vec![
                    probe(Some(ErrorKind::ConnectionRefused)).into(),
                    Outbound::new(Probe {
                        failure: None,
                        opens: direct.clone(),
                    })
                    .into(),
                ],
                last: Arc::new(LastExit {
                    names: ["", "A", "B", "DIRECT"].map(String::from).into(),
                    index: AtomicUsize::new(0),
                }),
            };
            let attempt = || Attempt {
                primary: &primary,
                primary_name: "A",
                fallbacks: &fallbacks,
                deadline: Duration::from_millis(600),
                opened: OnceLock::new(),
                track: None,
                guard: OnceLock::new(),
            };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let target = Target::from(addr);
            attempt().open(&target).await.unwrap();
            assert_eq!(fallbacks.last.name(), "DIRECT");
            let refused = probe(Some(ErrorKind::ConnectionRefused));
            let backup = Attempt {
                primary: &refused,
                ..attempt()
            };
            let remote = backup.open(&target).await.unwrap();
            assert_eq!(fallbacks.last.name(), "B");
            attempt().open(&target).await.unwrap();
            assert_eq!(fallbacks.last.name(), "A");
            let peer = TcpStream::connect(addr).await.unwrap();
            let (local, _) = listener.accept().await.unwrap();
            assert!(backup.relay(local, remote).await.is_err());
            assert!(
                attempt()
                    .associate(peer, target, Duration::from_secs(1))
                    .await
                    .is_err()
            );
            assert_eq!(direct.load(Ordering::Relaxed), 1);
            assert_eq!(fallbacks.last.name(), "A");
        })
        .await
        .unwrap();
    }

    #[test]
    fn unknown_and_security_errors_are_terminal() {
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidData,
            ErrorKind::InvalidInput,
            ErrorKind::Unsupported,
            ErrorKind::Other,
        ] {
            assert!(!network(&io::Error::new(kind, "connection refused")));
        }
        #[cfg(feature = "static-hy2")]
        assert!(!network(&io::Error::other(rsteria2::Error::AuthFailed(
            401
        ))));
    }
}
