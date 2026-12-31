//! Routed TCP connections and bounded UDP sessions. One UDP table belongs to
//! one ingress (TUN instance or SOCKS control connection), never a process-wide
//! socket tuple. Dropping the table cancels all its drivers, including dials.
#[cfg(test)]
mod tests;

use crate::{
    dispatch::Driver,
    dns::DnsResolver,
    outbound::{Outbound, Stream},
    pool::OutboundPool,
    router::{NetProto, Router, RuleAction, RulePlan},
    socks::{Host, Target},
    tracker::{ConnCounters, ConnGuard, CountedStream, Tracker, wait_cancel},
    udp,
};
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::UdpSocket,
    sync::{Notify, mpsc, watch},
    task::JoinSet,
    time::timeout,
};

#[derive(Clone)]
pub struct FlowManager {
    pub(crate) router: Router,
    pub(crate) pool: Arc<OutboundPool>,
    pub(crate) tracker: Arc<Tracker>,
    direct: Option<Arc<Outbound>>,
}

pub(crate) struct Session {
    driver: Arc<Outbound>,
    guard: ConnGuard,
}

impl FlowManager {
    pub fn new(
        router: Router,
        pool: Arc<OutboundPool>,
        direct: Option<Arc<Outbound>>,
        tracker: Arc<Tracker>,
    ) -> Self {
        Self {
            router,
            pool,
            direct,
            tracker,
        }
    }

    fn begin(
        &self,
        net: NetProto,
        shard: usize,
        source: String,
        target: &Target,
    ) -> io::Result<Session> {
        let plan = self.router.snapshot();
        let decision = plan.evaluate_for(self.pool.primary_protocol(), net, target);
        let (name, driver) = match decision.action {
            RuleAction::Reject => {
                use crate::diagnostics::{Level, emit, field};
                emit(Level::Warn, "rill", || {
                    format!(
                        "{} · {} → REJECT · 规则 {}",
                        net.as_str(),
                        field(&target.address()),
                        field(&decision.rule_label)
                    )
                });
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            RuleAction::Direct => (
                "DIRECT".to_owned(),
                self.direct.clone().ok_or(io::ErrorKind::Unsupported)?,
            ),
            RuleAction::Outbound(name) => {
                let (name, driver, udp) = self
                    .pool
                    .resolve_entry(&name)
                    .ok_or(io::ErrorKind::HostUnreachable)?;
                if net == NetProto::Udp && !udp {
                    return Err(io::ErrorKind::Unsupported.into());
                }
                (name, driver)
            }
        };
        let guard = self.tracker.register(
            shard,
            net.as_str(),
            source,
            target.address(),
            name,
            decision.rule_label,
        );
        if let (Some(index), Some(start)) = (decision.rule_index, plan.exit_rule_start)
            && index < start
        {
            guard.exclude_from_health();
        }
        Ok(Session { driver, guard })
    }

    pub(crate) async fn open_tcp(
        &self,
        shard: usize,
        source: String,
        target: &Target,
    ) -> io::Result<(Session, Box<dyn Stream>)> {
        let session = self.begin(NetProto::Tcp, shard, source, target)?;
        let remote = session
            .run("拨号", session.driver.open(target))
            .await?
            .ok_or(io::ErrorKind::Interrupted)?;
        session.guard.connected();
        Ok((session, remote))
    }

    pub fn tun_udp(
        &self,
        dns: Arc<DnsResolver>,
        replies: mpsc::Sender<TunReply>,
        deadline: Duration,
    ) -> UdpFlows {
        UdpFlows::new(self.clone(), 0, Some(dns), Sink::Tun(replies), deadline)
    }

    pub(crate) async fn serve_socks(
        &self,
        shard: usize,
        relay: UdpSocket,
        mut client: SocketAddr,
        deadline: Duration,
    ) -> io::Result<()> {
        let relay = Arc::new(relay);
        let mut flows = UdpFlows::new(
            self.clone(),
            shard,
            udp::resolver(),
            Sink::Socks(relay.clone()),
            deadline,
        );
        let mut buf = vec![0; udp::BUFFER];
        loop {
            let (n, from) = relay.recv_from(&mut buf).await?;
            if let Some((dst, data)) = udp::accept(&mut client, from, &buf[..n]) {
                // An invalid route or full queue only drops this datagram.
                let _ = flows.enqueue(client, dst, data);
            }
        }
    }
}

impl Session {
    async fn run<T>(
        &self,
        stage: &str,
        work: impl Future<Output = io::Result<T>>,
    ) -> io::Result<Option<T>> {
        tokio::select! {
            biased;
            _ = wait_cancel(&self.guard.cancel) => Ok(None),
            result = work => result.map(Some).inspect_err(|e| self.guard.failed(stage, e)),
        }
    }

    pub(crate) async fn relay(
        &self,
        local: impl Stream,
        remote: Box<dyn Stream>,
    ) -> io::Result<()> {
        let counted = CountedStream::new(local, self.guard.counters.clone());
        self.run("转发", self.driver.relay_boxed(Box::new(counted), remote))
            .await
            .map(|_| ())
    }
}

/// Payload, original destination (including FakeIP), original client.
pub type TunReply = (Vec<u8>, SocketAddr, SocketAddr);

#[derive(Clone)]
enum Sink {
    Tun(mpsc::Sender<TunReply>),
    Socks(Arc<UdpSocket>),
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    source: SocketAddr,
    original: Target,
}

pub(crate) struct ReturnPath {
    key: FlowKey,
    target: Target,
    sink: Sink,
    counters: Arc<ConnCounters>,
    activity: Arc<Notify>,
    rules: watch::Receiver<Arc<RulePlan>>,
    nodes: watch::Receiver<()>,
    mapping: Option<Arc<DnsResolver>>,
}

impl ReturnPath {
    pub(crate) fn current(&self) -> bool {
        !self.rules.has_changed().unwrap_or(true)
            && !self.nodes.has_changed().unwrap_or(true)
            && self
                .mapping
                .as_ref()
                .is_none_or(|dns| dns.restore_target(&self.key.original) == self.target)
    }

    pub(crate) async fn respond(&self, from: &Target, data: &[u8]) {
        // A newly bound relay may not have received a writable notification
        // yet. Await readiness in this worker, never in the ingress loop.
        if let Sink::Socks(relay) = &self.sink
            && !matches!(
                timeout(Duration::from_secs(1), relay.writable()).await,
                Ok(Ok(()))
            )
        {
            return;
        }
        if !self.current() {
            return;
        }
        // Domain resolution is owned by the proxy. A translated service can
        // reply from a different IP and port on this dedicated association.
        // Literal IP destinations, however, must match the complete endpoint.
        if from != &self.target
            && !matches!(
                (&self.target.host, &from.host),
                (Host::Domain(_), Host::Ip(_))
            )
        {
            return;
        }
        let original = &self.key.original;
        let client = self.key.source;
        match &self.sink {
            Sink::Tun(tx) => {
                let Host::Ip(ip) = original.host else { return };
                let Ok(slot) = tx.try_reserve() else { return };
                slot.send((data.to_vec(), SocketAddr::new(ip, original.port), client));
            }
            Sink::Socks(relay) => {
                let src = if original != &self.target {
                    original
                } else {
                    from
                };
                if relay
                    .try_send_to(&src.packet([0; 3], data), client)
                    .is_err()
                {
                    return;
                }
            }
        }
        self.counters.add_download(data.len() as u64);
        self.activity.notify_one();
    }
}

struct Entry {
    target: Target,
    tx: mpsc::Sender<Vec<u8>>,
    counters: Arc<ConnCounters>,
    activity: Arc<Notify>,
    task: tokio::task::AbortHandle,
}

impl Entry {
    fn send(&self, data: &[u8]) -> io::Result<()> {
        let slot = self
            .tx
            .try_reserve()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        self.counters.add_upload(data.len() as u64);
        slot.send(data.to_vec());
        self.activity.notify_one();
        Ok(())
    }
}

/// Single-owner ingress table. No lock or await on the packet submission path.
pub struct UdpFlows {
    manager: FlowManager,
    shard: usize,
    dns: Option<Arc<DnsResolver>>,
    sink: Sink,
    deadline: Duration,
    idle: Duration,
    rules: watch::Receiver<Arc<RulePlan>>,
    nodes: watch::Receiver<()>,
    entries: HashMap<FlowKey, Entry>,
    workers: JoinSet<io::Result<()>>,
}

impl UdpFlows {
    fn new(
        manager: FlowManager,
        shard: usize,
        dns: Option<Arc<DnsResolver>>,
        sink: Sink,
        deadline: Duration,
    ) -> Self {
        Self {
            rules: manager.router.subscribe(),
            nodes: manager.pool.subscribe_selection(),
            manager,
            shard,
            dns,
            sink,
            deadline,
            idle: udp::IDLE,
            entries: HashMap::new(),
            workers: JoinSet::new(),
        }
    }

    // Compatibility path owns exactly one flow. Propagate a dial or protocol
    // error instead of waiting for a reply on a channel the table holds open.
    pub(crate) async fn first_reply(
        &mut self,
        rx: &mut mpsc::Receiver<TunReply>,
    ) -> io::Result<TunReply> {
        tokio::select! {
            biased;
            packet = rx.recv() => packet.ok_or_else(|| io::ErrorKind::BrokenPipe.into()),
            result = self.workers.join_next() => {
                if let Ok(packet) = rx.try_recv() { return Ok(packet); }
                if let Some(result) = result { result??; }
                Err(io::ErrorKind::ConnectionAborted.into())
            }
        }
    }

    /// Queue a non-DNS TUN datagram. Success means admitted, not delivered.
    pub fn send(&mut self, src: SocketAddr, dst: SocketAddr, data: &[u8]) -> io::Result<()> {
        if dst.port() == 53 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.enqueue(src, Target::from(dst), data)
    }

    fn enqueue(&mut self, source: SocketAddr, original: Target, data: &[u8]) -> io::Result<()> {
        if data.len() >= udp::BUFFER || original.port == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // Subscribe before evaluating. Each worker also observes these versions
        // independently, so even an idle session stops on a policy change.
        if self.rules.has_changed().unwrap_or(true) || self.nodes.has_changed().unwrap_or(true) {
            self.rules.borrow_and_update();
            self.nodes.borrow_and_update();
            self.workers.abort_all();
            self.entries.clear();
        }
        if self.workers.try_join_next().is_some() {
            while self.workers.try_join_next().is_some() {}
            self.entries.retain(|_, entry| !entry.tx.is_closed());
        }
        let target = match &self.dns {
            Some(dns) => dns.restore_target(&original),
            None => original.clone(),
        };
        let key = FlowKey { source, original };
        if let Some(entry) = self.entries.get(&key) {
            if entry.target == target && !entry.tx.is_closed() {
                return entry.send(data);
            }
            entry.task.abort();
            self.entries.remove(&key);
        }
        if let Host::Ip(ip) = target.host
            && self.dns.as_ref().is_some_and(|dns| dns.is_fake_ip(ip))
        {
            return Err(io::ErrorKind::HostUnreachable.into());
        }
        if self.entries.len() >= udp::MAX_TARGETS {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let permit = udp::FLOWS
            .try_acquire()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let session = self
            .manager
            .begin(NetProto::Udp, self.shard, source.to_string(), &target)?;
        let (tx, queue) = mpsc::channel(udp::QUEUE);
        let counters = session.guard.counters.clone();
        let activity = Arc::new(Notify::new());
        let output = ReturnPath {
            key: key.clone(),
            target: target.clone(),
            sink: self.sink.clone(),
            counters: counters.clone(),
            activity: activity.clone(),
            rules: self.rules.clone(),
            nodes: self.nodes.clone(),
            mapping: self.dns.clone().filter(|_| key.original != target),
        };
        let flow = udp::Flow {
            dst: target.clone(),
            queue,
            output: udp::Output::Routed(Box::new(output)),
        };
        let mut rules = self.rules.clone();
        let mut nodes = self.nodes.clone();
        let (deadline, idle) = (self.deadline, self.idle);
        let wake = activity.clone();
        let task = self.workers.spawn(async move {
            let _permit = permit;
            let expired = async { while timeout(idle, wake.notified()).await.is_ok() {} };
            session
                .run("UDP", async {
                    tokio::select! {
                        biased;
                        _ = rules.changed() => Ok(()),
                        _ = nodes.changed() => Ok(()),
                        _ = expired => Ok(()),
                        result = session.driver.udp_flow(flow, deadline) => result,
                    }
                })
                .await
                .map(|_| ())
        });
        let entry = Entry {
            target,
            tx,
            counters,
            activity,
            task,
        };
        entry.send(data)?;
        self.entries.insert(key, entry);
        Ok(())
    }
}
