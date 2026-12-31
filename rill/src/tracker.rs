//! Connection tracking and byte accounting outside `rill-relay`.
use crate::{
    diagnostics::{Level, emit, field},
    dispatch::Driver,
    network_health::runtime::{Health, Observation},
    outbound::Outbound,
    socks::Target,
};
use serde_json::{Value, json};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::Notify,
};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub struct ConnCounters {
    id: u64,
    half_closed: AtomicBool,
    observation: Option<Observation>,
    upload: AtomicU64,
    download: AtomicU64,
    upload_total: Arc<AtomicU64>,
    download_total: Arc<AtomicU64>,
}

impl ConnCounters {
    fn new(
        id: u64,
        upload_total: Arc<AtomicU64>,
        download_total: Arc<AtomicU64>,
        observation: Option<Observation>,
    ) -> Self {
        Self {
            id,
            half_closed: AtomicBool::new(false),
            observation,
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            upload_total,
            download_total,
        }
    }

    fn half_close(&self, direction: &str) {
        if !self.half_closed.swap(true, Ordering::Relaxed) {
            emit(Level::Debug, "rill", || {
                format!("TCP #{} · {direction}结束 · 等待反向传输", self.id)
            });
        }
    }

    pub fn add_upload(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.upload.fetch_add(bytes, Ordering::Relaxed);
        self.upload_total.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_download(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        if self.download.fetch_add(bytes, Ordering::Relaxed) == 0
            && let Some(sample) = &self.observation
        {
            sample.response();
        }
        self.download_total.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn upload(&self) -> u64 {
        self.upload.load(Ordering::Relaxed)
    }

    pub fn download(&self) -> u64 {
        self.download.load(Ordering::Relaxed)
    }
}

/// Wraps a local socket. Reads count as upload (client -> proxy) and writes
/// count as download (proxy -> client).
pub struct CountedStream<S> {
    inner: S,
    counters: Arc<ConnCounters>,
}

impl<S> CountedStream<S> {
    pub fn new(inner: S, counters: Arc<ConnCounters>) -> Self {
        Self { inner, counters }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled = buf.filled().len().saturating_sub(before);
                if filled == 0 && buf.remaining() != 0 {
                    this.counters.half_close("上传");
                }
                this.counters.add_upload(filled as u64);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                this.counters.add_download(written as u64);
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.counters.half_close("下载");
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub struct ConnEntry {
    pub id: u64,
    pub shard: usize,
    pub network: &'static str,
    pub source: String,
    pub target: String,
    pub outbound: String,
    pub rule: String,
    pub started_at_ms: u64,
    pub counters: Arc<ConnCounters>,
    pub cancel: Arc<Notify>,
}

pub struct Tracker {
    pub(crate) health: Arc<Health>,
    pub(crate) exit_health: Arc<Health>,
    shards: usize,
    buckets: Vec<Mutex<HashMap<u64, ConnEntry>>>,
    next_id: AtomicU64,
    upload_total: Arc<AtomicU64>,
    download_total: Arc<AtomicU64>,
    active_count: AtomicUsize,
}

pub struct ConnGuard {
    tracker: Arc<Tracker>,
    id: u64,
    shard: usize,
    started: std::time::Instant,
    pub counters: Arc<ConnCounters>,
    pub cancel: Arc<Notify>,
}

impl ConnGuard {
    pub(crate) fn exclude_from_health(&self) {
        if let Some(sample) = &self.counters.observation {
            sample.cancel();
        }
    }

    pub fn connected(&self) {
        emit(Level::Debug, "rill", || {
            format!(
                "TCP #{} · 出站已连接 · {} ms",
                self.id,
                self.started.elapsed().as_millis()
            )
        });
    }

    pub fn failed(&self, stage: &str, error: &io::Error) {
        let stalled = error.kind() == io::ErrorKind::TimedOut
            && self.counters.half_closed.load(Ordering::Relaxed);
        if let Some(sample) = &self.counters.observation {
            // A half-close cleanup deadline isn't evidence of a bad path.
            if stalled {
                sample.cancel();
            } else {
                sample.failed(error);
            }
        }
        let level = if stalled || error.kind() == io::ErrorKind::ConnectionReset {
            Level::Warn
        } else {
            Level::Error
        };
        emit(level, "rill", || {
            let cause = if stalled {
                "半关闭超时，回收连接".to_owned()
            } else {
                format!("{stage}失败 · {:?}", error.kind())
            };
            format!(
                "#{} · {cause} · {} ms",
                self.id,
                self.started.elapsed().as_millis()
            )
        });
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn shard(&self) -> usize {
        self.shard
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let removed = {
            let mut bucket = self.tracker.buckets[self.shard]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            bucket.remove(&self.id)
        };
        if let Some(entry) = removed {
            if self.counters.download() == 0
                && let Some(sample) = &self.counters.observation
            {
                sample.unanswered(self.counters.upload() > 0);
            }
            self.tracker.active_count.fetch_sub(1, Ordering::Relaxed);
            emit(Level::Debug, "rill", || {
                format!(
                    "{} #{} · 已释放 · {} ms · ↑{} B ↓{} B",
                    entry.network.to_ascii_uppercase(),
                    self.id,
                    self.started.elapsed().as_millis(),
                    self.counters.upload(),
                    self.counters.download()
                )
            });
        }
    }
}

fn wake(cancel: &Notify) {
    cancel.notify_waiters();
    cancel.notify_one();
}

/// Wait for a connection cancellation notification, including one that fired
/// before this future was first polled.
pub async fn wait_cancel(cancel: &Notify) {
    let notified = cancel.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    notified.await;
}

impl Tracker {
    pub fn new(shards: usize) -> Arc<Self> {
        let shards = shards.max(1);
        let health = Arc::new(Health::default());
        Arc::new(Self {
            exit_health: Arc::new(health.sibling()),
            health,
            shards,
            buckets: (0..shards).map(|_| Mutex::new(HashMap::new())).collect(),
            next_id: AtomicU64::new(1),
            upload_total: Arc::new(AtomicU64::new(0)),
            download_total: Arc::new(AtomicU64::new(0)),
            active_count: AtomicUsize::new(0),
        })
    }

    pub fn shards(&self) -> usize {
        self.shards
    }

    pub fn upload_total(&self) -> u64 {
        self.upload_total.load(Ordering::Relaxed)
    }

    pub fn download_total(&self) -> u64 {
        self.download_total.load(Ordering::Relaxed)
    }

    pub fn active_count(&self) -> usize {
        self.active_count.load(Ordering::Relaxed)
    }

    pub fn register(
        self: &Arc<Self>,
        shard: usize,
        network: &'static str,
        source: String,
        target: String,
        outbound: String,
        rule: String,
    ) -> ConnGuard {
        let shard = shard % self.shards;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let counters = Arc::new(ConnCounters::new(
            id,
            self.upload_total.clone(),
            self.download_total.clone(),
            if network == "tcp" {
                self.observe_outbound(&outbound)
            } else {
                None
            },
        ));
        let cancel = Arc::new(Notify::new());
        let started = std::time::Instant::now();
        let origin = if outbound.eq_ignore_ascii_case("tailscale") {
            "tailscale"
        } else {
            "rill"
        };
        emit(Level::Info, origin, || {
            format!(
                "{} #{id} · {} → {} · 规则 {}",
                network.to_ascii_uppercase(),
                field(&target),
                field(&outbound),
                field(&rule)
            )
        });
        emit(Level::Trace, origin, || {
            format!("#{id} · 注册连接 · 分片 {shard} · 来源 {}", field(&source))
        });
        let entry = ConnEntry {
            id,
            shard,
            network,
            source,
            target,
            outbound,
            rule,
            started_at_ms: now_ms(),
            counters: counters.clone(),
            cancel: cancel.clone(),
        };
        {
            let mut bucket = self.buckets[shard]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            bucket.insert(id, entry);
        }
        self.active_count.fetch_add(1, Ordering::Relaxed);
        ConnGuard {
            tracker: Arc::clone(self),
            started,
            id,
            shard,
            counters,
            cancel,
        }
    }

    pub fn close(&self, id: u64) -> bool {
        let mut found = None;
        for bucket in &self.buckets {
            let guard = bucket.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get(&id) {
                if let Some(sample) = &entry.counters.observation {
                    sample.cancel();
                }
                found = Some(entry.cancel.clone());
                break;
            }
        }
        if let Some(cancel) = found {
            wake(&cancel);
            true
        } else {
            false
        }
    }

    pub fn close_all(&self) -> usize {
        let mut cancels = Vec::new();
        for bucket in &self.buckets {
            let guard = bucket.lock().unwrap_or_else(|e| e.into_inner());
            for entry in guard.values() {
                if let Some(sample) = &entry.counters.observation {
                    sample.cancel();
                }
                cancels.push(entry.cancel.clone());
            }
        }
        let count = cancels.len();
        for cancel in cancels {
            wake(&cancel);
        }
        count
    }

    pub fn snapshot(&self) -> Value {
        const LIMIT: usize = 500;
        // Select IDs first. Building JSON for every flow and then truncating it
        // made peak allocation on every UI poll scale with the entire table.
        let mut newest = BinaryHeap::new();
        let mut half_closed = 0;
        for bucket in &self.buckets {
            let guard = bucket.lock().unwrap_or_else(|e| e.into_inner());
            for entry in guard.values() {
                half_closed += usize::from(entry.counters.half_closed.load(Ordering::Relaxed));
                let key = Reverse((entry.id, entry.shard));
                if newest.len() < LIMIT {
                    newest.push(key);
                } else if let Some(mut oldest) = newest.peek_mut()
                    && key < *oldest
                {
                    *oldest = key;
                }
            }
        }
        let mut connections = Vec::with_capacity(newest.len());
        for Reverse((id, shard)) in newest.into_sorted_vec() {
            let guard = self.buckets[shard]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // IDs are never reused. A flow can finish between these two passes.
            let Some(entry) = guard.get(&id) else {
                continue;
            };
            connections.push(json!({
                "id": entry.id,
                "network": entry.network,
                "source": entry.source,
                "target": entry.target,
                "outbound": entry.outbound,
                "rule": entry.rule,
                "startedAt": entry.started_at_ms,
                "startedAtMs": entry.started_at_ms,
                "upload": entry.counters.upload(),
                "download": entry.counters.download(),
                "halfClosed": entry.counters.half_closed.load(Ordering::Relaxed),
            }));
        }
        let mut snapshot = json!({
            "uploadTotal": self.upload_total(),
            "downloadTotal": self.download_total(),
            "activeCount": self.active_count(),
            "halfClosedCount": half_closed,
            "shards": self.shards,
        });
        snapshot["connections"] = Value::Array(connections);
        snapshot
    }
}

#[derive(Clone)]
pub struct TrackContext {
    pub tracker: Arc<Tracker>,
    pub shard: usize,
    pub source: String,
}

impl TrackContext {
    pub fn register(
        &self,
        network: &'static str,
        target: String,
        outbound: String,
        rule: String,
    ) -> ConnGuard {
        self.tracker.register(
            self.shard,
            network,
            self.source.clone(),
            target,
            outbound,
            rule,
        )
    }
}

/// Scope the UDP task-local counters for a driver's associate future.
pub async fn scope_udp_counters<F: std::future::Future>(
    counters: Arc<ConnCounters>,
    future: F,
) -> F::Output {
    crate::forward::udp::scope_udp(counters, future).await
}

/// Driver wrapper used by non-failover endpoints. One instance per connection.
pub struct TrackedOutbound {
    outbound: Arc<Outbound>,
    tracker: Arc<Tracker>,
    shard: usize,
    source: String,
    name: String,
    rule: String,
    guard: OnceLock<ConnGuard>,
}

impl TrackedOutbound {
    pub fn new(
        outbound: Arc<Outbound>,
        tracker: Arc<Tracker>,
        shard: usize,
        source: String,
        name: String,
        rule: String,
    ) -> Self {
        Self {
            outbound,
            tracker,
            shard,
            source,
            name,
            rule,
            guard: OnceLock::new(),
        }
    }

    pub fn outbound(&self) -> &Arc<Outbound> {
        &self.outbound
    }
}

impl Driver for TrackedOutbound {
    async fn open_forward<'a>(
        &'a self,
        target: &Target,
        local: tokio::io::DuplexStream,
    ) -> io::Result<crate::dispatch::Forward<'a>> {
        let guard = self.tracker.register(
            self.shard,
            "tcp",
            self.source.clone(),
            target.address(),
            self.name.clone(),
            self.rule.clone(),
        );
        let remote = self
            .outbound
            .open(target)
            .await
            .inspect_err(|e| guard.failed("拨号", e))?;
        guard.connected();
        Ok(Box::pin(async move {
            let counted = CountedStream::new(local, guard.counters.clone());
            tokio::select! {
                biased;
                _ = wait_cancel(&guard.cancel) => Ok(()),
                result = self.outbound.relay_boxed(Box::new(counted), remote) => result.inspect_err(|e| guard.failed("转发", e)),
            }
        }))
    }

    type Connection = <Outbound as Driver>::Connection;

    async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
        let guard = self.tracker.register(
            self.shard,
            "tcp",
            self.source.clone(),
            target.address(),
            self.name.clone(),
            self.rule.clone(),
        );
        if self.guard.set(guard).is_err() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let guard = self.guard.get().ok_or(io::ErrorKind::NotConnected)?;
        self.outbound
            .open(target)
            .await
            .inspect(|_| guard.connected())
            .inspect_err(|e| guard.failed("拨号", e))
    }

    async fn relay(&self, local: TcpStream, remote: Self::Connection) -> io::Result<()> {
        let guard = self.guard.get().ok_or(io::ErrorKind::NotConnected)?;
        let counted = CountedStream::new(local, guard.counters.clone());
        let cancelled = wait_cancel(&guard.cancel);
        tokio::pin!(cancelled);
        tokio::select! {
            biased;
            _ = &mut cancelled => Ok(()),
            result = self.outbound.relay_counted(counted, remote) => result.inspect_err(|e| guard.failed("转发", e)),
        }
    }

    async fn associate(
        &self,
        control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        let guard = self.tracker.register(
            self.shard,
            "udp",
            self.source.clone(),
            hint.address(),
            self.name.clone(),
            self.rule.clone(),
        );
        let cancelled = wait_cancel(&guard.cancel);
        tokio::pin!(cancelled);
        let future = scope_udp_counters(
            guard.counters.clone(),
            self.outbound.associate(control, hint, deadline),
        );
        tokio::pin!(future);
        tokio::select! {
            biased;
            _ = &mut cancelled => Ok(()),
            result = &mut future => result.inspect_err(|e| guard.failed("UDP", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn counted_stream_directions_and_global_totals() {
        let tracker = Tracker::new(2);
        let guard = tracker.register(
            1,
            "tcp",
            "127.0.0.1:1111".into(),
            "example.com:80".into(),
            "A".into(),
            "default".into(),
        );
        let (local, mut peer) = tokio::io::duplex(1024);
        let mut counted = CountedStream::new(local, guard.counters.clone());
        counted.write_all(b"abcde").await.unwrap();
        let mut buf = [0u8; 5];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"abcde");
        assert_eq!(guard.counters.download(), 5);
        assert_eq!(guard.counters.upload(), 0);
        peer.write_all(b"1234567").await.unwrap();
        let mut buf = [0u8; 7];
        counted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"1234567");
        assert_eq!(guard.counters.upload(), 7);
        assert_eq!(guard.counters.download(), 5);
        assert_eq!(tracker.upload_total(), 7);
        assert_eq!(tracker.download_total(), 5);
    }

    #[tokio::test]
    async fn snapshot_limits_details_not_totals_and_marks_both_fin_directions() {
        let tracker = Tracker::new(4);
        let mut flows: Vec<_> = (0..600)
            .map(|i| tracker.register(i, "tcp", "".into(), "".into(), "A".into(), "".into()))
            .collect();
        let (local, mut peer) = tokio::io::duplex(4);
        let mut first = CountedStream::new(local, flows[0].counters.clone());
        peer.shutdown().await.unwrap();
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
        let (local, _peer) = tokio::io::duplex(4);
        let mut last = CountedStream::new(local, flows.last().unwrap().counters.clone());
        last.shutdown().await.unwrap();
        let page = tracker.snapshot();
        let rows = page["connections"].as_array().unwrap();
        assert_eq!(page["activeCount"], 600);
        assert_eq!(page["halfClosedCount"], 2);
        assert_eq!(rows.len(), 500);
        assert_eq!(rows[0]["halfClosed"], true);
        assert_eq!(rows[1]["halfClosed"], false);
        for (row, guard) in rows.iter().zip(flows.iter().rev()) {
            assert_eq!(row["id"], guard.id());
        }
        flows.clear();
        assert_eq!(tracker.snapshot()["halfClosedCount"], 0);
        assert_eq!(tracker.active_count(), 0);
    }

    #[tokio::test]
    async fn snapshot_close_and_drop_lifecycle() {
        let tracker = Tracker::new(2);
        let first = tracker.register(
            0,
            "tcp",
            "127.0.0.1:1001".into(),
            "a.test:443".into(),
            "A".into(),
            "default".into(),
        );
        let second = tracker.register(
            1,
            "udp",
            "127.0.0.1:1002".into(),
            "b.test:53".into(),
            "B".into(),
            "failover".into(),
        );
        assert_eq!(tracker.active_count(), 2);
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot["activeCount"], 2);
        assert_eq!(snapshot["shards"], 2);
        let connections = snapshot["connections"].as_array().unwrap();
        assert_eq!(connections.len(), 2);
        assert_eq!(connections[0]["id"], second.id());
        assert_eq!(connections[0]["network"], "udp");
        assert_eq!(connections[0]["outbound"], "B");
        assert_eq!(connections[1]["id"], first.id());
        assert_eq!(connections[1]["target"], "a.test:443");

        assert!(tracker.close(first.id()));
        // Cancellation must be observable even if wait starts afterwards.
        tokio::time::timeout(Duration::from_secs(1), wait_cancel(&first.cancel))
            .await
            .unwrap();
        drop(first);
        assert_eq!(tracker.active_count(), 1);
        assert_eq!(
            tracker.snapshot()["connections"].as_array().unwrap().len(),
            1
        );
        assert_eq!(tracker.close_all(), 1);
        tokio::time::timeout(Duration::from_secs(1), wait_cancel(&second.cancel))
            .await
            .unwrap();
        drop(second);
        assert_eq!(tracker.active_count(), 0);
        assert!(!tracker.close(12345));
    }

    #[tokio::test]
    async fn tracked_udp_task_local_scope() {
        let tracker = Tracker::new(1);
        let guard = tracker.register(
            0,
            "udp",
            "127.0.0.1:5000".into(),
            "dns.test:53".into(),
            "A".into(),
            "default".into(),
        );
        let counters = guard.counters.clone();
        let future = scope_udp_counters(counters, async {
            crate::forward::udp::UDP_COUNTERS.with(|counters| {
                counters.add_upload(11);
                counters.add_download(22);
            });
        });
        future.await;
        assert_eq!(guard.counters.upload(), 11);
        assert_eq!(guard.counters.download(), 22);
        assert_eq!(tracker.upload_total(), 11);
        assert_eq!(tracker.download_total(), 22);
    }

    #[tokio::test]
    async fn udp_accept_and_respond_count_payload_only() {
        let tracker = Tracker::new(1);
        let guard = tracker.register(
            0,
            "udp",
            "127.0.0.1:40000".into(),
            "127.0.0.1:443".into(),
            "A".into(),
            "default".into(),
        );
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = receiver.local_addr().unwrap();
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1, 0x01, 0xbb];
        packet.extend_from_slice(b"hello");
        let counters = guard.counters.clone();
        scope_udp_counters(counters, async {
            let mut peer = client;
            let (target, payload) =
                crate::forward::udp::accept(&mut peer, client, &packet).unwrap();
            assert_eq!(payload, b"hello");
            assert_eq!(peer, client);
            crate::forward::udp::respond(&relay, client, &target, b"world!").await;
        })
        .await;
        let mut buf = [0u8; 128];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), receiver.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 6);
        assert_eq!(&buf[n - 6..n], b"world!");
        assert_eq!(guard.counters.upload(), 5);
        assert_eq!(guard.counters.download(), 6);
        assert_eq!(tracker.upload_total(), 5);
        assert_eq!(tracker.download_total(), 6);
    }

    struct Echo;

    impl Driver for Echo {
        type Connection = tokio::io::DuplexStream;
        async fn open(&self, _: &Target) -> io::Result<Self::Connection> {
            let (local, mut remote) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                loop {
                    match remote.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if remote.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            Ok(local)
        }
    }

    #[tokio::test]
    async fn tracked_outbound_counts_tcp_and_close_interrupts_relay() {
        let tracker = Tracker::new(1);
        let outbound = Arc::new(Outbound::new(Echo));
        let tracked = Arc::new(TrackedOutbound::new(
            outbound,
            tracker.clone(),
            0,
            "127.0.0.1:9000".into(),
            "A".into(),
            "default".into(),
        ));
        let target = Target::from_address("echo.test:80").unwrap();
        let remote = tracked.open(&target).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client.write_all(b"hello world").await.unwrap();
            let mut reply = [0u8; 11];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"hello world");
            // Keep the connection open until the tracker cancels it.
            let mut byte = [0u8; 1];
            let n = client.read(&mut byte).await.unwrap();
            assert_eq!(n, 0);
        });
        let (server, _) = listener.accept().await.unwrap();
        let relay = {
            let tracked = tracked.clone();
            tokio::spawn(async move { tracked.relay(server, remote).await })
        };
        // Wait until bytes are counted.
        let mut id = 0;
        for _ in 0..50 {
            let snapshot = tracker.snapshot();
            let connections = snapshot["connections"].as_array().unwrap();
            if !connections.is_empty() && connections[0]["upload"] == 11 {
                id = connections[0]["id"].as_u64().unwrap();
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_ne!(id, 0);
        let snapshot = tracker.snapshot();
        let entry = &snapshot["connections"][0];
        assert_eq!(entry["upload"], 11);
        assert_eq!(entry["download"], 11);
        assert_eq!(entry["network"], "tcp");
        assert_eq!(entry["outbound"], "A");
        assert_eq!(tracker.upload_total(), 11);
        assert_eq!(tracker.download_total(), 11);

        assert!(tracker.close(id));
        tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), client)
            .await
            .unwrap()
            .unwrap();
        drop(tracked);
        assert_eq!(tracker.active_count(), 0);
        assert_eq!(tracker.snapshot()["connections"], serde_json::json!([]));
    }
}
