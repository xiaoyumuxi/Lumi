//! Multi-reactor shard pool. Every accepted connection lives on one shard's
//! single-threaded runtime from start to finish.
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{Notify, mpsc, watch},
    task::JoinSet,
};

/// Resolve a `--shards` value. `None` keeps the minimal single-shard baseline.
pub fn resolve_shards(value: Option<&str>) -> Result<usize, &'static str> {
    let Some(raw) = value else { return Ok(1) };
    if raw == "auto" {
        return Ok(std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 4))
            .unwrap_or(1));
    }
    let count: usize = raw.parse().map_err(|_| "invalid --shards")?;
    if !(1..=64).contains(&count) {
        return Err("invalid --shards");
    }
    Ok(count)
}

pub type ConnHandler =
    Arc<dyn Fn(TcpStream, usize) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync>;

const QUEUE: usize = 256;

fn wake(capacity: &Notify) {
    capacity.notify_waiters();
    // Store a permit too, so a waiter that has not polled `notified()` yet
    // cannot miss the transition.
    capacity.notify_one();
}

pub struct ShardPool {
    shards: usize,
    max_connections: usize,
    senders: Mutex<Vec<Option<mpsc::Sender<std::net::TcpStream>>>>,
    active: Vec<Arc<AtomicUsize>>,
    total: Arc<AtomicUsize>,
    capacity: Arc<Notify>,
    stop_tx: watch::Sender<bool>,
    threads: Mutex<Option<Vec<JoinHandle<()>>>>,
    next: AtomicUsize,
}

impl ShardPool {
    pub fn new(
        shards: usize,
        max_connections: usize,
        handler: ConnHandler,
    ) -> io::Result<Arc<Self>> {
        if !(1..=64).contains(&shards) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shards must be between 1 and 64",
            ));
        }
        if max_connections == 0 || max_connections > 65535 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_connections must be between 1 and 65535",
            ));
        }
        let (stop_tx, _) = watch::channel(false);
        let total = Arc::new(AtomicUsize::new(0));
        let capacity = Arc::new(Notify::new());
        let mut senders: Vec<Option<mpsc::Sender<std::net::TcpStream>>> =
            Vec::with_capacity(shards);
        let mut active = Vec::with_capacity(shards);
        let mut threads: Vec<JoinHandle<()>> = Vec::with_capacity(shards);

        for index in 0..shards {
            let (tx, rx) = mpsc::channel::<std::net::TcpStream>(QUEUE);
            let shard_active = Arc::new(AtomicUsize::new(0));
            let stop_rx = stop_tx.subscribe();
            let total = total.clone();
            let capacity = capacity.clone();
            let handler = handler.clone();
            let active_thread = shard_active.clone();
            let spawned = std::thread::Builder::new()
                .name(format!("rill-shard-{index}"))
                .spawn(move || {
                    let runtime = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(runtime) => runtime,
                        Err(error) => {
                            eprintln!("shard {index} runtime failed: {error}");
                            return;
                        }
                    };
                    runtime.block_on(shard_loop(
                        rx,
                        stop_rx,
                        active_thread,
                        total,
                        capacity,
                        handler,
                        index,
                    ));
                });
            let handle = match spawned {
                Ok(handle) => handle,
                Err(error) => {
                    let _ = stop_tx.send(true);
                    drop(senders);
                    for handle in threads {
                        let _ = handle.join();
                    }
                    return Err(io::Error::new(io::ErrorKind::Other, error.to_string()));
                }
            };
            senders.push(Some(tx));
            active.push(shard_active);
            threads.push(handle);
        }

        Ok(Arc::new(Self {
            shards,
            max_connections,
            senders: Mutex::new(senders),
            active,
            total,
            capacity,
            stop_tx,
            threads: Mutex::new(Some(threads)),
            next: AtomicUsize::new(0),
        }))
    }

    pub fn shards(&self) -> usize {
        self.shards
    }

    pub fn total_counter(&self) -> Arc<AtomicUsize> {
        self.total.clone()
    }

    pub fn active_total(&self) -> usize {
        self.total.load(Ordering::Relaxed)
    }

    /// Wait until at least one global connection slot is free. No periodic
    /// wakeups: the waiter parks on the notification until a shard releases.
    pub async fn wait_for_capacity(&self) {
        loop {
            if self.total.load(Ordering::Relaxed) < self.max_connections {
                return;
            }
            let notified = self.capacity.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.total.load(Ordering::Relaxed) < self.max_connections {
                return;
            }
            notified.await;
        }
    }

    /// Reserve one global slot if available.
    pub fn try_reserve(&self) -> bool {
        let mut current = self.total.load(Ordering::Relaxed);
        loop {
            if current >= self.max_connections {
                return false;
            }
            match self.total.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    /// Send a stream whose slot has already been reserved by `try_reserve`.
    pub async fn dispatch_reserved(&self, stream: TcpStream) -> io::Result<()> {
        let std_stream = stream.into_std()?;
        let index = self.pick_shard();
        let sender = {
            let senders = self.senders.lock().unwrap_or_else(|e| e.into_inner());
            senders.get(index).and_then(|s| s.clone())
        };
        let Some(sender) = sender else {
            self.total.fetch_sub(1, Ordering::Relaxed);
            wake(&self.capacity);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "shard is shutting down",
            ));
        };
        if sender.send(std_stream).await.is_err() {
            self.total.fetch_sub(1, Ordering::Relaxed);
            wake(&self.capacity);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "shard is shutting down",
            ));
        }
        Ok(())
    }

    /// Convenience wrapper: wait for capacity, reserve, then dispatch.
    pub async fn submit(&self, stream: TcpStream) -> io::Result<()> {
        loop {
            self.wait_for_capacity().await;
            if self.try_reserve() {
                return self.dispatch_reserved(stream).await;
            }
        }
    }

    fn pick_shard(&self) -> usize {
        let start = self.next.fetch_add(1, Ordering::Relaxed) % self.shards;
        let mut best = start;
        let mut best_load = self.active[start].load(Ordering::Relaxed);
        for offset in 1..self.shards {
            let index = (start + offset) % self.shards;
            let load = self.active[index].load(Ordering::Relaxed);
            if load < best_load {
                best = index;
                best_load = load;
            }
        }
        best
    }

    /// Stop accepting work, abort active shard tasks, and join every OS thread.
    pub async fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
        if let Ok(mut senders) = self.senders.lock() {
            senders.clear();
        }
        let handles = self
            .threads
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(handles) = handles {
            let join = tokio::task::spawn_blocking(move || {
                for handle in handles {
                    let _ = handle.join();
                }
            });
            let _ = join.await;
        }
    }
}

impl Drop for ShardPool {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Ok(mut senders) = self.senders.lock() {
            senders.clear();
        }
        if let Ok(mut guard) = self.threads.lock() {
            if let Some(handles) = guard.take() {
                for handle in handles {
                    let _ = handle.join();
                }
            }
        }
    }
}

async fn shard_loop(
    mut rx: mpsc::Receiver<std::net::TcpStream>,
    mut stop: watch::Receiver<bool>,
    active: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    capacity: Arc<Notify>,
    handler: ConnHandler,
    shard: usize,
) {
    let mut tasks = JoinSet::new();
    let mut rx_open = true;
    let mut aborted = false;
    loop {
        if !rx_open && tasks.is_empty() {
            break;
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    aborted = true;
                    break;
                }
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                active.fetch_sub(1, Ordering::Relaxed);
                total.fetch_sub(1, Ordering::Relaxed);
                wake(&capacity);
                if let Err(error) = result {
                    if !error.is_cancelled() {
                        eprintln!("connection task terminated unexpectedly");
                    }
                }
            }
            message = rx.recv(), if rx_open => {
                match message {
                    Some(stream) => match TcpStream::from_std(stream) {
                        Ok(stream) => {
                            active.fetch_add(1, Ordering::Relaxed);
                            tasks.spawn(handler(stream, shard));
                        }
                        Err(error) => {
                            total.fetch_sub(1, Ordering::Relaxed);
                            wake(&capacity);
                            eprintln!("connection setup failed: {error}");
                        }
                    },
                    None => rx_open = false,
                }
            }
        }
    }
    if aborted || !tasks.is_empty() {
        tasks.shutdown().await;
        let remaining = active.swap(0, Ordering::Relaxed);
        if remaining > 0 {
            total.fetch_sub(remaining, Ordering::Relaxed);
            wake(&capacity);
        }
    }
}

/// Exposed for tests: sleep helper to avoid pulling tokio::time in callers.
pub async fn pause(duration: Duration) {
    tokio::time::sleep(duration).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{sleep, timeout},
    };

    #[tokio::test]
    async fn four_shards_forward_concurrently_on_named_threads() {
        let barrier = Arc::new(tokio::sync::Barrier::new(4));
        let names = Arc::new(Mutex::new(Vec::new()));
        let handler_barrier = barrier.clone();
        let handler_names = names.clone();
        let handler: ConnHandler = Arc::new(move |mut stream, shard| {
            let barrier = handler_barrier.clone();
            let names = handler_names.clone();
            Box::pin(async move {
                if let Ok(mut names) = names.lock() {
                    names.push(format!(
                        "{}/{}",
                        shard,
                        std::thread::current().name().unwrap_or("")
                    ));
                }
                // A single shard cannot satisfy this barrier: it proves all
                // four connections are being driven by distinct reactors.
                barrier.wait().await;
                let mut buf = [0u8; 2];
                stream.read_exact(&mut buf).await?;
                stream.write_all(&buf).await?;
                Ok(())
            })
        });
        let pool = ShardPool::new(4, 16, handler).unwrap();
        assert_eq!(pool.shards(), 4);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut clients = Vec::new();
        for _ in 0..4 {
            let client = tokio::spawn(async move {
                let mut client = TcpStream::connect(addr).await.unwrap();
                client.write_all(b"hi").await.unwrap();
                let mut buf = [0u8; 2];
                client.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"hi");
            });
            let (stream, _) = listener.accept().await.unwrap();
            pool.submit(stream).await.unwrap();
            clients.push(client);
        }
        timeout(Duration::from_secs(3), async {
            for client in clients {
                client.await.unwrap();
            }
        })
        .await
        .unwrap();
        timeout(Duration::from_secs(2), async {
            while pool.active_total() != 0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let recorded = names.lock().unwrap().clone();
        assert_eq!(recorded.len(), 4);
        let mut threads = std::collections::HashSet::new();
        for entry in recorded {
            let (shard, thread) = entry.split_once('/').unwrap();
            assert!(thread.starts_with("rill-shard-"), "{thread}");
            threads.insert(thread.to_string());
            assert!(shard.parse::<usize>().unwrap() < 4);
        }
        assert_eq!(threads.len(), 4);
        timeout(Duration::from_secs(2), pool.shutdown()).await.unwrap();
        assert_eq!(pool.active_total(), 0);
    }

    #[tokio::test]
    async fn max_connections_waits_for_release_without_busy_polling() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let handler_gate = gate.clone();
        let handler_started = started.clone();
        let handler: ConnHandler = Arc::new(move |stream, _| {
            let gate = handler_gate.clone();
            let started = handler_started.clone();
            Box::pin(async move {
                started.fetch_add(1, Ordering::SeqCst);
                let _permit = gate.acquire().await.unwrap();
                drop(stream);
                Ok(())
            })
        });
        let pool = ShardPool::new(2, 1, handler).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let first_client = TcpStream::connect(addr).await.unwrap();
        let (first, _) = listener.accept().await.unwrap();
        pool.submit(first).await.unwrap();
        timeout(Duration::from_secs(1), async {
            while started.load(Ordering::SeqCst) != 1 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        let second_client = TcpStream::connect(addr).await.unwrap();
        let (second, _) = listener.accept().await.unwrap();
        let pool_for_submit = pool.clone();
        let mut pending = tokio::spawn(async move { pool_for_submit.submit(second).await });
        assert!(
            timeout(Duration::from_millis(100), &mut pending)
                .await
                .is_err()
        );
        assert_eq!(pool.active_total(), 1);
        assert_eq!(started.load(Ordering::SeqCst), 1);

        gate.add_permits(1);
        timeout(Duration::from_secs(2), &mut pending)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(1), async {
            while started.load(Ordering::SeqCst) != 2 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        gate.add_permits(1);
        timeout(Duration::from_secs(2), async {
            while pool.active_total() != 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        drop(first_client);
        drop(second_client);
        pool.shutdown().await;
    }

    #[tokio::test]
    async fn graceful_shutdown_aborts_active_tasks_and_joins_threads() {
        let started = Arc::new(AtomicUsize::new(0));
        let handler_started = started.clone();
        let handler: ConnHandler = Arc::new(move |stream, _| {
            let started = handler_started.clone();
            Box::pin(async move {
                started.fetch_add(1, Ordering::SeqCst);
                let _stream = stream;
                std::future::pending::<()>().await;
                Ok(())
            })
        });
        let pool = ShardPool::new(3, 8, handler).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut clients = Vec::new();
        for _ in 0..3 {
            clients.push(TcpStream::connect(addr).await.unwrap());
            let (stream, _) = listener.accept().await.unwrap();
            pool.submit(stream).await.unwrap();
        }
        timeout(Duration::from_secs(1), async {
            while started.load(Ordering::SeqCst) != 3 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        timeout(Duration::from_secs(2), pool.shutdown())
            .await
            .unwrap();
        assert_eq!(pool.active_total(), 0);
        // Shutdown is idempotent once all threads were joined.
        pool.shutdown().await;
        drop(clients);
    }

    #[test]
    fn shards_cli_resolution() {
        assert_eq!(resolve_shards(None).unwrap(), 1);
        assert_eq!(resolve_shards(Some("1")).unwrap(), 1);
        assert_eq!(resolve_shards(Some("64")).unwrap(), 64);
        assert!(resolve_shards(Some("0")).is_err());
        assert!(resolve_shards(Some("65")).is_err());
        assert!(resolve_shards(Some("nope")).is_err());
        let auto = resolve_shards(Some("auto")).unwrap();
        assert!((1..=4).contains(&auto));
    }
}
