//! Lumi: demand-driven buffers for active opens only. All mutations run
//! under the same exclusive socket borrow as normal smoltcp I/O.
use super::{Socket, SocketBuffer};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const RX_START: usize = 16 * 1024;
const TX_START: usize = 4 * 1024;
const IDLE: Duration = Duration::from_secs(2);

/// Shared limit on additional ring bytes (not base buffers or allocator overhead).
#[derive(Debug)]
pub struct BufferBudget {
    limit: usize,
    used: AtomicUsize,
}

impl BufferBudget {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
        }
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    fn reserve(&self, bytes: usize) -> bool {
        let mut used = self.used();
        loop {
            if bytes > self.limit - used {
                return false;
            }
            match self.used.compare_exchange_weak(
                used,
                used + bytes,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => used = actual,
            }
        }
    }
}

// Owned by the socket, not the stream handles: splitting, cancellation and
// movement through SocketSet cannot release credit while the rings are live.
#[derive(Debug)]
pub(super) struct Demand {
    budget: Arc<BufferBudget>,
    charged: usize,
    rx_limit: usize,
    tx_limit: usize,
    read_since: Instant,
    read_bytes: usize,
    empty_since: Option<Instant>,
}

impl Demand {
    fn grow(&mut self, ring: &mut SocketBuffer<'_>, limit: usize) {
        let old = ring.capacity();
        let next = old.saturating_mul(4).min(limit);
        if next <= old || !self.budget.reserve(next - old) {
            return;
        }
        if ring.grow(next) {
            self.charged += next - old;
        } else {
            self.budget.used.fetch_sub(next - old, Ordering::Relaxed);
        }
    }

    fn release(&mut self, bytes: usize) {
        self.charged -= bytes;
        self.budget.used.fetch_sub(bytes, Ordering::Relaxed);
    }
}

impl Drop for Demand {
    fn drop(&mut self) {
        self.release(self.charged);
    }
}

impl Socket<'static> {
    /// Only the small starting rings are allocated. The SYN must nevertheless
    /// negotiate a scale sufficient for the maximum *future* receive window.
    pub fn new_demand(rx_limit: usize, tx_limit: usize, budget: Arc<BufferBudget>) -> Self {
        assert!((1..=1 << 30).contains(&rx_limit) && (1..=1 << 30).contains(&tx_limit));
        let mut socket = Self::new(
            SocketBuffer::new(vec![0; rx_limit.min(RX_START)]),
            SocketBuffer::new(vec![0; tx_limit.min(TX_START)]),
        );
        socket.demand = Some(Box::new(Demand {
            budget,
            charged: 0,
            rx_limit,
            tx_limit,
            read_since: Instant::now(),
            read_bytes: 0,
            empty_since: None,
        }));
        socket
    }
}

impl Socket<'_> {
    /// Backing Vec capacities, including any unused reserved space.
    pub fn allocated_bytes(&self) -> (usize, usize) {
        (
            self.rx_buffer.allocated_bytes(),
            self.tx_buffer.allocated_bytes(),
        )
    }

    pub(super) fn scale_capacity(&self) -> usize {
        self.demand
            .as_ref()
            .map_or(self.rx_buffer.capacity(), |d| d.rx_limit)
    }

    /// Count successful application drains, not repeated peeks or duplicate
    /// segments. Even a reader keeping the queue nearly empty can be BDP-bound.
    pub fn note_read(&mut self, bytes: usize) {
        let Some(d) = self.demand.as_mut() else {
            return;
        };
        let capacity = self.rx_buffer.capacity();
        let limit = d.rx_limit.min((u16::MAX as usize) << self.remote_win_shift);
        if capacity >= limit || self.rx_fin_received {
            return;
        }
        let now = Instant::now();
        if now.duration_since(d.read_since) >= Duration::from_secs(1) {
            d.read_since = now;
            d.read_bytes = 0;
        }
        d.read_bytes = d.read_bytes.saturating_add(bytes);
        // Two bursts within the first window can open the full BDP without
        // waiting an extra round trip for the intermediate window to fill.
        const BURST: usize = 6 * 1024;
        if d.read_bytes >= BURST {
            d.grow(&mut self.rx_buffer, limit);
            d.read_since = now;
            d.read_bytes = 0;
        }
    }

    pub(super) fn write_pressure(&mut self) {
        let Some(d) = self.demand.as_mut() else {
            return;
        };
        d.empty_since = None;
        if self.tx_buffer.is_full() {
            d.grow(&mut self.tx_buffer, d.tx_limit);
        }
    }

    /// LAST-ACK can finish before the async writer is polled again. Retain
    /// EOF and any unread bytes for that handle, not the spent ring credit.
    pub fn retain_eof(&mut self) -> bool {
        if self.state != super::State::Closed
            || self.tuple.is_some()
            || !self.rx_fin_received
            || !self.tx_buffer.is_empty()
        {
            return false;
        }
        if self.rx_buffer.is_empty() && self.demand.is_some() {
            self.rx_buffer = SocketBuffer::new(Vec::new());
            self.tx_buffer = SocketBuffer::new(Vec::new());
            self.demand = None;
        }
        true
    }

    /// Called by the interface after stack polls, including idle polls. Empty
    /// means ACKed, not just sent. RX cannot similarly shrink: even when empty
    /// the peer may legally fill the entire previously advertised window.
    pub fn reclaim_idle(&mut self, now: Instant) {
        let Some(d) = self.demand.as_mut() else {
            return;
        };
        let capacity = self.tx_buffer.capacity();
        if capacity <= TX_START || !self.tx_buffer.is_empty() {
            return;
        }
        if now.duration_since(*d.empty_since.get_or_insert(now)) >= IDLE {
            let mut small = Vec::new();
            if small.try_reserve_exact(TX_START).is_ok() {
                small.resize(TX_START, 0);
                self.tx_buffer = SocketBuffer::new(small);
                d.release(capacity - TX_START);
                d.empty_since = None;
            }
        }
    }
}
