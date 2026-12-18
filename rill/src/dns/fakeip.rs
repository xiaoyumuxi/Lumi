//! Bounded FakeIP allocator with O(1) forward/reverse lookup and LRU eviction.
#![forbid(unsafe_code)]

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Mutex,
};

pub const DEFAULT_CAPACITY: usize = 32768;
pub const DEFAULT_V4_CIDR: &str = "198.18.0.0/15";
pub const DEFAULT_V6_CIDR: &str = "fc00:198:18::/48";

#[derive(Clone, Copy, Debug)]
struct Range {
    first: u128,
    last: u128,
}

impl Range {
    fn count(&self) -> u128 {
        self.last.saturating_sub(self.first).saturating_add(1)
    }

}

struct Lru {
    capacity: usize,
    seq: u64,
    range: Range,
    next: u128,
    entries: HashMap<String, (u128, u64)>,
    reverse: HashMap<u128, String>,
    heap: BinaryHeap<Reverse<(u64, String)>>,
    free: VecDeque<u128>,
}

impl Lru {
    fn new(range: Range, capacity: usize) -> Self {
        let count = range.count();
        let usable = if count > usize::MAX as u128 { usize::MAX } else { count as usize };
        let capacity = capacity.clamp(1, usable.max(1));
        Self {
            capacity,
            seq: 0,
            range,
            next: 0,
            entries: HashMap::new(),
            reverse: HashMap::new(),
            heap: BinaryHeap::new(),
            free: VecDeque::new(),
        }
    }

    fn bump(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn refresh(&mut self, domain: &str, _ip: u128) {
        let seq = self.bump();
        if let Some(entry) = self.entries.get_mut(domain) {
            entry.1 = seq;
        }
        self.heap.push(Reverse((seq, domain.to_string())));
        self.maybe_rebuild();
    }

    fn maybe_rebuild(&mut self) {
        let limit = self.capacity.saturating_mul(4).max(64);
        if self.heap.len() > limit {
            self.heap.clear();
            for (domain, (_, seq)) in &self.entries {
                self.heap.push(Reverse((*seq, domain.clone())));
            }
        }
    }

    fn evict_lru(&mut self) {
        while let Some(Reverse((seq, domain))) = self.heap.pop() {
            let Some(&(ip, current)) = self.entries.get(&domain) else {
                continue;
            };
            if current != seq {
                continue;
            }
            self.entries.remove(&domain);
            if self.reverse.get(&ip).is_some_and(|name| name == &domain) {
                self.reverse.remove(&ip);
            }
            self.free.push_back(ip);
            return;
        }
        // Defensive fallback if the heap was somehow emptied unexpectedly.
        if let Some(domain) = self.entries.keys().next().cloned() {
            if let Some((ip, _)) = self.entries.remove(&domain) {
                self.reverse.remove(&ip);
                self.free.push_back(ip);
            }
        }
    }

    fn allocate(&mut self, domain: &str) -> u128 {
        if let Some(&(ip, _)) = self.entries.get(domain) {
            self.refresh(domain, ip);
            return ip;
        }
        if self.entries.len() >= self.capacity {
            self.evict_lru();
        }
        let ip = self.take_ip();
        let seq = self.bump();
        self.entries.insert(domain.to_string(), (ip, seq));
        self.reverse.insert(ip, domain.to_string());
        self.heap.push(Reverse((seq, domain.to_string())));
        self.maybe_rebuild();
        ip
    }

    fn take_ip(&mut self) -> u128 {
        if let Some(ip) = self.free.pop_front() {
            return ip;
        }
        let count = self.range.count();
        let attempts = count.min(self.entries.len() as u128 + 1);
        for _ in 0..attempts {
            let offset = self.next % count;
            self.next = (offset + 1) % count;
            let ip = self.range.first + offset;
            if !self.reverse.contains_key(&ip) {
                return ip;
            }
        }
        // All candidate slots scanned: fall back to the cursor position.
        let offset = self.next % count;
        self.range.first + offset
    }

    fn lookup(&self, ip: u128) -> Option<String> {
        self.reverse.get(&ip).cloned()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.reverse.clear();
        self.heap.clear();
        self.free.clear();
        self.next = 0;
        self.seq = 0;
    }
}

fn parse_v4_cidr(raw: &str) -> Result<(range::V4Range, Range), String> {
    let (addr, prefix) = raw.split_once('/').ok_or("invalid IPv4 CIDR")?;
    let addr: Ipv4Addr = addr.parse().map_err(|_| "invalid IPv4 CIDR")?;
    let prefix: u32 = prefix.parse().map_err(|_| "invalid IPv4 CIDR")?;
    if prefix > 32 {
        return Err("invalid IPv4 CIDR".to_string());
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = u32::from(addr) & mask;
    let broadcast = network | !mask;
    // Skip network address, gateway addresses (.0/.1/.2) and broadcast address.
    let first = network as u64 + 3;
    let last = (broadcast as u64).saturating_sub(1);
    if first > last {
        return Err("IPv4 CIDR has no usable FakeIP addresses".to_string());
    }
    let range = Range {
        first: first as u128,
        last: last as u128,
    };
    Ok((
        range::V4Range {
            network,
            broadcast,
        },
        range,
    ))
}

fn parse_v6_cidr(raw: &str) -> Result<(range::V6Range, Range), String> {
    let (addr, prefix) = raw.split_once('/').ok_or("invalid IPv6 CIDR")?;
    let addr: Ipv6Addr = addr.parse().map_err(|_| "invalid IPv6 CIDR")?;
    let prefix: u32 = prefix.parse().map_err(|_| "invalid IPv6 CIDR")?;
    if prefix > 128 {
        return Err("invalid IPv6 CIDR".to_string());
    }
    let mask = if prefix == 0 {
        0u128
    } else {
        u128::MAX << (128 - prefix)
    };
    let network = u128::from(addr) & mask;
    let end = network | !mask;
    if network == end {
        return Err("IPv6 CIDR has no usable FakeIP addresses".to_string());
    }
    // Skip the subnet router address (network itself).
    let first = network + 1;
    if first > end {
        return Err("IPv6 CIDR has no usable FakeIP addresses".to_string());
    }
    let range = Range { first, last: end };
    Ok((
        range::V6Range {
            network,
            end,
        },
        range,
    ))
}

mod range {
    #[derive(Clone, Copy, Debug)]
    pub(super) struct V4Range {
        pub(super) network: u32,
        pub(super) broadcast: u32,
    }
    #[derive(Clone, Copy, Debug)]
    pub(super) struct V6Range {
        pub(super) network: u128,
        pub(super) end: u128,
    }
}

pub struct FakeIpPool {
    v4_range: range::V4Range,
    v6_range: range::V6Range,
    v4: Mutex<Lru>,
    v6: Mutex<Lru>,
}

impl std::fmt::Debug for FakeIpPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeIpPool")
            .field("len", &self.len())
            .finish()
    }
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }
}

impl FakeIpPool {
    pub const DEFAULT_CAPACITY: usize = DEFAULT_CAPACITY;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self::from_cidrs(DEFAULT_V4_CIDR, DEFAULT_V6_CIDR, capacity)
            .expect("default FakeIP CIDRs are valid")
    }

    pub fn from_cidrs(v4_cidr: &str, v6_cidr: &str, capacity: usize) -> Result<Self, String> {
        let (v4_range, v4) = parse_v4_cidr(v4_cidr.trim())?;
        let (v6_range, v6) = parse_v6_cidr(v6_cidr.trim())?;
        Ok(Self {
            v4_range,
            v6_range,
            v4: Mutex::new(Lru::new(v4, capacity)),
            v6: Mutex::new(Lru::new(v6, capacity)),
        })
    }

    fn canonical(domain: &str) -> String {
        domain.trim_end_matches('.').to_ascii_lowercase()
    }

    pub fn allocate_v4(&self, domain: &str) -> Ipv4Addr {
        let name = Self::canonical(domain);
        let ip = self
            .v4
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allocate(&name);
        Ipv4Addr::from(ip as u32)
    }

    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        let name = Self::canonical(domain);
        let ip = self
            .v6
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allocate(&name);
        Ipv6Addr::from(ip)
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => self
                .v4
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .lookup(u32::from(v4) as u128),
            IpAddr::V6(v6) => self
                .v6
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .lookup(u128::from(v6)),
        }
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let value = u32::from(v4);
                value >= self.v4_range.network && value <= self.v4_range.broadcast
            }
            IpAddr::V6(v6) => {
                let value = u128::from(v6);
                value >= self.v6_range.network && value <= self.v6_range.end
            }
        }
    }

    pub fn len(&self) -> usize {
        self.v4.lock().unwrap_or_else(|e| e.into_inner()).len()
            + self.v6.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        self.v4.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.v6.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_allocations_are_stable_and_idempotent() {
        let pool = FakeIpPool::with_capacity(4);
        let a = pool.allocate_v4("Example.COM.");
        assert_eq!(a, Ipv4Addr::new(198, 18, 0, 3));
        assert_eq!(pool.allocate_v4("example.com"), a);
        let b = pool.allocate_v4("b.test");
        let c = pool.allocate_v4("c.test");
        let d = pool.allocate_v4("d.test");
        assert_eq!(pool.len(), 4);
        assert_eq!(pool.lookup(IpAddr::V4(a)).unwrap(), "example.com");
        assert_eq!(pool.lookup(IpAddr::V4(d)).unwrap(), "d.test");
        assert!(pool.is_fake_ip(IpAddr::V4(a)));
        assert!(!pool.is_fake_ip("198.17.255.255".parse().unwrap()));
        assert!(pool.is_fake_ip("198.18.0.0".parse().unwrap()));
        assert!(pool.is_fake_ip("198.19.255.255".parse().unwrap()));
        assert!(!pool.is_fake_ip("198.20.0.0".parse().unwrap()));
        // Refreshing a moves it to the newest slot, so b is evicted.
        let refreshed = pool.allocate_v4("Example.COM");
        assert_eq!(refreshed, a);
        let e = pool.allocate_v4("e.test");
        assert_eq!(e, b);
        assert_eq!(pool.lookup(IpAddr::V4(a)).unwrap(), "example.com");
        assert_eq!(pool.lookup(IpAddr::V4(b)).unwrap(), "e.test");
        assert!(pool.lookup(IpAddr::V4(c)).is_some());
        assert_eq!(pool.len(), 4);
        pool.clear();
        assert_eq!(pool.len(), 0);
        assert!(pool.lookup(IpAddr::V4(c)).is_none());
    }

    #[test]
    fn ipv6_allocations_and_boundaries() {
        let pool = FakeIpPool::with_capacity(3);
        let first = pool.allocate_v6("v6.test");
        assert!(pool.is_fake_ip(IpAddr::V6(first)));
        assert_eq!(pool.lookup(IpAddr::V6(first)).unwrap(), "v6.test");
        assert_eq!(pool.allocate_v6("v6.test"), first);
        assert!(!pool.is_fake_ip("fc00:199::1".parse().unwrap()));
        assert!(pool.is_fake_ip("fc00:198:18::".parse().unwrap()));
        let x = pool.allocate_v6("x.test");
        let y = pool.allocate_v6("y.test");
        assert_ne!(x, first);
        assert_ne!(y, x);
        let z = pool.allocate_v6("z.test");
        // First entry was evicted and its address recycled.
        assert_eq!(z, first);
        assert_eq!(pool.lookup(IpAddr::V6(first)).unwrap(), "z.test");
    }

    #[test]
    fn custom_cidr_validation_and_allocation() {
        let pool = FakeIpPool::from_cidrs("10.99.0.0/29", "fd00:1::/64", 16).unwrap();
        let ip = pool.allocate_v4("custom.test");
        assert_eq!(ip, Ipv4Addr::new(10, 99, 0, 3));
        assert!(pool.is_fake_ip(IpAddr::V4(ip)));
        assert!(!pool.is_fake_ip("10.98.255.255".parse().unwrap()));
        assert!(FakeIpPool::from_cidrs("10.0.0.0/30", DEFAULT_V6_CIDR, 4).is_err());
        assert!(FakeIpPool::from_cidrs("nope", DEFAULT_V6_CIDR, 4).is_err());
        assert!(FakeIpPool::from_cidrs(DEFAULT_V4_CIDR, "fd00::/128", 4).is_err());
        assert!(FakeIpPool::from_cidrs(DEFAULT_V4_CIDR, "fd00::/200", 4).is_err());
    }
}
