//! Built-in DNS resolver with FakeIP allocation and DNS wire handling.
#![forbid(unsafe_code)]

pub mod fakeip;
pub mod wire;

pub use fakeip::FakeIpPool;
pub use wire::{
    CLASS_IN, DnsQuery, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A, TYPE_AAAA,
    TYPE_HTTPS, TYPE_SVCB,
};

use crate::{
    dispatch::Driver,
    pool::OutboundPool,
    router::{NetProto, Router, RuleAction},
    socks::{Host, Target},
};
use serde_json::Value;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{Semaphore, oneshot},
    time::timeout,
};

pub const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const HOST_TTL: u32 = 300;
const FAKEIP_TTL: u32 = 1;
const MAX_DNS_UDP: usize = 65535;
const DNS_QUERY_CONCURRENCY: usize = 64;
const MAX_HOST_ENTRIES: usize = 4096;
const MAX_HOST_ADDRESSES: usize = 16;
const DEFAULT_EXCLUDES: [&str; 6] = [
    "localhost",
    "local",
    "lan",
    "arpa",
    "tailscale.com",
    "tailscale.io",
];
static QUERY_ID: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
static DIRECT_RESOLVER: std::sync::RwLock<Option<Arc<DnsResolver>>> = std::sync::RwLock::new(None);

/// Install the process-wide resolver used by DIRECT outbound dialing so
/// domain targets are resolved against `direct_server` instead of the OS
/// resolver (which may point back at the local DNS listener).
pub fn install_direct_resolver(resolver: Arc<DnsResolver>) {
    *DIRECT_RESOLVER.write().unwrap_or_else(|e| e.into_inner()) = Some(resolver);
}

#[cfg(test)]
thread_local! {
    static TEST_DIRECT_RESOLVER: std::cell::RefCell<Option<Arc<DnsResolver>>> =
        const { std::cell::RefCell::new(None) };
}

/// The resolver used by DIRECT dialing: a per-thread test override first,
/// then the process-wide resolver installed by [`install_direct_resolver`].
pub fn direct_resolver() -> Option<Arc<DnsResolver>> {
    #[cfg(test)]
    if let Some(resolver) = TEST_DIRECT_RESOLVER.with(|slot| slot.borrow().clone()) {
        return Some(resolver);
    }
    DIRECT_RESOLVER
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Test-only per-thread override so resolver tests never disturb other tests
/// sharing the process.
#[cfg(test)]
pub fn install_test_direct_resolver(resolver: Arc<DnsResolver>) {
    TEST_DIRECT_RESOLVER.with(|slot| *slot.borrow_mut() = Some(resolver));
}

#[cfg(test)]
pub fn clear_test_direct_resolver() {
    TEST_DIRECT_RESOLVER.with(|slot| *slot.borrow_mut() = None);
}

#[derive(Clone, Debug)]
pub struct DnsConfig {
    pub enabled: bool,
    pub fake_ip: bool,
    pub fake_ip_v4_cidr: String,
    pub fake_ip_v6_cidr: String,
    pub direct_server: SocketAddr,
    pub remote_server: SocketAddr,
    pub hosts: HashMap<String, Vec<IpAddr>>,
    pub fake_ip_exclude: Vec<String>,
    /// Suffixes that must be resolved against `direct_server` instead of being
    /// proxied. Filled with proxy server hostnames so dialling a node never
    /// depends on its own tunnel (or on the OS resolver pointing back here).
    pub direct_domains: Vec<String>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            fake_ip: true,
            fake_ip_v4_cidr: fakeip::DEFAULT_V4_CIDR.to_string(),
            fake_ip_v6_cidr: fakeip::DEFAULT_V6_CIDR.to_string(),
            direct_server: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53),
            remote_server: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            hosts: HashMap::new(),
            fake_ip_exclude: DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect(),
            direct_domains: Vec::new(),
        }
    }
}

pub(crate) fn normalize_domain_name(name: &str) -> Result<String, String> {
    let normalized = name.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 253
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        || normalized.split('.').any(str::is_empty)
    {
        return Err("invalid DNS domain".to_string());
    }
    Ok(normalized)
}

pub(crate) fn build_query_packet(id: u16, name: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let name = normalize_domain_name(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS domain"))?;
    let mut packet = Vec::with_capacity(wire::HEADER_LEN + name.len() + 6);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00]);
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        if label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS domain",
            ));
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(packet)
}

fn skip_dns_name(packet: &[u8], mut pos: usize) -> io::Result<usize> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid DNS answer");
    loop {
        let byte = *packet.get(pos).ok_or_else(invalid)?;
        pos += 1;
        match byte & 0xC0 {
            0x00 => {
                if byte == 0 {
                    return Ok(pos);
                }
                pos = pos
                    .checked_add(byte as usize)
                    .filter(|end| *end <= packet.len())
                    .ok_or_else(invalid)?;
            }
            0xC0 => {
                if pos >= packet.len() {
                    return Err(invalid());
                }
                return Ok(pos + 1);
            }
            _ => return Err(invalid()),
        }
    }
}

// Read the fixed header and RDATA after the owner name. Both the direct
// resolver and tunnel DNS use the same bounds and address decoding.
struct Record<'a> {
    kind: u16,
    class: u16,
    ttl: u32,
    data: &'a [u8],
}

impl<'a> Record<'a> {
    fn read(packet: &'a [u8], pos: &mut usize) -> io::Result<Self> {
        let header = packet
            .get(*pos..*pos + 10)
            .ok_or(io::ErrorKind::InvalidData)?;
        let len = u16::from_be_bytes([header[8], header[9]]) as usize;
        *pos += 10;
        let data = packet
            .get(*pos..*pos + len)
            .ok_or(io::ErrorKind::InvalidData)?;
        *pos += len;
        Ok(Self {
            kind: u16::from_be_bytes([header[0], header[1]]),
            class: u16::from_be_bytes([header[2], header[3]]),
            ttl: u32::from_be_bytes(header[4..8].try_into().unwrap()),
            data,
        })
    }

    fn address(&self) -> Option<IpAddr> {
        match self.kind {
            TYPE_A => <[u8; 4]>::try_from(self.data).ok().map(IpAddr::from),
            TYPE_AAAA => <[u8; 16]>::try_from(self.data).ok().map(IpAddr::from),
            _ => None,
        }
    }
}

pub(crate) fn extract_addresses(packet: &[u8], qtype: u16) -> io::Result<Vec<IpAddr>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid DNS answer");
    if !(wire::HEADER_LEN..=wire::MAX_MESSAGE).contains(&packet.len()) {
        return Err(invalid());
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(invalid());
    }
    let rcode = (flags & 0x000F) as u8;
    if rcode != wire::RCODE_NOERROR && rcode != wire::RCODE_NXDOMAIN {
        return Err(invalid());
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if qdcount > 8 || ancount > 256 {
        return Err(invalid());
    }
    let mut pos = wire::HEADER_LEN;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)?;
        pos = pos
            .checked_add(4)
            .filter(|end| *end <= packet.len())
            .ok_or_else(invalid)?;
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(packet, pos)?;
        let record = Record::read(packet, &mut pos)?;
        if record.class == CLASS_IN
            && record.kind == qtype
            && let Some(ip) = record.address()
        {
            out.push(ip);
        }
    }
    Ok(out)
}

/// Parse a matched response for a positive cache. Unlike direct resolution,
/// require a complete packet and only trust addresses on the question's CNAME
/// chain. RR order is not significant. Never take addresses from glue.
pub(crate) fn address_answer(packet: &[u8], qtype: u16) -> io::Result<(Vec<IpAddr>, u32)> {
    const CNAME: u16 = 5;
    const OPT: u16 = 41;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid DNS answer");
    if !(wire::HEADER_LEN..=wire::MAX_MESSAGE).contains(&packet.len())
        || packet[2] & 0xfa != 0x80 // QR, standard query, not truncated
        || packet[3] & 0x4f != 0 // reserved bit and RCODE
        || packet[4..6] != [0, 1]
    {
        return Err(invalid());
    }
    let answers = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let authority = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let additional = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    let (name, mut pos) = wire::read_name(packet, wire::HEADER_LEN)?;
    if answers > 256
        || name.is_empty()
        || packet.get(pos..pos + 2) != Some(&qtype.to_be_bytes())
        || packet.get(pos + 2..pos + 4) != Some(&CLASS_IN.to_be_bytes())
    {
        return Err(invalid());
    }
    pos += 4;
    let mut aliases = HashMap::new();
    let mut addresses = Vec::new();
    let mut ttl = u32::MAX;
    let mut seen_opt = false;
    for index in 0..answers + authority + additional {
        let (owner, end) = wire::read_name(packet, pos)?;
        pos = end;
        let rr = Record::read(packet, &mut pos)?;
        if rr.kind == OPT {
            // EDNS carries extended RCODE and flags in place of a TTL.
            if index < answers + authority || !owner.is_empty() || seen_opt || rr.ttl >> 24 != 0 {
                return Err(invalid());
            }
            seen_opt = true;
            continue;
        }
        if rr.class != CLASS_IN {
            return Err(invalid());
        }
        // RFC 2181: a TTL with the high bit set is treated as zero.
        ttl = ttl.min(if rr.ttl > i32::MAX as u32 { 0 } else { rr.ttl });
        match rr.kind {
            CNAME => {
                let (target, end) = wire::read_name(packet, pos - rr.data.len())?;
                if end != pos || target.is_empty() {
                    return Err(invalid());
                }
                if index < answers && aliases.insert(owner, target).is_some() {
                    return Err(invalid());
                }
            }
            TYPE_A | TYPE_AAAA => {
                let ip = rr.address().ok_or_else(invalid)?;
                if index < answers && rr.kind == qtype {
                    addresses.push((owner, ip));
                }
            }
            _ => {}
        }
    }
    if pos != packet.len()
        || addresses
            .iter()
            .any(|(owner, _)| aliases.contains_key(owner))
    {
        return Err(invalid());
    }
    let mut canonical = name;
    while let Some(target) = aliases.remove(&canonical) {
        canonical = target;
    }
    let ips = addresses
        .into_iter()
        .filter_map(|(owner, ip)| (owner == canonical).then_some(ip))
        .collect();
    Ok((ips, ttl))
}

fn parse_socket_addr(value: &Value, field: &str) -> Result<SocketAddr, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("invalid dns {field}"))?;
    let addr: SocketAddr = text.parse().map_err(|_| format!("invalid dns {field}"))?;
    if addr.port() == 0 {
        return Err(format!("invalid dns {field}"));
    }
    Ok(addr)
}

impl DnsConfig {
    /// Parse an optional `"dns"` block from the `--lumi-pool-stdin` document.
    pub fn from_pool_json(raw: &str) -> Result<Self, String> {
        let value: Value =
            serde_json::from_str(raw).map_err(|_| "invalid pool JSON".to_string())?;
        let object = value
            .as_object()
            .ok_or_else(|| "invalid pool JSON".to_string())?;
        match object.get("dns") {
            None | Some(Value::Null) => Ok(Self::default()),
            Some(value) => Self::from_value(value),
        }
    }

    pub fn from_value(value: &Value) -> Result<Self, String> {
        let object = value
            .as_object()
            .ok_or_else(|| "invalid dns config".to_string())?;
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "fakeIp"
                    | "fakeIpRange"
                    | "directServer"
                    | "remoteServer"
                    | "hosts"
                    | "fakeIpExclude"
                    | "directDomains"
            ) {
                return Err(format!("unknown dns field: {key}"));
            }
        }
        let mut config = Self::default();
        if let Some(value) = object.get("fakeIp") {
            config.fake_ip = value
                .as_bool()
                .ok_or_else(|| "invalid dns fakeIp".to_string())?;
        }
        if let Some(value) = object.get("fakeIpRange") {
            let range = value
                .as_str()
                .ok_or_else(|| "invalid dns fakeIpRange".to_string())?;
            config.fake_ip_v4_cidr = range.trim().to_string();
        }
        if let Some(value) = object.get("directServer") {
            config.direct_server = parse_socket_addr(value, "directServer")?;
        }
        if let Some(value) = object.get("remoteServer") {
            config.remote_server = parse_socket_addr(value, "remoteServer")?;
        }
        if let Some(value) = object.get("hosts") {
            let hosts = value
                .as_object()
                .ok_or_else(|| "invalid dns hosts".to_string())?;
            if hosts.len() > MAX_HOST_ENTRIES {
                return Err("too many dns hosts".to_string());
            }
            for (name, raw) in hosts {
                let name = normalize_domain_name(name)?;
                let mut ips = Vec::new();
                match raw {
                    Value::String(text) => {
                        ips.push(
                            text.parse::<IpAddr>()
                                .map_err(|_| "invalid dns host address".to_string())?,
                        );
                    }
                    Value::Array(items) => {
                        if items.len() > MAX_HOST_ADDRESSES {
                            return Err("too many dns host addresses".to_string());
                        }
                        for item in items {
                            let text = item
                                .as_str()
                                .ok_or_else(|| "invalid dns host address".to_string())?;
                            ips.push(
                                text.parse::<IpAddr>()
                                    .map_err(|_| "invalid dns host address".to_string())?,
                            );
                        }
                    }
                    _ => return Err("invalid dns host address".to_string()),
                }
                if ips.is_empty() {
                    return Err("empty dns host address".to_string());
                }
                config.hosts.insert(name, ips);
            }
        }
        if let Some(value) = object.get("fakeIpExclude") {
            let items = value
                .as_array()
                .ok_or_else(|| "invalid dns fakeIpExclude".to_string())?;
            if items.len() > 256 {
                return Err("too many dns fakeIpExclude".to_string());
            }
            for item in items {
                let raw = item
                    .as_str()
                    .ok_or_else(|| "invalid dns fakeIpExclude".to_string())?;
                let suffix = normalize_domain_name(raw)?;
                if !config.fake_ip_exclude.contains(&suffix) {
                    config.fake_ip_exclude.push(suffix);
                }
            }
        }
        if let Some(value) = object.get("directDomains") {
            let items = value
                .as_array()
                .ok_or_else(|| "invalid dns directDomains".to_string())?;
            if items.len() > 256 {
                return Err("too many dns directDomains".to_string());
            }
            for item in items {
                let raw = item
                    .as_str()
                    .ok_or_else(|| "invalid dns directDomains".to_string())?;
                let suffix = normalize_domain_name(raw)?;
                if !config.direct_domains.contains(&suffix) {
                    config.direct_domains.push(suffix);
                }
            }
        }
        // Validate the configured FakeIP ranges eagerly.
        FakeIpPool::from_cidrs(
            &config.fake_ip_v4_cidr,
            &config.fake_ip_v6_cidr,
            FakeIpPool::DEFAULT_CAPACITY,
        )?;
        Ok(config)
    }
}

struct DnsInner {
    config: DnsConfig,
    hosts: HashMap<String, Vec<IpAddr>>,
    exclude: Vec<String>,
    direct_domains: Vec<String>,
    fake: FakeIpPool,
    router: Router,
    pool: Arc<OutboundPool>,
    direct_available: bool,
}

enum Action {
    Reply(Vec<u8>),
    Direct(SocketAddr),
    Proxy {
        server: SocketAddr,
        outbound: String,
    },
}

#[derive(Clone)]
pub struct DnsResolver {
    inner: Arc<DnsInner>,
}

impl DnsResolver {
    pub fn new(
        config: DnsConfig,
        router: Router,
        pool: Arc<OutboundPool>,
        direct_available: bool,
    ) -> Result<Self, String> {
        let fake = FakeIpPool::from_cidrs(
            &config.fake_ip_v4_cidr,
            &config.fake_ip_v6_cidr,
            FakeIpPool::DEFAULT_CAPACITY,
        )?;
        let mut hosts = HashMap::with_capacity(config.hosts.len());
        for (name, ips) in &config.hosts {
            let name = normalize_domain_name(name)?;
            hosts.insert(name, ips.clone());
        }
        let exclude = config
            .fake_ip_exclude
            .iter()
            .map(|suffix| suffix.trim_matches('.').to_ascii_lowercase())
            .filter(|suffix| !suffix.is_empty())
            .collect();
        let direct_domains = config
            .direct_domains
            .iter()
            .map(|suffix| suffix.trim_matches('.').to_ascii_lowercase())
            .filter(|suffix| !suffix.is_empty())
            .collect();
        Ok(Self {
            inner: Arc::new(DnsInner {
                config,
                hosts,
                exclude,
                direct_domains,
                fake,
                router,
                pool,
                direct_available,
            }),
        })
    }

    pub fn config(&self) -> &DnsConfig {
        &self.inner.config
    }

    pub fn fake_ip(&self) -> &FakeIpPool {
        &self.inner.fake
    }

    /// Whether `ip` lies inside this resolver's FakeIP range.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.inner.fake.is_fake_ip(ip)
    }

    /// Restore a FakeIP destination to its original domain so rule matching
    /// (`DOMAIN-SUFFIX`, `GEOSITE`, ...) and outbound dialing see the hostname
    /// instead of the placeholder address.
    pub fn restore_target(&self, target: &Target) -> Target {
        if let Host::Ip(ip) = target.host
            && let Some(domain) = self.inner.fake.lookup(ip)
        {
            return Target {
                host: Host::Domain(domain),
                port: target.port,
            };
        }
        target.clone()
    }

    async fn query_direct(
        &self,
        name: &str,
        qtype: u16,
        server: SocketAddr,
    ) -> io::Result<Vec<IpAddr>> {
        let id = QUERY_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let packet = build_query_packet(id, name, qtype)?;
        let parsed = wire::parse_query(&packet)?;
        let answer = self.exchange_direct_async(&packet, &parsed, server).await?;
        extract_addresses(&answer, qtype)
    }

    /// Resolve `domain` directly against `direct_server` over UDP (A + AAAA).
    /// Never calls the operating system resolver, and drops every address
    /// inside the FakeIP pool so a DIRECT dial can never be sent to a FakeIP.
    pub async fn resolve_direct_ips(&self, domain: &str) -> io::Result<Vec<IpAddr>> {
        let name = normalize_domain_name(domain)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS domain"))?;
        let server = self.inner.config.direct_server;
        let (v4, v6) = tokio::join!(
            self.query_direct(&name, TYPE_A, server),
            self.query_direct(&name, TYPE_AAAA, server)
        );
        let mut out = Vec::new();
        let mut first_error = None;
        for result in [v4, v6] {
            match result {
                Ok(ips) => out.extend(ips),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        let mut seen = std::collections::HashSet::new();
        out.retain(|ip| {
            !self.inner.fake.is_fake_ip(*ip)
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && seen.insert(*ip)
        });
        if out.is_empty() {
            return Err(match first_error {
                Some(e) => e,
                // Upstream answered but nothing routable remained (e.g. every
                // record was filtered as FakeIP); callers must not fall back
                // to the system resolver in this case.
                None => io::Error::new(
                    io::ErrorKind::InvalidData,
                    "direct DNS returned no routable address",
                ),
            });
        }
        Ok(out)
    }

    fn suffix_matches(list: &[String], qname: &str) -> bool {
        list.iter().any(|suffix| {
            qname == suffix
                || qname
                    .strip_suffix(suffix.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
    }

    fn excluded(&self, qname: &str) -> bool {
        Self::suffix_matches(&self.inner.exclude, qname)
    }

    fn direct_domain(&self, qname: &str) -> bool {
        Self::suffix_matches(&self.inner.direct_domains, qname)
    }

    fn classify(&self, packet: &[u8]) -> io::Result<(DnsQuery, Action)> {
        let query = wire::parse_query(packet)?;
        let inner = &*self.inner;
        if !inner.config.enabled {
            return Ok((
                query.clone(),
                Action::Reply(wire::build_rcode(&query, RCODE_REFUSED)),
            ));
        }
        if query.qclass != CLASS_IN {
            return Ok((
                query.clone(),
                Action::Reply(wire::build_rcode(&query, RCODE_REFUSED)),
            ));
        }
        if let Some(ips) = inner.hosts.get(&query.qname) {
            let reply = match query.qtype {
                TYPE_A => match ips.iter().find_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(*v4),
                    IpAddr::V6(_) => None,
                }) {
                    Some(ip) => wire::build_a_response(&query, ip, HOST_TTL),
                    None => wire::build_empty_noerror(&query),
                },
                TYPE_AAAA => match ips.iter().find_map(|ip| match ip {
                    IpAddr::V6(v6) => Some(*v6),
                    IpAddr::V4(_) => None,
                }) {
                    Some(ip) => wire::build_aaaa_response(&query, ip, HOST_TTL),
                    None => wire::build_empty_noerror(&query),
                },
                _ => wire::build_empty_noerror(&query),
            };
            return Ok((query, Action::Reply(reply)));
        }

        let target = Target {
            host: Host::Domain(query.qname.clone()),
            port: 53,
        };
        // Proxy server hostnames must resolve through the direct upstream,
        // never through the proxy they are needed to reach.
        if self.direct_domain(&query.qname) {
            return Ok((
                query.clone(),
                if inner.direct_available {
                    Action::Direct(inner.config.direct_server)
                } else {
                    Action::Reply(wire::build_rcode(&query, RCODE_SERVFAIL))
                },
            ));
        }
        let decision = inner.router.snapshot().evaluate_for(
            inner.pool.primary_protocol(),
            NetProto::Udp,
            &target,
        );
        match decision.action {
            RuleAction::Reject => Ok((
                query.clone(),
                Action::Reply(wire::build_rcode(&query, RCODE_NXDOMAIN)),
            )),
            RuleAction::Direct => {
                if !inner.direct_available {
                    return Ok((
                        query.clone(),
                        Action::Reply(wire::build_rcode(&query, RCODE_SERVFAIL)),
                    ));
                }
                Ok((query, Action::Direct(inner.config.direct_server)))
            }
            RuleAction::Outbound(name) => {
                if inner.config.fake_ip && !self.excluded(&query.qname) {
                    match query.qtype {
                        TYPE_A => {
                            let ip: Ipv4Addr = inner.fake.allocate_v4(&query.qname);
                            let reply = wire::build_a_response(&query, ip, FAKEIP_TTL);
                            return Ok((query, Action::Reply(reply)));
                        }
                        TYPE_AAAA => {
                            let ip: Ipv6Addr = inner.fake.allocate_v6(&query.qname);
                            let reply = wire::build_aaaa_response(&query, ip, FAKEIP_TTL);
                            return Ok((query, Action::Reply(reply)));
                        }
                        TYPE_SVCB | TYPE_HTTPS => {
                            return Ok((
                                query.clone(),
                                Action::Reply(wire::build_empty_noerror(&query)),
                            ));
                        }
                        _ => {}
                    }
                }
                Ok((
                    query,
                    Action::Proxy {
                        server: inner.config.remote_server,
                        outbound: name,
                    },
                ))
            }
        }
    }

    /// Resolve one DNS query datagram. Local answers return synchronously;
    /// upstream lookups block on a dedicated runtime for compatibility.
    pub fn resolve_packet(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        let (parsed, action) = self.classify(query)?;
        match action {
            Action::Reply(reply) => Ok(reply),
            Action::Direct(server) => Ok(self
                .exchange_direct_blocking(query, &parsed, server)
                .unwrap_or_else(|_| wire::build_rcode(&parsed, RCODE_SERVFAIL))),
            Action::Proxy { server, outbound } => Ok(self
                .exchange_proxy_blocking(query, &parsed, server, &outbound)
                .unwrap_or_else(|_| wire::build_rcode(&parsed, RCODE_SERVFAIL))),
        }
    }

    /// Async counterpart used by the server paths (TUN, UDP listener).
    pub async fn resolve_packet_async(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        use crate::diagnostics::{Level, emit, field};
        let (parsed, action) = self.classify(query)?;
        let path = match &action {
            Action::Reply(_) => "本地",
            Action::Direct(_) => "直连",
            Action::Proxy { .. } => "代理",
        };
        let start = std::time::Instant::now();
        let response = match action {
            Action::Reply(reply) => Ok(reply),
            Action::Direct(server) => self.exchange_direct_async(query, &parsed, server).await,
            Action::Proxy { server, outbound } => {
                self.exchange_proxy(query.to_vec(), parsed.clone(), server, &outbound)
                    .await
            }
        };
        let reply = response.unwrap_or_else(|e| {
            emit(Level::Warn, "dns", || {
                format!("{} · {path}查询失败：{:?}", field(&parsed.qname), e.kind())
            });
            wire::build_rcode(&parsed, RCODE_SERVFAIL)
        });
        emit(Level::Debug, "dns", || {
            let rcode = reply.get(3).map_or(0, |b| b & 15);
            format!(
                "{} · QTYPE={} · {path} · RCODE={rcode} · {} ms",
                field(&parsed.qname),
                parsed.qtype,
                start.elapsed().as_millis()
            )
        });
        Ok(reply)
    }

    fn valid_response(query: &DnsQuery, answer: &[u8]) -> bool {
        wire::response_id(answer) == Some(query.id)
            && answer[2] & 0x78 == 0
            && answer[4..6] == [0, 1]
            && wire::read_name(answer, wire::HEADER_LEN).is_ok_and(|(name, end)| {
                name == query.qname
                    && answer.get(end..end + 2) == Some(&query.qtype.to_be_bytes())
                    && answer.get(end + 2..end + 4) == Some(&query.qclass.to_be_bytes())
            })
    }

    // The desktop helper always speaks UDP to the worker, even when its
    // client retried over TCP. Resolve truncation here, against the same DNS
    // server, rather than returning TC forever or using the OS resolver.
    async fn retry_direct_tcp(
        packet: &[u8],
        query: &DnsQuery,
        server: SocketAddr,
    ) -> io::Result<Vec<u8>> {
        let mut stream = tokio::net::TcpStream::connect(server).await?;
        stream.write_u16(packet.len() as u16).await?;
        stream.write_all(packet).await?;
        let len = stream.read_u16().await? as usize;
        if !(wire::HEADER_LEN..=65507).contains(&len) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut answer = vec![0; len];
        stream.read_exact(&mut answer).await?;
        if !Self::valid_response(query, &answer) || answer[2] & 2 != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(answer)
    }

    async fn exchange_direct_async(
        &self,
        packet: &[u8],
        query: &DnsQuery,
        server: SocketAddr,
    ) -> io::Result<Vec<u8>> {
        let bind = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let exchange = async {
            let socket = UdpSocket::bind(bind).await?;
            socket.connect(server).await?;
            socket.send(packet).await?;
            let mut buf = vec![0u8; MAX_DNS_UDP];
            let n = socket.recv(&mut buf).await?;
            buf.truncate(n);
            if !Self::valid_response(query, &buf) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if buf[2] & 2 != 0 {
                return Self::retry_direct_tcp(packet, query, server).await;
            }
            Ok(buf)
        };
        timeout(DNS_TIMEOUT, exchange).await?
    }

    fn exchange_direct_blocking(
        &self,
        packet: &[u8],
        query: &DnsQuery,
        server: SocketAddr,
    ) -> io::Result<Vec<u8>> {
        let bind = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = std::net::UdpSocket::bind(bind)?;
        socket.set_read_timeout(Some(DNS_TIMEOUT))?;
        socket.connect(server)?;
        socket.send(packet)?;
        let mut buf = vec![0u8; MAX_DNS_UDP];
        let n = socket.recv(&mut buf)?;
        let answer = &buf[..n];
        if !Self::valid_response(query, answer) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid upstream DNS response",
            ));
        }
        if answer[2] & 2 != 0 {
            let packet = packet.to_vec();
            let query = query.clone();
            return std::thread::Builder::new()
                .name("rill-dns-retry".into())
                .spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    rt.block_on(async {
                        timeout(DNS_TIMEOUT, Self::retry_direct_tcp(&packet, &query, server))
                            .await?
                    })
                })?
                .join()
                .map_err(|_| io::Error::other("DNS retry failed"))?;
        }
        Ok(answer.to_vec())
    }

    async fn exchange_proxy(
        &self,
        packet: Vec<u8>,
        query: DnsQuery,
        server: SocketAddr,
        outbound: &str,
    ) -> io::Result<Vec<u8>> {
        let Some((_resolved, driver)) = self.inner.pool.resolve(outbound) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "dns outbound not found",
            ));
        };
        let exchange = async {
            let target = Target::from(server);
            let remote = driver.open(&target).await?;
            let (local, mut peer) = tokio::io::duplex(8192);
            let exchange = async {
                let len = u16::try_from(packet.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "DNS query too large")
                })?;
                peer.write_all(&len.to_be_bytes()).await?;
                peer.write_all(&packet).await?;
                peer.flush().await?;
                let length = peer.read_u16().await? as usize;
                if !(wire::HEADER_LEN..=65507).contains(&length) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid DNS response length",
                    ));
                }
                let mut answer = vec![0u8; length];
                peer.read_exact(&mut answer).await?;
                Ok::<_, io::Error>(answer)
            };
            let relay = driver.relay_duplex(local, remote);
            tokio::pin!(exchange);
            tokio::pin!(relay);
            let answer = tokio::select! {
                result = &mut exchange => result?,
                result = &mut relay => {
                    result?;
                    exchange.await?
                }
            };
            Ok::<_, io::Error>(answer)
        };
        let answer = match timeout(DNS_TIMEOUT, exchange).await {
            Ok(result) => result?,
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        };
        if !Self::valid_response(&query, &answer) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid upstream DNS response",
            ));
        }
        Ok(answer)
    }

    fn exchange_proxy_blocking(
        &self,
        packet: &[u8],
        query: &DnsQuery,
        server: SocketAddr,
        outbound: &str,
    ) -> io::Result<Vec<u8>> {
        let resolver = self.clone();
        let packet = packet.to_vec();
        let query = query.clone();
        let outbound = outbound.to_string();
        let handle = std::thread::Builder::new()
            .name("rill-dns".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                rt.block_on(resolver.exchange_proxy(packet, query, server, &outbound))
            })
            .map_err(|_| io::Error::other("dns worker spawn failed"))?;
        match handle.join() {
            Ok(result) => result,
            Err(_) => Err(io::Error::other("dns worker panicked")),
        }
    }
}

/// Serve DNS queries on a bound UDP socket until `stop` fires or the socket
/// errors. Idle waits only on the socket and the stop signal.
pub async fn serve_udp(
    socket: UdpSocket,
    resolver: Arc<DnsResolver>,
    allow_lan: bool,
    mut stop: oneshot::Receiver<()>,
) -> io::Result<()> {
    let socket = Arc::new(socket);
    let permits = Arc::new(Semaphore::new(DNS_QUERY_CONCURRENCY));
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, from) = tokio::select! {
            biased;
            _ = &mut stop => return Ok(()),
            result = socket.recv_from(&mut buf) => result?,
        };
        if !crate::is_allowed_client(from.ip(), allow_lan) {
            continue;
        }
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let query = buf[..n].to_vec();
        let resolver = resolver.clone();
        let socket = socket.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(answer) = resolver.resolve_packet_async(&query).await {
                let _ = socket.send_to(&answer, from).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        outbound::Outbound,
        pool::OutboundPool,
        router::{RoutingMode, RulePlan, RuleSpec},
        socks::Host,
    };
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn make_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());
        packet
    }

    #[test]
    fn address_answer_obeys_cname_and_full_response_ttl() {
        let q = wire::parse_query(&make_query("a.invalid", TYPE_A)).unwrap();
        let mut packet = wire::build_empty_noerror(&q);
        packet[7] = 3;
        // a.invalid -> b.invalid, with the suffix compressed against QNAME.
        packet.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 3, 0, 4]);
        let target = packet.len() as u8;
        packet.extend_from_slice(&[1, b'b', 0xc0, 14]);
        for (owner, last) in [(b'c', 9), (b'b', 1)] {
            packet.extend_from_slice(&[
                1, owner, 0xc0, 14, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, last,
            ]);
        }
        let (ips, ttl) = address_answer(&packet, TYPE_A).unwrap();
        assert_eq!(ips, [IpAddr::from([10, 0, 0, 1])]);
        assert_eq!(ttl, 3);
        packet[target as usize - 3] = 0;
        assert_eq!(address_answer(&packet, TYPE_A).unwrap().1, 0);
        packet[target as usize - 3] = 3;
        packet[11] = 1;
        packet.extend_from_slice(&[0xc0, target, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 10, 0, 0, 2]);
        let (ips, ttl) = address_answer(&packet, TYPE_A).unwrap();
        assert_eq!(ips, [IpAddr::from([10, 0, 0, 1])]);
        assert_eq!(ttl, 1);
        packet[target as usize + 3] = target; // CNAME pointer loop
        assert!(address_answer(&packet, TYPE_A).is_err());
    }

    #[test]
    fn address_answer_rejects_partial_or_error_packets() {
        let q = wire::parse_query(&make_query("a.invalid", TYPE_AAAA)).unwrap();
        let valid = wire::build_aaaa_response(&q, Ipv6Addr::LOCALHOST, 30);
        let (ips, ttl) = address_answer(&valid, TYPE_AAAA).unwrap();
        assert_eq!(ips, [IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        assert_eq!(ttl, 30);
        for end in 0..valid.len() {
            assert!(address_answer(&valid[..end], TYPE_AAAA).is_err());
        }
        for (offset, mask) in [(2, 2), (3, 3), (7, 3), (9, 1), (11, 1)] {
            let mut packet = valid.clone();
            packet[offset] |= mask;
            assert!(address_answer(&packet, TYPE_AAAA).is_err());
        }
        let mut malformed = valid.clone();
        malformed[11] = 1;
        malformed.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 10, 0, 1]);
        assert!(address_answer(&malformed, TYPE_AAAA).is_err());
        let mut trailing = valid;
        trailing.push(0);
        assert!(address_answer(&trailing, TYPE_AAAA).is_err());
    }

    fn rcode(answer: &[u8]) -> u8 {
        answer[3] & 0x0F
    }

    fn answer_ipv4(answer: &[u8]) -> Ipv4Addr {
        let len = answer.len();
        Ipv4Addr::new(
            answer[len - 4],
            answer[len - 3],
            answer[len - 2],
            answer[len - 1],
        )
    }

    struct ProxyDns {
        opened: Arc<std::sync::Mutex<Vec<String>>>,
        answer: Ipv4Addr,
    }

    impl Driver for ProxyDns {
        type Connection = DuplexStream;

        async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
            self.opened.lock().unwrap().push(target.address());
            Ok(tokio::io::duplex(64).0)
        }

        async fn relay_stream<L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
            &self,
            mut local: L,
            _: Self::Connection,
        ) -> io::Result<()> {
            loop {
                let mut len = [0u8; 2];
                if local.read_exact(&mut len).await.is_err() {
                    return Ok(());
                }
                let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
                local.read_exact(&mut query).await?;
                let parsed = wire::parse_query(&query)?;
                let answer = wire::build_a_response(&parsed, self.answer, 60);
                local
                    .write_all(&(answer.len() as u16).to_be_bytes())
                    .await?;
                local.write_all(&answer).await?;
                local.flush().await?;
            }
        }
    }

    fn resolver_with(
        config: DnsConfig,
        mode: RoutingMode,
        rules: Vec<RuleSpec>,
        driver: Option<Arc<Outbound>>,
        direct_available: bool,
    ) -> (DnsResolver, Arc<OutboundPool>) {
        let driver = driver.unwrap_or_else(|| {
            Arc::new(Outbound::new(ProxyDns {
                opened: Arc::new(std::sync::Mutex::new(Vec::new())),
                answer: Ipv4Addr::new(9, 9, 9, 9),
            }))
        });
        let pool = OutboundPool::new("node".into(), "Other", true, driver);
        let router = pool.router();
        let plan = RulePlan::compile(mode, &rules, &HashMap::new()).unwrap();
        router.replace_plan(plan);
        let resolver = DnsResolver::new(config, router, pool.clone(), direct_available).unwrap();
        (resolver, pool)
    }

    #[test]
    fn dns_config_parses_pool_block_and_rejects_bad_input() {
        let default =
            DnsConfig::from_pool_json(r#"{"primary":"A","nodes":[],"groups":[]}"#).unwrap();
        assert!(default.enabled);
        assert!(default.fake_ip);
        assert_eq!(default.fake_ip_v4_cidr, "198.18.0.0/15");
        assert_eq!(default.fake_ip_v6_cidr, "fc00:198:18::/48");
        // `*.ts.net` gets FakeIP so Rill can route it to TAILSCALE; the
        // Tailscale control/DERP domains stay excluded from FakeIP.
        assert!(!default.fake_ip_exclude.contains(&"ts.net".to_string()));
        assert!(
            default
                .fake_ip_exclude
                .contains(&"tailscale.com".to_string())
        );
        assert!(
            default
                .fake_ip_exclude
                .contains(&"tailscale.io".to_string())
        );

        let raw = r#"{
            "primary": "A",
            "nodes": [],
            "groups": [],
            "dns": {
                "fakeIp": false,
                "fakeIpRange": "198.18.0.0/16",
                "directServer": "127.0.0.1:5353",
                "remoteServer": "1.1.1.1:5353",
                "hosts": {"Host.Test": ["127.0.0.2", "::1"], "single.test": "10.0.0.2"},
                "fakeIpExclude": ["edge.example.", "EDGE.EXAMPLE", "edge.example"],
                "directDomains": ["Node.Example.", "node.example"]
            }
        }"#;
        let parsed = DnsConfig::from_pool_json(raw).unwrap();
        assert!(!parsed.fake_ip);
        assert_eq!(parsed.fake_ip_v4_cidr, "198.18.0.0/16");
        assert_eq!(parsed.direct_server.port(), 5353);
        assert_eq!(parsed.remote_server.port(), 5353);
        assert_eq!(parsed.hosts["host.test"].len(), 2);
        assert_eq!(parsed.hosts["single.test"].len(), 1);
        assert_eq!(
            parsed
                .fake_ip_exclude
                .iter()
                .filter(|s| s.as_str() == "edge.example")
                .count(),
            1
        );
        assert!(
            parsed
                .fake_ip_exclude
                .contains(&"tailscale.com".to_string())
        );
        assert_eq!(parsed.direct_domains, vec!["node.example"]);

        for bad in [
            r#"{"dns": {"unknown": 1}}"#,
            r#"{"dns": {"fakeIpRange": "not-a-cidr"}}" ,
            r#"{"dns": {"directServer": "1.1.1.1"}}"#,
            r#"{"dns": {"directServer": "1.1.1.1:0"}}"#,
            r#"{"dns": {"hosts": {"a.test": "not-an-ip"}}}"#,
            r#"{"dns": {"hosts": {"": "127.0.0.1"}}}"#,
        ] {
            assert!(DnsConfig::from_pool_json(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn hosts_fakeip_aaaa_and_reject() {
        let mut config = DnsConfig::default();
        config
            .hosts
            .insert("host.test".into(), vec!["127.0.0.9".parse().unwrap()]);
        let rules = vec![RuleSpec::new("DOMAIN-SUFFIX", "blocked.invalid", "REJECT")];
        let (resolver, _) = resolver_with(config, RoutingMode::Rule, rules, None, true);

        let query = make_query("host.test", TYPE_A);
        let answer = resolver.resolve_packet(&query).unwrap();
        assert_eq!(answer_ipv4(&answer), Ipv4Addr::new(127, 0, 0, 9));
        assert_eq!(rcode(&answer), 0);
        // AAAA for a v4-only host is an empty NOERROR.
        let aaaa = resolver
            .resolve_packet_async(&make_query("host.test", TYPE_AAAA))
            .await
            .unwrap();
        assert_eq!(u16::from_be_bytes([aaaa[6], aaaa[7]]), 0);
        assert_eq!(rcode(&aaaa), 0);

        let rejected = resolver
            .resolve_packet(&make_query("sub.blocked.invalid", TYPE_A))
            .unwrap();
        assert_eq!(rcode(&rejected), RCODE_NXDOMAIN);

        // FakeIP A/AAAA with TTL 1.
        let a = resolver
            .resolve_packet(&make_query("demo.invalid", TYPE_A))
            .unwrap();
        let ip = answer_ipv4(&a);
        assert!(resolver.fake_ip().is_fake_ip(IpAddr::V4(ip)));
        assert_eq!(
            resolver.fake_ip().lookup(IpAddr::V4(ip)).unwrap(),
            "demo.invalid"
        );
        assert_eq!(
            u32::from_be_bytes([
                a[a.len() - 10],
                a[a.len() - 9],
                a[a.len() - 8],
                a[a.len() - 7]
            ]),
            1
        );
        let v6 = resolver
            .resolve_packet(&make_query("demo.invalid", TYPE_AAAA))
            .unwrap();
        let bytes: [u8; 16] = v6[v6.len() - 16..].try_into().unwrap();
        let ip6 = IpAddr::V6(Ipv6Addr::from(bytes));
        assert!(resolver.fake_ip().is_fake_ip(ip6));
        assert_eq!(resolver.fake_ip().lookup(ip6).unwrap(), "demo.invalid");

        // HTTPS/SVCB queries return an empty NOERROR.
        for qtype in [TYPE_HTTPS, TYPE_SVCB] {
            let empty = resolver
                .resolve_packet(&make_query("demo.invalid", qtype))
                .unwrap();
            assert_eq!(u16::from_be_bytes([empty[6], empty[7]]), 0);
            assert_eq!(rcode(&empty), 0);
        }
    }

    #[tokio::test]
    async fn direct_udp_upstream_and_excluded_suffix() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, from)) = server.recv_from(&mut buf).await else {
                    break;
                };
                let parsed = wire::parse_query(&buf[..n]).unwrap();
                let answer = wire::build_a_response(&parsed, Ipv4Addr::new(10, 1, 2, 3), 60);
                let _ = server.send_to(&answer, from).await;
            }
        });
        let config = DnsConfig {
            direct_server: addr,
            remote_server: addr,
            ..Default::default()
        };
        let (resolver, _) = resolver_with(config, RoutingMode::Global, vec![], None, true);

        // Excluded suffix is not FakeIP; in Global mode it goes through the proxy,
        // but force DIRECT mode for the upstream path here.
        let (resolver, _) = resolver_with(
            resolver.config().clone(),
            RoutingMode::Direct,
            vec![],
            None,
            true,
        );
        let answer = resolver
            .resolve_packet_async(&make_query("foo.local", TYPE_A))
            .await
            .unwrap();
        assert_eq!(answer_ipv4(&answer), Ipv4Addr::new(10, 1, 2, 3));
        task.abort();
    }

    #[tokio::test]
    async fn direct_domains_resolve_through_direct_upstream_in_global_mode() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, from)) = server.recv_from(&mut buf).await else {
                    break;
                };
                let parsed = wire::parse_query(&buf[..n]).unwrap();
                let answer = wire::build_a_response(&parsed, Ipv4Addr::new(10, 1, 2, 3), 60);
                let _ = server.send_to(&answer, from).await;
            }
        });
        let config = DnsConfig {
            direct_server: addr,
            remote_server: addr,
            direct_domains: vec!["node.example".to_string()],
            ..Default::default()
        };
        let (resolver, _) = resolver_with(config, RoutingMode::Global, vec![], None, true);
        // A proxy server hostname must bypass the tunnel's own remote DNS
        // path and be answered by the direct upstream instead.
        let answer = resolver
            .resolve_packet_async(&make_query("node.example", TYPE_A))
            .await
            .unwrap();
        assert_eq!(answer_ipv4(&answer), Ipv4Addr::new(10, 1, 2, 3));
        let sub = resolver
            .resolve_packet_async(&make_query("api.node.example", TYPE_A))
            .await
            .unwrap();
        assert_eq!(answer_ipv4(&sub), Ipv4Addr::new(10, 1, 2, 3));
        task.abort();
    }

    #[tokio::test]
    async fn proxy_tcp_dns_fallback_without_loopback_pair() {
        let opened = Arc::new(std::sync::Mutex::new(Vec::new()));
        let driver = Arc::new(Outbound::new(ProxyDns {
            opened: opened.clone(),
            answer: Ipv4Addr::new(6, 7, 8, 9),
        }));
        let config = DnsConfig::default();
        let (resolver, _) = resolver_with(config, RoutingMode::Global, vec![], Some(driver), true);
        // `foo.local` is excluded from FakeIP even in Global mode, so it must be
        // forwarded over the outbound's TCP DNS relay.
        let answer = resolver
            .resolve_packet_async(&make_query("foo.local", TYPE_A))
            .await
            .unwrap();
        assert_eq!(rcode(&answer), 0);
        assert_eq!(answer_ipv4(&answer), Ipv4Addr::new(6, 7, 8, 9));
        assert_eq!(*opened.lock().unwrap(), vec!["1.1.1.1:53".to_string()]);
    }

    #[tokio::test]
    async fn udp_listener_serves_hosts_fakeip_and_reject() {
        let mut config = DnsConfig::default();
        config
            .hosts
            .insert("host.test".into(), vec!["127.0.0.42".parse().unwrap()]);
        let rules = vec![RuleSpec::new("DOMAIN-SUFFIX", "blocked.invalid", "REJECT")];
        let (resolver, _) = resolver_with(config, RoutingMode::Rule, rules, None, true);
        let resolver = Arc::new(resolver);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let (stop, stop_rx) = oneshot::channel();
        let server = tokio::spawn(serve_udp(socket, resolver.clone(), false, stop_rx));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 4096];

        client
            .send_to(&make_query("host.test", TYPE_A), addr)
            .await
            .unwrap();
        let (n, _) = timeout(DNS_TIMEOUT, client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer_ipv4(&buf[..n]), Ipv4Addr::new(127, 0, 0, 42));

        client
            .send_to(&make_query("blocked.invalid", TYPE_A), addr)
            .await
            .unwrap();
        let (n, _) = timeout(DNS_TIMEOUT, client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rcode(&buf[..n]), RCODE_NXDOMAIN);

        client
            .send_to(&make_query("demo.invalid", TYPE_A), addr)
            .await
            .unwrap();
        let (n, _) = timeout(DNS_TIMEOUT, client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let ip = answer_ipv4(&buf[..n]);
        assert!(resolver.fake_ip().is_fake_ip(IpAddr::V4(ip)));
        let _ = stop.send(());
        timeout(DNS_TIMEOUT, server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let _ = Host::Domain("unused".into());
    }

    #[tokio::test]
    async fn direct_resolver_uses_direct_server_and_filters_fakeip() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let task = {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok((n, from)) = server.recv_from(&mut buf).await else {
                        return;
                    };
                    let query = wire::parse_query(&buf[..n]).unwrap();
                    seen.lock()
                        .unwrap()
                        .push((query.qname.clone(), query.qtype));
                    let answer = match (query.qname.as_str(), query.qtype) {
                        ("fake.test", TYPE_A) => {
                            wire::build_a_response(&query, Ipv4Addr::new(198, 18, 0, 77), 60)
                        }
                        ("ok.test", TYPE_A) => {
                            wire::build_a_response(&query, Ipv4Addr::new(127, 0, 0, 42), 60)
                        }
                        ("ok.test", TYPE_AAAA) => {
                            wire::build_aaaa_response(&query, Ipv6Addr::LOCALHOST, 60)
                        }
                        _ => wire::build_empty_noerror(&query),
                    };
                    let _ = server.send_to(&answer, from).await;
                }
            })
        };
        let config = DnsConfig {
            direct_server: server_addr,
            ..Default::default()
        };
        let (resolver, _pool) = resolver_with(config, RoutingMode::Rule, vec![], None, true);

        let ips = resolver.resolve_direct_ips("ok.test").await.unwrap();
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42)),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
        // Every address the upstream returns inside the FakeIP range is
        // dropped; nothing real remains, so resolution fails instead of
        // handing a FakeIP to DIRECT.
        assert!(resolver.resolve_direct_ips("fake.test").await.is_err());
        let seen = seen.lock().unwrap().clone();
        assert!(
            seen.iter()
                .any(|(name, qtype)| name == "ok.test" && *qtype == TYPE_A)
        );
        assert!(
            seen.iter()
                .any(|(name, qtype)| name == "ok.test" && *qtype == TYPE_AAAA)
        );
        assert!(seen.iter().any(|(name, _)| name == "fake.test"));
        assert!(resolver.resolve_direct_ips("bad..name").await.is_err());

        let fake = resolver.fake_ip().allocate_v4("edge.tailnet.ts.net");
        let restored = resolver.restore_target(&Target {
            host: Host::Ip(IpAddr::V4(fake)),
            port: 443,
        });
        assert_eq!(
            restored,
            Target {
                host: Host::Domain("edge.tailnet.ts.net".into()),
                port: 443,
            }
        );
        let plain = Target {
            host: Host::Domain("edge.example".into()),
            port: 80,
        };
        assert_eq!(resolver.restore_target(&plain), plain);
        task.abort();
    }
}
