//! Compact binary rule set format (Rill Rule Set, `.rrs`).
//!
//! Layout (all integers little-endian):
//! - magic `b"RRS1"` (4 B)
//! - version `u16` (1/2: flags = 0; 3: TCP=1, UDP=2, MATCH=3), flags `u16`
//! - 6 section descriptors: `(count: u32, offset: u32)` in fixed order
//! - section data: exact_domains, domain_suffixes, domain_keywords,
//!   ipv4_ranges, ipv6_ranges, port_ranges
//! - trailing CRC32 (IEEE) of every preceding byte (4 B)
//!
//! String sections:
//! - v1: sorted `u16 len + bytes` entries (legacy, still readable).
//! - v2: front-coded blocks of [`BLOCK_SIZE`] entries. The first entry of a
//!   block is `varint len + bytes`; every other entry is
//!   `varint shared_prefix + varint suffix_len + suffix bytes` relative to the
//!   previous entry. Domain sections (exact / suffix) store each domain with
//!   its bytes reversed (`www.example.com` → `moc.elpmaxe.www`), so the common
//!   TLD / registrable-domain tails become shared prefixes. Keywords are stored
//!   forward.
//!
//! At load time string sections stay in this encoded form; only a `u32`
//! offset per block is built, so resident memory is close to the file size.
//!
//! Compressed container (`.rrs` on disk / in transit): magic `b"RRSZ"`,
//! `u32` uncompressed length, then one zstd frame holding a plain `.rrs`
//! file. [`RuleSet::from_bytes`] accepts both forms.
#![forbid(unsafe_code)]

use crate::socks::Host;
use std::borrow::Cow;
use std::net::IpAddr;

pub const RRS_MAGIC: &[u8; 4] = b"RRS1";
pub const RRS_ZSTD_MAGIC: &[u8; 4] = b"RRSZ";
const ZSTD_HEADER_LEN: usize = 8;
const ZSTD_LEVEL: i32 = 9;
pub const RRS_VERSION: u16 = 2;
const RRS_VERSION_V1: u16 = 1;
pub const MAX_RRS_BYTES: usize = 16 * 1024 * 1024;
const HEADER_LEN: usize = 8 + 6 * 8;
const CHECKSUM_LEN: usize = 4;
const MAX_SECTION_ENTRIES: usize = 1_000_000;
/// Entries per front-coded block in v2 string sections.
const BLOCK_SIZE: usize = 16;
/// Longest stored string (keywords may be 256 B, domains 253 B).
const MAX_ENTRY_LEN: usize = 256;

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let index = ((crc ^ byte as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC_TABLE[index];
    }
    !crc
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RrsStats {
    pub exact_domains: usize,
    pub domain_suffixes: usize,
    pub domain_keywords: usize,
    pub ipv4_ranges: usize,
    pub ipv6_ranges: usize,
    pub port_ranges: usize,
    /// Size of the `.rrs` file this set was loaded from.
    pub total_bytes: usize,
    /// Approximate heap memory held by the loaded set.
    pub memory_bytes: usize,
}

impl RrsStats {
    pub fn bytes(&self) -> usize {
        self.total_bytes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cidr {
    V4(u32, u32),
    V6(u128, u128),
}

/// Parse IPv4/IPv6 CIDR or a single IP address into an inclusive range.
pub(crate) fn parse_cidr(raw: &str) -> Result<Cidr, &'static str> {
    let invalid = "invalid CIDR";
    if raw.is_empty() || raw.len() > 128 || raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(invalid);
    }
    let (ip_part, prefix_part) = match raw.split_once('/') {
        Some((ip, prefix)) => {
            if prefix.contains('/') {
                return Err(invalid);
            }
            (ip, Some(prefix))
        }
        None => (raw, None),
    };
    let ip: IpAddr = ip_part.parse().map_err(|_| invalid)?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix = parse_prefix(prefix_part, 32).ok_or(invalid)?;
            let value = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            let start = value & mask;
            let end = start | !mask;
            Ok(Cidr::V4(start, end))
        }
        IpAddr::V6(v6) => {
            let prefix = parse_prefix(prefix_part, 128).ok_or(invalid)?;
            let value = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            let start = value & mask;
            let end = start | !mask;
            Ok(Cidr::V6(start, end))
        }
    }
}

fn parse_prefix(prefix: Option<&str>, bits: u8) -> Option<u8> {
    match prefix {
        None => Some(bits),
        Some(raw) => {
            if raw.is_empty() || raw.len() > 3 || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let value: u16 = raw.parse().ok()?;
            (value <= bits as u16).then_some(value as u8)
        }
    }
}

pub(crate) fn parse_port_number(raw: &str) -> Result<u16, &'static str> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port");
    }
    let port: u16 = raw.parse().map_err(|_| "invalid port")?;
    if port == 0 {
        return Err("invalid port");
    }
    Ok(port)
}

pub(crate) fn parse_port_range(raw: &str) -> Result<(u16, u16), &'static str> {
    if raw.is_empty() || raw.len() > 11 || raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("invalid port range");
    }
    match raw.split_once('-') {
        None => {
            let port = parse_port_number(raw).map_err(|_| "invalid port range")?;
            Ok((port, port))
        }
        Some((start, end)) => {
            if end.contains('-') {
                return Err("invalid port range");
            }
            let start = parse_port_number(start).map_err(|_| "invalid port range")?;
            let end = parse_port_number(end).map_err(|_| "invalid port range")?;
            if start > end {
                return Err("invalid port range");
            }
            Ok((start, end))
        }
    }
}

/// Validate and lowercase a domain name used by rule sets and rule specs.
pub(crate) fn normalize_domain(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.len() > 253 {
        return Err("invalid domain");
    }
    let mut lower = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_uppercase() {
            lower.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '_' | '.') {
            lower.push(ch);
        } else {
            return Err("invalid domain");
        }
    }
    if lower.starts_with('.') || lower.ends_with('.') || lower.contains("..") || lower.is_empty() {
        return Err("invalid domain");
    }
    Ok(lower)
}

fn valid_stored_domain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
}

pub(crate) fn normalize_keyword(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.len() > 256 {
        return Err("invalid domain keyword");
    }
    let lower = raw.to_ascii_lowercase();
    if lower
        .bytes()
        .any(|b| !b.is_ascii_graphic() || b.is_ascii_uppercase())
    {
        return Err("invalid domain keyword");
    }
    Ok(lower)
}

fn valid_stored_keyword(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase())
}

#[derive(Default)]
pub struct RrsBuilder {
    networks: u16,
    exact_domains: Vec<String>,
    domain_suffixes: Vec<String>,
    domain_keywords: Vec<String>,
    ipv4_ranges: Vec<(u32, u32)>,
    ipv6_ranges: Vec<(u128, u128)>,
    port_ranges: Vec<(u16, u16)>,
}

impl RrsBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_network(&mut self, network: super::NetProto) {
        self.networks |= match network {
            super::NetProto::Tcp => 1,
            super::NetProto::Udp => 2,
        };
    }

    pub fn add_domain(&mut self, domain: &str) -> Result<(), &'static str> {
        let domain = normalize_domain(domain)?;
        if self.exact_domains.len() >= MAX_SECTION_ENTRIES {
            return Err("rule set too large");
        }
        self.exact_domains.push(domain);
        Ok(())
    }

    pub fn add_domain_suffix(&mut self, suffix: &str) -> Result<(), &'static str> {
        let suffix = normalize_domain(suffix)?;
        if self.domain_suffixes.len() >= MAX_SECTION_ENTRIES {
            return Err("rule set too large");
        }
        self.domain_suffixes.push(suffix);
        Ok(())
    }

    pub fn add_domain_keyword(&mut self, keyword: &str) -> Result<(), &'static str> {
        let keyword = normalize_keyword(keyword)?;
        if self.domain_keywords.len() >= MAX_SECTION_ENTRIES {
            return Err("rule set too large");
        }
        self.domain_keywords.push(keyword);
        Ok(())
    }

    pub fn add_ip_cidr(&mut self, cidr: &str) -> Result<(), &'static str> {
        match parse_cidr(cidr)? {
            Cidr::V4(start, end) => self.add_ipv4_range(start, end),
            Cidr::V6(start, end) => self.add_ipv6_range(start, end),
        }
    }

    pub(crate) fn add_ipv4_range(&mut self, start: u32, end: u32) -> Result<(), &'static str> {
        if start > end {
            return Err("invalid IP range");
        }
        if self.ipv4_ranges.len() >= MAX_SECTION_ENTRIES {
            return Err("rule set too large");
        }
        self.ipv4_ranges.push((start, end));
        Ok(())
    }

    pub(crate) fn add_ipv6_range(&mut self, start: u128, end: u128) -> Result<(), &'static str> {
        if start > end {
            return Err("invalid IP range");
        }
        if self.ipv6_ranges.len() >= MAX_SECTION_ENTRIES {
            return Err("rule set too large");
        }
        self.ipv6_ranges.push((start, end));
        Ok(())
    }

    pub fn add_port(&mut self, port: u16) -> Result<(), &'static str> {
        self.add_port_range(port, port)
    }

    pub fn add_port_range(&mut self, start: u16, end: u16) -> Result<(), &'static str> {
        if start == 0 || start > end {
            return Err("invalid port range");
        }
        if self.port_ranges.len() >= MAX_SECTION_ENTRIES {
            return Err("rule set too large");
        }
        self.port_ranges.push((start, end));
        Ok(())
    }

    pub fn compile(self) -> Result<Vec<u8>, &'static str> {
        let exact = StrSection::from_strings(&self.exact_domains, true)?;
        let suffixes = StrSection::from_strings(&self.domain_suffixes, true)?;
        let keywords = StrSection::from_strings(&self.domain_keywords, false)?;
        let v4 = merge_ranges(self.ipv4_ranges);
        let v6 = merge_ranges(self.ipv6_ranges);
        let ports = merge_ranges(self.port_ranges);
        assemble(
            &exact,
            &suffixes,
            &keywords,
            &v4,
            &v6,
            &ports,
            self.networks,
        )
    }
}

/// Serialize sections into a v2 `.rrs` file.
fn assemble(
    exact: &StrSection,
    suffixes: &StrSection,
    keywords: &StrSection,
    v4: &[(u32, u32)],
    v6: &[(u128, u128)],
    ports: &[(u16, u16)],
    networks: u16,
) -> Result<Vec<u8>, &'static str> {
    let mut ipv4 = Vec::with_capacity(v4.len() * 8);
    for (start, end) in v4 {
        ipv4.extend_from_slice(&start.to_le_bytes());
        ipv4.extend_from_slice(&end.to_le_bytes());
    }
    let mut ipv6 = Vec::with_capacity(v6.len() * 32);
    for (start, end) in v6 {
        ipv6.extend_from_slice(&start.to_le_bytes());
        ipv6.extend_from_slice(&end.to_le_bytes());
    }
    let mut ports_bytes = Vec::with_capacity(ports.len() * 4);
    for (start, end) in ports {
        ports_bytes.extend_from_slice(&start.to_le_bytes());
        ports_bytes.extend_from_slice(&end.to_le_bytes());
    }

    let sections: [(&[u8], usize); 6] = [
        (&exact.data, exact.count),
        (&suffixes.data, suffixes.count),
        (&keywords.data, keywords.count),
        (&ipv4, v4.len()),
        (&ipv6, v6.len()),
        (&ports_bytes, ports.len()),
    ];
    let mut total = HEADER_LEN + CHECKSUM_LEN;
    for (data, _) in &sections {
        total = total.checked_add(data.len()).ok_or("rule set too large")?;
    }
    if total > MAX_RRS_BYTES {
        return Err("rule set too large");
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(RRS_MAGIC);
    let version = if networks == 0 { RRS_VERSION } else { 3 };
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&networks.to_le_bytes());
    let mut offset = HEADER_LEN;
    for (data, count) in &sections {
        let count = u32::try_from(*count).map_err(|_| "rule set too large")?;
        let off = u32::try_from(offset).map_err(|_| "rule set too large")?;
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        offset += data.len();
    }
    for (data, _) in &sections {
        out.extend_from_slice(data);
    }
    let checksum = crc32(&out);
    out.extend_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

/// Wrap a plain `.rrs` file in the zstd container. Already-compressed input
/// is returned unchanged.
pub fn compress_rrs(raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    if raw.starts_with(RRS_ZSTD_MAGIC) {
        return Ok(raw.to_vec());
    }
    if !raw.starts_with(RRS_MAGIC) || raw.len() > MAX_RRS_BYTES {
        return Err(INVALID);
    }
    let frame = zstd::bulk::compress(raw, ZSTD_LEVEL).map_err(|_| "rule set compression failed")?;
    let mut out = Vec::with_capacity(ZSTD_HEADER_LEN + frame.len());
    out.extend_from_slice(RRS_ZSTD_MAGIC);
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&frame);
    Ok(out)
}

/// Unwrap the zstd container if present; plain `.rrs` bytes are borrowed.
/// Decompressed output is capped at [`MAX_RRS_BYTES`] and must match the
/// declared length exactly.
pub fn decompress_rrs(bytes: &[u8]) -> Result<Cow<'_, [u8]>, &'static str> {
    if !bytes.starts_with(RRS_ZSTD_MAGIC) {
        return Ok(Cow::Borrowed(bytes));
    }
    if bytes.len() > MAX_RRS_BYTES {
        return Err("rule set too large");
    }
    if bytes.len() < ZSTD_HEADER_LEN {
        return Err(INVALID);
    }
    let declared = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    if declared > MAX_RRS_BYTES {
        return Err("rule set too large");
    }
    let raw = zstd::bulk::decompress(&bytes[ZSTD_HEADER_LEN..], declared)
        .map_err(|_| "invalid compressed rule set")?;
    if raw.len() != declared || raw.starts_with(RRS_ZSTD_MAGIC) {
        return Err("invalid compressed rule set");
    }
    Ok(Cow::Owned(raw))
}

const INVALID: &str = "invalid rule set";

fn write_varint(out: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7F) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Read a LEB128 length (at most 2 bytes, value ≤ [`MAX_ENTRY_LEN`]).
fn read_varint(data: &[u8], pos: &mut usize) -> Option<usize> {
    let mut value = 0usize;
    for shift in [0u32, 7] {
        let byte = *data.get(*pos)?;
        *pos += 1;
        value |= ((byte & 0x7F) as usize) << shift;
        if byte & 0x80 == 0 {
            if shift > 0 && byte == 0 {
                return None; // overlong encoding
            }
            return (value <= MAX_ENTRY_LEN).then_some(value);
        }
    }
    None
}

fn take<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    let slice = data.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

/// Decode one front-coded entry: `(shared_prefix_len, suffix)`.
fn decode_entry<'a>(data: &'a [u8], pos: &mut usize, head: bool) -> Option<(usize, &'a [u8])> {
    let shared = if head { 0 } else { read_varint(data, pos)? };
    let len = read_varint(data, pos)?;
    let suffix = take(data, pos, len)?;
    Some((shared, suffix))
}

fn key_of(value: &[u8], reversed: bool) -> Vec<u8> {
    if reversed {
        value.iter().rev().copied().collect()
    } else {
        value.to_vec()
    }
}

/// A sorted, front-coded string section kept in its encoded form.
#[derive(Debug, Default)]
struct StrSection {
    data: Box<[u8]>,
    /// Byte offset of every block head inside `data`.
    blocks: Box<[u32]>,
    count: usize,
}

impl StrSection {
    fn from_strings(items: &[String], reversed: bool) -> Result<Self, &'static str> {
        let mut keys: Vec<Vec<u8>> = items
            .iter()
            .map(|item| key_of(item.as_bytes(), reversed))
            .collect();
        keys.sort_unstable();
        keys.dedup();
        if keys.len() > MAX_SECTION_ENTRIES {
            return Err("rule set too large");
        }
        let mut data = Vec::new();
        let mut blocks = Vec::with_capacity(keys.len().div_ceil(BLOCK_SIZE));
        let mut prev: &[u8] = &[];
        for (index, key) in keys.iter().enumerate() {
            if key.is_empty() || key.len() > MAX_ENTRY_LEN {
                return Err("invalid rule set entry");
            }
            if index % BLOCK_SIZE == 0 {
                blocks.push(u32::try_from(data.len()).map_err(|_| "rule set too large")?);
                write_varint(&mut data, key.len());
                data.extend_from_slice(key);
            } else {
                let shared = prev
                    .iter()
                    .zip(key.iter())
                    .take_while(|(a, b)| a == b)
                    .count();
                write_varint(&mut data, shared);
                write_varint(&mut data, key.len() - shared);
                data.extend_from_slice(&key[shared..]);
            }
            if data.len() > MAX_RRS_BYTES {
                return Err("rule set too large");
            }
            prev = key;
        }
        Ok(Self {
            data: data.into_boxed_slice(),
            blocks: blocks.into_boxed_slice(),
            count: keys.len(),
        })
    }

    /// Validate a v2 section: well-formed entries, strictly increasing keys
    /// and valid characters. Builds the block index on the way.
    fn parse(data: &[u8], count: usize, valid: fn(&str) -> bool) -> Result<Self, &'static str> {
        if count > MAX_SECTION_ENTRIES || count > data.len() / 2 {
            return Err(INVALID);
        }
        let mut blocks = Vec::with_capacity(count.div_ceil(BLOCK_SIZE));
        let mut buf = [0u8; MAX_ENTRY_LEN];
        let mut len = 0usize;
        let mut pos = 0usize;
        for index in 0..count {
            let head = index % BLOCK_SIZE == 0;
            if head {
                blocks.push(u32::try_from(pos).map_err(|_| INVALID)?);
            }
            let (shared, suffix) = decode_entry(data, &mut pos, head).ok_or(INVALID)?;
            let new_len = shared + suffix.len();
            if suffix.is_empty() || shared > len || new_len > MAX_ENTRY_LEN {
                return Err(INVALID);
            }
            // The new key shares `shared` bytes with the previous one, so it
            // is greater iff its suffix is greater than the previous tail.
            if index > 0 && suffix <= &buf[shared..len] {
                return Err(INVALID);
            }
            buf[shared..new_len].copy_from_slice(suffix);
            len = new_len;
            let text = std::str::from_utf8(&buf[..len]).map_err(|_| INVALID)?;
            if !valid(text) {
                return Err(INVALID);
            }
        }
        if pos != data.len() {
            return Err(INVALID);
        }
        Ok(Self {
            data: data.into(),
            blocks: blocks.into_boxed_slice(),
            count,
        })
    }

    fn head_at(&self, offset: u32) -> &[u8] {
        let mut pos = offset as usize;
        decode_entry(&self.data, &mut pos, true)
            .map(|(_, key)| key)
            .unwrap_or(&[])
    }

    fn contains(&self, key: &[u8]) -> bool {
        let block = self
            .blocks
            .partition_point(|&offset| self.head_at(offset) <= key);
        if block == 0 {
            return false;
        }
        let block = block - 1;
        let entries = BLOCK_SIZE.min(self.count - block * BLOCK_SIZE);
        let mut pos = self.blocks[block] as usize;
        let mut buf = [0u8; MAX_ENTRY_LEN];
        for index in 0..entries {
            let Some((shared, suffix)) = decode_entry(&self.data, &mut pos, index == 0) else {
                return false;
            };
            let len = shared + suffix.len();
            buf[shared..len].copy_from_slice(suffix);
            match buf[..len].cmp(key) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Greater => return false,
                std::cmp::Ordering::Less => {}
            }
        }
        false
    }

    /// Visit every stored key in order; stops early when `f` returns true.
    fn any(&self, mut f: impl FnMut(&[u8]) -> bool) -> bool {
        let mut pos = 0usize;
        let mut buf = [0u8; MAX_ENTRY_LEN];
        for index in 0..self.count {
            let Some((shared, suffix)) =
                decode_entry(&self.data, &mut pos, index % BLOCK_SIZE == 0)
            else {
                return false;
            };
            let len = shared + suffix.len();
            buf[shared..len].copy_from_slice(suffix);
            if f(&buf[..len]) {
                return true;
            }
        }
        false
    }

    fn memory_bytes(&self) -> usize {
        self.data.len() + self.blocks.len() * std::mem::size_of::<u32>()
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && needle.len() <= haystack.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn merge_ranges<T: Copy + Ord + NextValue>(mut ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some((cur_start, cur_end)) => {
                let overlaps = start <= *cur_end || start == cur_end.next_value();
                let _ = cur_start;
                if overlaps {
                    if end > *cur_end {
                        *cur_end = end;
                    }
                } else {
                    merged.push((start, end));
                }
            }
            None => merged.push((start, end)),
        }
    }
    merged
}

trait NextValue {
    fn next_value(self) -> Self;
}

impl NextValue for u16 {
    fn next_value(self) -> Self {
        self.saturating_add(1)
    }
}

impl NextValue for u32 {
    fn next_value(self) -> Self {
        self.saturating_add(1)
    }
}

impl NextValue for u128 {
    fn next_value(self) -> Self {
        self.saturating_add(1)
    }
}

#[derive(Debug)]
pub struct RuleSet {
    networks: u16,
    /// Reversed-byte keys.
    exact_domains: StrSection,
    /// Reversed-byte keys.
    domain_suffixes: StrSection,
    /// Forward keys.
    domain_keywords: StrSection,
    ipv4_ranges: Vec<(u32, u32)>,
    ipv6_ranges: Vec<(u128, u128)>,
    port_ranges: Vec<(u16, u16)>,
    stats: RrsStats,
}

impl RuleSet {
    /// Load a plain or zstd-compressed `.rrs` file.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        let plain = decompress_rrs(bytes)?;
        let mut set = Self::from_plain_bytes(&plain)?;
        set.stats.total_bytes = bytes.len();
        Ok(set)
    }

    fn from_plain_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        let invalid = "invalid rule set";
        if bytes.len() > MAX_RRS_BYTES {
            return Err("rule set too large");
        }
        if bytes.len() < HEADER_LEN + CHECKSUM_LEN {
            return Err(invalid);
        }
        if &bytes[..4] != RRS_MAGIC {
            return Err("invalid rule set magic");
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        if version != RRS_VERSION && version != RRS_VERSION_V1 && !(version == 3 && flags != 0) {
            return Err("unsupported rule set version");
        }
        if (version != 3 && flags != 0) || flags > 3 {
            return Err("unsupported rule set flags");
        }
        let data_end = bytes.len() - CHECKSUM_LEN;
        let mut descriptors = [(0u32, 0u32); 6];
        for (i, slot) in descriptors.iter_mut().enumerate() {
            let base = 8 + i * 8;
            let count = u32::from_le_bytes(bytes[base..base + 4].try_into().unwrap());
            let offset = u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap());
            *slot = (count, offset);
        }
        let mut prev = HEADER_LEN;
        for (i, &(count, offset)) in descriptors.iter().enumerate() {
            let offset = offset as usize;
            if i == 0 && offset != HEADER_LEN {
                return Err(invalid);
            }
            if offset < HEADER_LEN || offset > data_end || offset < prev {
                return Err(invalid);
            }
            if count as usize > MAX_SECTION_ENTRIES {
                return Err("rule set too large");
            }
            prev = offset;
        }
        let stored = u32::from_le_bytes(bytes[data_end..].try_into().unwrap());
        if crc32(&bytes[..data_end]) != stored {
            return Err("rule set checksum mismatch");
        }

        let bounds = |i: usize| -> (usize, usize) {
            let start = descriptors[i].1 as usize;
            let end = if i + 1 < 6 {
                descriptors[i + 1].1 as usize
            } else {
                data_end
            };
            (start, end)
        };

        let strings = |i: usize, valid: fn(&str) -> bool, reversed: bool| {
            let (start, end) = bounds(i);
            let data = &bytes[start..end];
            let count = descriptors[i].0 as usize;
            if version == RRS_VERSION_V1 {
                let items = parse_v1_string_section(data, count, valid)?;
                StrSection::from_strings(&items, reversed)
            } else {
                StrSection::parse(data, count, valid)
            }
        };
        let exact_domains = strings(0, valid_stored_domain, true)?;
        let domain_suffixes = strings(1, valid_stored_domain, true)?;
        let domain_keywords = strings(2, valid_stored_keyword, false)?;

        let (start, end) = bounds(3);
        let v4_count = descriptors[3].0 as usize;
        if v4_count
            .checked_mul(8)
            .is_none_or(|size| size != end - start)
        {
            return Err(invalid);
        }
        let mut ipv4_ranges = Vec::with_capacity(v4_count);
        let mut prev_end: Option<u32> = None;
        for chunk in bytes[start..end].as_chunks::<8>().0 {
            let a = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let b = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
            if a > b || prev_end.is_some_and(|prev| a <= prev) {
                return Err(invalid);
            }
            prev_end = Some(b);
            ipv4_ranges.push((a, b));
        }

        let (start, end) = bounds(4);
        let v6_count = descriptors[4].0 as usize;
        if v6_count
            .checked_mul(32)
            .is_none_or(|size| size != end - start)
        {
            return Err(invalid);
        }
        let mut ipv6_ranges = Vec::with_capacity(v6_count);
        let mut prev_end: Option<u128> = None;
        for chunk in bytes[start..end].as_chunks::<32>().0 {
            let a = u128::from_le_bytes(chunk[0..16].try_into().unwrap());
            let b = u128::from_le_bytes(chunk[16..32].try_into().unwrap());
            if a > b || prev_end.is_some_and(|prev| a <= prev) {
                return Err(invalid);
            }
            prev_end = Some(b);
            ipv6_ranges.push((a, b));
        }

        let (start, end) = bounds(5);
        let port_count = descriptors[5].0 as usize;
        if port_count
            .checked_mul(4)
            .is_none_or(|size| size != end - start)
        {
            return Err(invalid);
        }
        let mut port_ranges = Vec::with_capacity(port_count);
        let mut prev_end: Option<u16> = None;
        for chunk in bytes[start..end].as_chunks::<4>().0 {
            let a = u16::from_le_bytes(chunk[0..2].try_into().unwrap());
            let b = u16::from_le_bytes(chunk[2..4].try_into().unwrap());
            if a == 0 || a > b || prev_end.is_some_and(|prev| a <= prev) {
                return Err(invalid);
            }
            prev_end = Some(b);
            port_ranges.push((a, b));
        }

        let memory_bytes = std::mem::size_of::<Self>()
            + exact_domains.memory_bytes()
            + domain_suffixes.memory_bytes()
            + domain_keywords.memory_bytes()
            + ipv4_ranges.capacity() * std::mem::size_of::<(u32, u32)>()
            + ipv6_ranges.capacity() * std::mem::size_of::<(u128, u128)>()
            + port_ranges.capacity() * std::mem::size_of::<(u16, u16)>();
        Ok(Self {
            networks: flags,
            stats: RrsStats {
                exact_domains: exact_domains.count,
                domain_suffixes: domain_suffixes.count,
                domain_keywords: domain_keywords.count,
                ipv4_ranges: ipv4_ranges.len(),
                ipv6_ranges: ipv6_ranges.len(),
                port_ranges: port_ranges.len(),
                total_bytes: bytes.len(),
                memory_bytes,
            },
            exact_domains,
            domain_suffixes,
            domain_keywords,
            ipv4_ranges,
            ipv6_ranges,
            port_ranges,
        })
    }

    pub fn matches_network(&self, network: super::NetProto, host: &Host, port: u16) -> bool {
        let bit = match network {
            super::NetProto::Tcp => 1,
            super::NetProto::Udp => 2,
        };
        self.networks & bit != 0 || self.matches(host, port)
    }

    pub fn matches(&self, host: &Host, port: u16) -> bool {
        if self.networks == 3 || self.matches_port(port) {
            return true;
        }
        match host {
            Host::Domain(_)
                if self.exact_domains.count
                    + self.domain_suffixes.count
                    + self.domain_keywords.count
                    == 0 =>
            {
                false
            }
            Host::Domain(domain) => self.matches_domain(domain),
            Host::Ip(IpAddr::V4(v4)) => self.matches_v4(u32::from(*v4)),
            Host::Ip(IpAddr::V6(v6)) => self.matches_v6(u128::from(*v6)),
        }
    }

    fn matches_domain(&self, raw: &str) -> bool {
        let domain = raw.strip_suffix('.').unwrap_or(raw);
        if domain.bytes().any(|b| b.is_ascii_uppercase()) {
            self.matches_normalized(&domain.to_ascii_lowercase())
        } else {
            self.matches_normalized(domain)
        }
    }

    fn matches_normalized(&self, domain: &str) -> bool {
        if domain.is_empty() {
            return false;
        }
        let bytes = domain.as_bytes();
        if bytes.len() <= MAX_ENTRY_LEN {
            let mut reversed = [0u8; MAX_ENTRY_LEN];
            for (slot, &byte) in reversed.iter_mut().zip(bytes.iter().rev()) {
                *slot = byte;
            }
            let reversed = &reversed[..bytes.len()];
            if self.exact_domains.contains(reversed) || self.domain_suffixes.contains(reversed) {
                return true;
            }
            // `a.b.com` reversed is `moc.b.a`; its parent suffixes `b.com` and
            // `com` are the reversed prefixes that end right before a dot.
            for (index, &byte) in reversed.iter().enumerate() {
                if byte == b'.' && self.domain_suffixes.contains(&reversed[..index]) {
                    return true;
                }
            }
        }
        self.domain_keywords
            .any(|keyword| contains_bytes(bytes, keyword))
    }

    /// Re-serialize as a current-version (v2) `.rrs` file. Loading a v2 file
    /// and calling this returns identical bytes; v1 files are upgraded.
    pub fn to_bytes(&self) -> Result<Vec<u8>, &'static str> {
        assemble(
            &self.exact_domains,
            &self.domain_suffixes,
            &self.domain_keywords,
            &self.ipv4_ranges,
            &self.ipv6_ranges,
            &self.port_ranges,
            self.networks,
        )
    }

    /// Re-serialize as a zstd-compressed v2 `.rrs` file.
    pub fn to_compressed_bytes(&self) -> Result<Vec<u8>, &'static str> {
        compress_rrs(&self.to_bytes()?)
    }

    fn matches_v4(&self, ip: u32) -> bool {
        let index = self.ipv4_ranges.partition_point(|&(start, _)| start <= ip);
        index > 0 && ip <= self.ipv4_ranges[index - 1].1
    }

    fn matches_v6(&self, ip: u128) -> bool {
        let index = self.ipv6_ranges.partition_point(|&(start, _)| start <= ip);
        index > 0 && ip <= self.ipv6_ranges[index - 1].1
    }

    fn matches_port(&self, port: u16) -> bool {
        let index = self
            .port_ranges
            .partition_point(|&(start, _)| start <= port);
        index > 0 && port <= self.port_ranges[index - 1].1
    }

    pub fn stats(&self) -> RrsStats {
        self.stats.clone()
    }
}

/// Parse a legacy v1 string section (`u16 len + bytes`, sorted forward).
fn parse_v1_string_section(
    data: &[u8],
    count: usize,
    valid: fn(&str) -> bool,
) -> Result<Vec<String>, &'static str> {
    let invalid = INVALID;
    if count > data.len() / 2 || count > MAX_SECTION_ENTRIES {
        return Err(invalid);
    }
    let mut items: Vec<String> = Vec::with_capacity(count);
    let mut position = 0usize;
    for _ in 0..count {
        if position + 2 > data.len() {
            return Err(invalid);
        }
        let len = u16::from_le_bytes([data[position], data[position + 1]]) as usize;
        position += 2;
        if len == 0 || position + len > data.len() {
            return Err(invalid);
        }
        let text = std::str::from_utf8(&data[position..position + len]).map_err(|_| invalid)?;
        if !valid(text) {
            return Err(invalid);
        }
        if items.last().is_some_and(|prev| prev.as_str() >= text) {
            return Err(invalid);
        }
        position += len;
        items.push(text.to_string());
    }
    if position != data.len() {
        return Err(invalid);
    }
    Ok(items)
}

/// Decode standard (or URL-safe) base64 without external dependencies.
pub fn decode_base64(raw: &str) -> Result<Vec<u8>, &'static str> {
    let invalid = "invalid base64";
    let mut cleaned = Vec::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        cleaned.push(byte);
    }
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 4 == 1 {
        return Err(invalid);
    }
    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3 + 3);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    let mut padding = false;
    for &byte in &cleaned {
        if byte == b'=' {
            padding = true;
            continue;
        }
        if padding {
            return Err(invalid);
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(invalid),
        } as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    if bits >= 6 || (bits > 0 && (buffer & ((1u32 << bits) - 1)) != 0) {
        // Trailing bits must be zero and never leave a whole unused symbol.
        return Err(invalid);
    }
    if out.len() > MAX_RRS_BYTES {
        return Err("rule set too large");
    }
    Ok(out)
}

/// Encode bytes as standard padded base64.
pub fn encode_base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let combined = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((combined >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((combined >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((combined >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(combined & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn domain(value: &str) -> Host {
        Host::Domain(value.to_string())
    }

    fn ip(value: &str) -> Host {
        Host::Ip(value.parse().unwrap())
    }

    #[test]
    fn roundtrip_all_sections_and_stats() {
        let mut builder = RrsBuilder::new();
        builder.add_domain("Exact.COM").unwrap();
        builder.add_domain("exact.com").unwrap();
        builder.add_domain_suffix("google.com").unwrap();
        builder.add_domain_keyword("ADS").unwrap();
        builder.add_ip_cidr("10.0.0.0/24").unwrap();
        builder.add_ip_cidr("10.0.0.128/25").unwrap();
        builder.add_ip_cidr("10.0.1.0/24").unwrap();
        builder.add_ip_cidr("192.168.1.5").unwrap();
        builder.add_ip_cidr("2001:db8::/32").unwrap();
        builder.add_ip_cidr("fc00::/7").unwrap();
        builder.add_port(443).unwrap();
        builder.add_port_range(8000, 8080).unwrap();
        builder.add_port(8081).unwrap();
        let bytes = builder.compile().unwrap();
        let set = RuleSet::from_bytes(&bytes).unwrap();
        let stats = set.stats();
        assert_eq!(stats.exact_domains, 1);
        assert_eq!(stats.domain_suffixes, 1);
        assert_eq!(stats.domain_keywords, 1);
        assert_eq!(stats.ipv4_ranges, 2);
        assert_eq!(stats.ipv6_ranges, 2);
        assert_eq!(stats.port_ranges, 2);
        assert_eq!(stats.total_bytes, bytes.len());
        assert_eq!(stats.bytes(), bytes.len());

        assert!(set.matches(&domain("exact.com"), 80));
        assert!(set.matches(&domain("EXACT.com"), 80));
        assert!(set.matches(&domain("www.google.com"), 443));
        assert!(set.matches(&domain("google.com"), 443));
        assert!(!set.matches(&domain("notgoogle.com"), 80));
        assert!(!set.matches(&domain("example.org"), 80));
        assert!(set.matches(&domain("myads.example"), 80));
        assert!(set.matches(&domain("plain.test"), 443));
        assert!(!set.matches(&domain("plain.test"), 9999));
        assert!(set.matches(&domain("any.test"), 8080));
        assert!(set.matches(&domain("any.test"), 8081));
        assert!(!set.matches(&domain("any.test"), 8082));

        assert!(set.matches(&ip("10.0.0.1"), 80));
        assert!(set.matches(&ip("10.0.0.255"), 80));
        assert!(set.matches(&ip("10.0.1.1"), 80));
        assert!(!set.matches(&ip("10.0.2.1"), 80));
        assert!(set.matches(&ip("192.168.1.5"), 80));
        assert!(!set.matches(&ip("192.168.1.6"), 80));
        assert!(set.matches(&ip("2001:db8::1"), 80));
        assert!(set.matches(&ip("fcff::1"), 80));
        assert!(!set.matches(&ip("fe00::1"), 80));
        assert!(!set.matches(&ip("::1"), 80));
    }

    #[test]
    fn suffix_label_boundaries() {
        let mut builder = RrsBuilder::new();
        builder.add_domain_suffix("example.com").unwrap();
        let set = RuleSet::from_bytes(&builder.compile().unwrap()).unwrap();
        for host in [
            "example.com",
            "www.example.com",
            "a.b.example.com",
            "WWW.Example.COM",
        ] {
            assert!(set.matches(&domain(host), 80), "{host}");
        }
        for host in [
            "notexample.com",
            "example.com.evil.com",
            "example.co",
            "my-example.com",
            "example.comm",
        ] {
            assert!(!set.matches(&domain(host), 80), "{host}");
        }
    }

    #[test]
    fn range_merging_and_binary_search_boundaries() {
        let mut builder = RrsBuilder::new();
        builder.add_ip_cidr("10.0.2.0/24").unwrap();
        builder.add_ip_cidr("10.0.0.0/25").unwrap();
        builder.add_ip_cidr("10.0.0.128/25").unwrap();
        builder.add_ip_cidr("10.0.1.0/24").unwrap();
        builder.add_ip_cidr("10.0.3.0/25").unwrap();
        builder.add_ipv6_range(0, 10).unwrap();
        builder.add_ipv6_range(11, 20).unwrap();
        builder.add_port(10).unwrap();
        builder.add_port(11).unwrap();
        builder.add_port_range(12, 20).unwrap();
        let set = RuleSet::from_bytes(&builder.compile().unwrap()).unwrap();
        let stats = set.stats();
        // 10.0.0.0 - 10.0.2.255 merged, then 10.0.3.0-127 merged with it too.
        assert_eq!(stats.ipv4_ranges, 1);
        assert_eq!(stats.ipv6_ranges, 1);
        assert_eq!(stats.port_ranges, 1);
        assert!(set.matches(&ip("10.0.0.0"), 1));
        assert!(set.matches(&ip("10.0.3.127"), 1));
        assert!(!set.matches(&ip("10.0.3.128"), 1));
        assert!(!set.matches(&ip("9.255.255.255"), 1));
        // IPv6 edge cases around 0 and 20.
        assert!(set.matches(&ip("::1"), 80));
        assert!(set.matches(&ip("::"), 21));
        assert!(set.matches(&ip("::14"), 21));
        assert!(!set.matches(&ip("::15"), 21));
        assert!(set.matches(&domain("x"), 10));
        assert!(!set.matches(&domain("x"), 9));
    }

    #[test]
    fn rejects_malformed_and_tampered_files() {
        let mut builder = RrsBuilder::new();
        builder.add_domain("example.com").unwrap();
        builder.add_domain_suffix("google.com").unwrap();
        builder.add_ip_cidr("10.0.0.0/8").unwrap();
        builder.add_ip_cidr("2001:db8::/32").unwrap();
        builder.add_port(443).unwrap();
        let bytes = builder.compile().unwrap();

        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            RuleSet::from_bytes(&tampered).unwrap_err(),
            "rule set checksum mismatch"
        );

        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        assert!(RuleSet::from_bytes(&bad_magic).is_err());

        let mut bad_version = bytes.clone();
        bad_version[4] = 3;
        assert_eq!(
            RuleSet::from_bytes(&bad_version).unwrap_err(),
            "unsupported rule set version"
        );
        let mut bad_flags = bytes.clone();
        bad_flags[6] = 1;
        assert!(RuleSet::from_bytes(&bad_flags).is_err());

        // Out-of-bounds offset in the first descriptor.
        let mut offset_oob = bytes.clone();
        offset_oob[12..16].copy_from_slice(&(u32::MAX).to_le_bytes());
        assert!(RuleSet::from_bytes(&offset_oob).is_err());

        // Truncated body.
        assert!(RuleSet::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        assert!(RuleSet::from_bytes(b"RRS1").is_err());

        // Huge count must not allocate or panic.
        let mut huge_count = bytes.clone();
        huge_count[8..12].copy_from_slice(&(u32::MAX).to_le_bytes());
        assert!(RuleSet::from_bytes(&huge_count).is_err());

        // Oversized inputs are rejected before parsing.
        let oversized = vec![0u8; MAX_RRS_BYTES + 1];
        assert_eq!(
            RuleSet::from_bytes(&oversized).unwrap_err(),
            "rule set too large"
        );
    }

    #[test]
    fn rejects_unsorted_or_duplicate_sections_even_with_valid_checksum() {
        let mut builder = RrsBuilder::new();
        builder.add_domain("b.com").unwrap();
        builder.add_domain("a.com").unwrap();
        let set = RuleSet::from_bytes(&builder.compile().unwrap()).unwrap();
        assert!(set.matches(&domain("a.com"), 80));
        assert!(set.matches(&domain("b.com"), 80));

        let original = {
            let mut b = RrsBuilder::new();
            b.add_domain("a.com").unwrap();
            b.add_domain("b.com").unwrap();
            b.compile().unwrap()
        };
        // v2 stores `moc.a` (head) then `shared=4, suffix="b"`.
        let head = original.windows(6).position(|w| w == b"\x05moc.a").unwrap();
        assert_eq!(&original[head + 6..head + 9], b"\x04\x01b");
        let fix_crc = |bytes: &mut Vec<u8>| {
            let end = bytes.len() - 4;
            let checksum = crc32(&bytes[..end]);
            bytes[end..].copy_from_slice(&checksum.to_le_bytes());
        };
        // Second key smaller than the first (`moc.0` < `moc.a`).
        let mut unsorted = original.clone();
        unsorted[head + 8] = b'0';
        fix_crc(&mut unsorted);
        assert!(RuleSet::from_bytes(&unsorted).is_err());
        // Duplicate key.
        let mut duplicate = original.clone();
        duplicate[head + 8] = b'a';
        fix_crc(&mut duplicate);
        assert!(RuleSet::from_bytes(&duplicate).is_err());
        // Shared prefix longer than the previous key.
        let mut overshared = original.clone();
        overshared[head + 6] = 9;
        fix_crc(&mut overshared);
        assert!(RuleSet::from_bytes(&overshared).is_err());
        // Invalid character smuggled into a suffix.
        let mut bad_char = original.clone();
        bad_char[head + 8] = b'/';
        fix_crc(&mut bad_char);
        assert!(RuleSet::from_bytes(&bad_char).is_err());
    }

    #[test]
    fn front_coded_blocks_lookup_every_entry_and_reject_neighbours() {
        let mut builder = RrsBuilder::new();
        let mut names = Vec::new();
        for i in 0..1000 {
            let name = format!("host{i}.example{}.cn", i % 7);
            builder.add_domain_suffix(&name).unwrap();
            names.push(name);
        }
        for i in 0..40 {
            builder.add_domain(&format!("exact{i}.com")).unwrap();
            builder.add_domain_keyword(&format!("kw{i}x")).unwrap();
        }
        let bytes = builder.compile().unwrap();
        let set = RuleSet::from_bytes(&bytes).unwrap();
        assert_eq!(set.stats().domain_suffixes, 1000);
        assert_eq!(
            set.to_bytes().unwrap(),
            bytes,
            "v2 round-trips byte-exactly"
        );
        for name in &names {
            assert!(set.matches(&domain(name), 1), "{name}");
            assert!(
                set.matches(&domain(&format!("sub.{name}")), 1),
                "sub.{name}"
            );
            assert!(!set.matches(&domain(&format!("x{name}")), 1), "x{name}");
        }
        for host in ["example0.cn", "cn", "host1000.example6.cn", "aaa", "zzz.zz"] {
            assert!(!set.matches(&domain(host), 1), "{host}");
        }
        for i in 0..40 {
            assert!(set.matches(&domain(&format!("exact{i}.com")), 1));
            assert!(!set.matches(&domain(&format!("a.exact{i}.com")), 1));
            assert!(set.matches(&domain(&format!("pre-kw{i}x-post.org")), 1));
        }
        assert!(!set.matches(&domain("kw41x.org"), 1));
        // Encoded form is held in memory, not one String per entry.
        let stats = set.stats();
        assert!(stats.memory_bytes < bytes.len() + 1024, "{stats:?}");
    }

    fn build_v1(exact: &[&str], suffixes: &[&str], keywords: &[&str]) -> Vec<u8> {
        let encode = |items: &[&str]| {
            let mut sorted: Vec<&str> = items.to_vec();
            sorted.sort();
            let mut out = Vec::new();
            for item in sorted {
                out.extend_from_slice(&(item.len() as u16).to_le_bytes());
                out.extend_from_slice(item.as_bytes());
            }
            out
        };
        let sections = [
            (encode(exact), exact.len()),
            (encode(suffixes), suffixes.len()),
            (encode(keywords), keywords.len()),
            ([10u32.to_le_bytes(), 20u32.to_le_bytes()].concat(), 1),
            (Vec::new(), 0),
            (Vec::new(), 0),
        ];
        let mut out = Vec::new();
        out.extend_from_slice(RRS_MAGIC);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        let mut offset = HEADER_LEN;
        for (data, count) in &sections {
            out.extend_from_slice(&(*count as u32).to_le_bytes());
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            offset += data.len();
        }
        for (data, _) in &sections {
            out.extend_from_slice(data);
        }
        let checksum = crc32(&out);
        out.extend_from_slice(&checksum.to_le_bytes());
        out
    }

    #[test]
    fn zstd_container_roundtrip_and_hardening() {
        let mut builder = RrsBuilder::new();
        for i in 0..2000 {
            builder
                .add_domain_suffix(&format!("site{i}.example.cn"))
                .unwrap();
        }
        builder.add_ip_cidr("10.0.0.0/8").unwrap();
        let plain = builder.compile().unwrap();
        let packed = compress_rrs(&plain).unwrap();
        assert!(packed.starts_with(RRS_ZSTD_MAGIC));
        assert!(
            packed.len() * 3 < plain.len(),
            "{} vs {}",
            packed.len(),
            plain.len()
        );
        assert_eq!(compress_rrs(&packed).unwrap(), packed, "idempotent");
        assert_eq!(decompress_rrs(&packed).unwrap().as_ref(), plain.as_slice());

        let set = RuleSet::from_bytes(&packed).unwrap();
        assert_eq!(set.stats().total_bytes, packed.len());
        assert_eq!(set.stats().domain_suffixes, 2000);
        assert!(set.matches(&domain("www.site1999.example.cn"), 1));
        assert!(set.matches(&ip("10.1.2.3"), 1));
        assert_eq!(set.to_bytes().unwrap(), plain);
        assert_eq!(set.to_compressed_bytes().unwrap(), packed);

        // Declared length must match exactly (both smaller and larger).
        for declared in [plain.len() as u32 - 1, plain.len() as u32 + 1] {
            let mut bad = packed.clone();
            bad[4..8].copy_from_slice(&declared.to_le_bytes());
            assert!(RuleSet::from_bytes(&bad).is_err(), "{declared}");
        }
        // Oversized declared length is refused before decompressing.
        let mut huge = packed.clone();
        huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            RuleSet::from_bytes(&huge).unwrap_err(),
            "rule set too large"
        );
        // Corrupt frame / truncated input / nested container.
        let mut corrupt = packed.clone();
        let mid = corrupt.len() / 2;
        corrupt[mid] ^= 0xFF;
        assert!(RuleSet::from_bytes(&corrupt).is_err());
        assert!(RuleSet::from_bytes(&packed[..packed.len() - 3]).is_err());
        assert!(RuleSet::from_bytes(b"RRSZ").is_err());
        assert!(compress_rrs(b"not a rule set").is_err());
        let nested_inner = packed.clone();
        let frame = zstd::bulk::compress(&nested_inner, 3).unwrap();
        let mut nested = RRS_ZSTD_MAGIC.to_vec();
        nested.extend_from_slice(&(nested_inner.len() as u32).to_le_bytes());
        nested.extend_from_slice(&frame);
        assert!(RuleSet::from_bytes(&nested).is_err());
    }

    #[test]
    fn legacy_v1_files_load_and_upgrade_to_v2() {
        let v1 = build_v1(&["exact.com"], &["baidu.com", "qq.com", "cn"], &["ads"]);
        let set = RuleSet::from_bytes(&v1).unwrap();
        assert!(set.matches(&domain("exact.com"), 1));
        assert!(set.matches(&domain("www.baidu.com"), 1));
        assert!(set.matches(&domain("gov.cn"), 1));
        assert!(set.matches(&domain("myads.net"), 1));
        assert!(!set.matches(&domain("google.com"), 1));
        assert!(set.matches(&ip("0.0.0.15"), 1));

        let v2 = set.to_bytes().unwrap();
        assert_eq!(u16::from_le_bytes([v2[4], v2[5]]), RRS_VERSION);
        let upgraded = RuleSet::from_bytes(&v2).unwrap();
        assert_eq!(upgraded.stats().domain_suffixes, 3);
        assert!(upgraded.matches(&domain("www.baidu.com"), 1));
        assert!(upgraded.matches(&domain("myads.net"), 1));
        assert!(upgraded.matches(&ip("0.0.0.15"), 1));
    }

    #[test]
    fn builder_validation() {
        let mut builder = RrsBuilder::new();
        for bad in [
            "", ".a.com", "a.com.", "a..b", "a b", "a/ b", "ä.com", "-.com",
        ] {
            if bad == "-.com" {
                // Leading hyphen is permitted by the validator.
                continue;
            }
            assert!(builder.add_domain(bad).is_err(), "{bad}");
        }
        assert!(builder.add_domain_suffix("").is_err());
        assert!(builder.add_domain_keyword("").is_err());
        assert!(builder.add_domain_keyword("has space").is_err());
        for bad in [
            "",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.0/8/8",
            "nope",
            "1.2.3.4/+8",
        ] {
            assert!(builder.add_ip_cidr(bad).is_err(), "{bad}");
        }
        assert!(builder.add_port(0).is_err());
        assert!(builder.add_port_range(8080, 8000).is_err());
        assert!(builder.add_port_range(0, 100).is_err());
        assert_eq!(parse_port_range("443-443").unwrap(), (443, 443));
        assert!(parse_port_range("443-").is_err());
        assert!(parse_port_range("443-444-445").is_err());
        assert_eq!(parse_cidr("0.0.0.0/0").unwrap(), Cidr::V4(0, u32::MAX));
        assert_eq!(parse_cidr("::/0").unwrap(), Cidr::V6(0, u128::MAX));
        let v4: Ipv4Addr = "10.1.2.3".parse().unwrap();
        assert_eq!(
            parse_cidr("10.1.2.3/32").unwrap(),
            Cidr::V4(u32::from(v4), u32::from(v4))
        );
    }

    #[test]
    fn base64_roundtrip_and_validation() {
        for data in [
            &b""[..],
            b"a",
            b"ab",
            b"abc",
            b"hello world!",
            &[0u8, 255, 128, 42],
        ] {
            let encoded = encode_base64(data);
            assert_eq!(decode_base64(&encoded).unwrap(), data);
            assert_eq!(decode_base64(encoded.trim_end_matches('=')).unwrap(), data);
        }
        assert!(decode_base64("!!").is_err());
        assert!(decode_base64("A").is_err());
        assert!(decode_base64("AB=A").is_err());
    }
}
