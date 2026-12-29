//! Minimal RFC 1035 DNS wire parsing and response construction.
#![forbid(unsafe_code)]

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
};

pub const HEADER_LEN: usize = 12;
pub const MAX_MESSAGE: usize = 4096;
const MAX_NAME: usize = 255;
const MAX_JUMPS: usize = 16;

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
pub const CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuery {
    pub id: u16,
    pub rd: bool,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    question: Vec<u8>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn read_name(packet: &[u8], start: usize) -> io::Result<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut total = 0usize;
    let mut pos = start;
    let mut end = start;
    let mut jumped = false;
    let mut jumps = 0usize;
    let mut visited: Vec<usize> = Vec::with_capacity(4);
    loop {
        let byte = *packet
            .get(pos)
            .ok_or_else(|| invalid("DNS name out of bounds"))?;
        match byte & 0xC0 {
            0x00 => {
                let len = byte as usize;
                if len == 0 {
                    pos += 1;
                    if !jumped {
                        end = pos;
                    }
                    break;
                }
                let next = pos + 1 + len;
                if next > packet.len() {
                    return Err(invalid("DNS label out of bounds"));
                }
                let label = &packet[pos + 1..next];
                if !label
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
                {
                    return Err(invalid("invalid DNS label"));
                }
                total += len + 1;
                if total > MAX_NAME {
                    return Err(invalid("DNS name too long"));
                }
                labels.push(
                    std::str::from_utf8(label)
                        .map_err(|_| invalid("invalid DNS label"))?
                        .to_ascii_lowercase(),
                );
                pos = next;
                if !jumped {
                    end = pos;
                }
            }
            0xC0 => {
                if pos + 1 >= packet.len() {
                    return Err(invalid("truncated DNS compression pointer"));
                }
                let pointer = (((byte & 0x3F) as usize) << 8) | packet[pos + 1] as usize;
                if pointer >= packet.len() {
                    return Err(invalid("DNS compression pointer out of bounds"));
                }
                if !jumped {
                    end = pos + 2;
                    jumped = true;
                }
                jumps += 1;
                if jumps > MAX_JUMPS {
                    return Err(invalid("DNS compression pointer loop"));
                }
                if visited.contains(&pointer) || pointer == pos {
                    return Err(invalid("DNS compression pointer loop"));
                }
                visited.push(pointer);
                pos = pointer;
            }
            _ => return Err(invalid("invalid DNS label type")),
        }
    }
    Ok((labels.join("."), end))
}

pub fn parse_query(packet: &[u8]) -> io::Result<DnsQuery> {
    if !(HEADER_LEN..=MAX_MESSAGE).contains(&packet.len()) {
        return Err(invalid("invalid DNS message length"));
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 != 0 {
        return Err(invalid("DNS message is not a query"));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return Err(invalid("DNS query has no question"));
    }
    let (qname, name_end) = read_name(packet, HEADER_LEN)?;
    if qname.is_empty() {
        return Err(invalid("empty DNS qname"));
    }
    if name_end + 4 > packet.len() {
        return Err(invalid("truncated DNS question"));
    }
    let qtype = u16::from_be_bytes([packet[name_end], packet[name_end + 1]]);
    let qclass = u16::from_be_bytes([packet[name_end + 2], packet[name_end + 3]]);
    let question = encode_question(&qname, qtype, qclass);
    Ok(DnsQuery {
        id,
        rd: flags & 0x0100 != 0,
        qname,
        qtype,
        qclass,
        question,
    })
}

fn encode_question(qname: &str, qtype: u16, qclass: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(qname.len() + 6);
    for label in qname.split('.') {
        if !label.is_empty() {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&qclass.to_be_bytes());
    out
}

fn header(query: &DnsQuery, rcode: u8, ancount: u16) -> Vec<u8> {
    let mut flags = 0x8000u16 | 0x0080u16 | (rcode as u16 & 0x000F);
    if query.rd {
        flags |= 0x0100;
    }
    let mut out = Vec::with_capacity(HEADER_LEN + query.question.len() + 28);
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query.question);
    out
}

fn push_answer(out: &mut Vec<u8>, qtype: u16, ttl: u32, rdata: &[u8]) {
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

pub fn build_a_response(query: &DnsQuery, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut out = header(query, RCODE_NOERROR, 1);
    push_answer(&mut out, TYPE_A, ttl, &ip.octets());
    out
}

pub fn build_aaaa_response(query: &DnsQuery, ip: Ipv6Addr, ttl: u32) -> Vec<u8> {
    let mut out = header(query, RCODE_NOERROR, 1);
    push_answer(&mut out, TYPE_AAAA, ttl, &ip.octets());
    out
}

pub fn build_empty_noerror(query: &DnsQuery) -> Vec<u8> {
    header(query, RCODE_NOERROR, 0)
}

/// Ask the client to retry over TCP rather than emitting an oversized IP datagram.
pub fn build_truncated(query: &DnsQuery) -> Vec<u8> {
    let mut response = build_empty_noerror(query);
    response[2] |= 2;
    response
}

pub fn build_rcode(query: &DnsQuery, rcode: u8) -> Vec<u8> {
    header(query, rcode, 0)
}

/// Read the transaction id and QR bit from an upstream response.
pub fn response_id(packet: &[u8]) -> Option<u16> {
    if packet.len() < HEADER_LEN || packet[2] & 0x80 == 0 {
        return None;
    }
    Some(u16::from_be_bytes([packet[0], packet[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &[&str], qtype: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());
        packet
    }

    #[test]
    fn parses_query_and_builds_records() {
        let raw = query(&["Demo", "INVALID"], TYPE_A);
        let parsed = parse_query(&raw).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert!(parsed.rd);
        assert_eq!(parsed.qname, "demo.invalid");
        assert_eq!(parsed.qtype, TYPE_A);
        assert_eq!(parsed.qclass, CLASS_IN);

        let a = build_a_response(&parsed, Ipv4Addr::new(198, 18, 0, 3), 1);
        assert_eq!(u16::from_be_bytes([a[6], a[7]]), 1);
        assert_eq!(a[3] & 0x0F, 0);
        assert!(a.ends_with(&[198, 18, 0, 3]));
        assert_eq!(response_id(&a), Some(0x1234));

        let aaaa = build_aaaa_response(&parsed, "fc00:198:18::1".parse().unwrap(), 1);
        assert_eq!(u16::from_be_bytes([aaaa[6], aaaa[7]]), 1);
        assert!(aaaa.ends_with(&"fc00:198:18::1".parse::<Ipv6Addr>().unwrap().octets()));

        let empty = build_empty_noerror(&parsed);
        assert_eq!(u16::from_be_bytes([empty[6], empty[7]]), 0);
        let nx = build_rcode(&parsed, RCODE_NXDOMAIN);
        assert_eq!(nx[3] & 0x0F, RCODE_NXDOMAIN);
    }

    #[test]
    fn rejects_malformed_and_pointer_loops() {
        assert!(parse_query(&[0; 11]).is_err());
        assert!(parse_query(&vec![0; MAX_MESSAGE + 1]).is_err());
        let mut response = query(&["a", "b"], TYPE_A);
        response[2] |= 0x80;
        assert!(parse_query(&response).is_err());
        let mut no_question = query(&["a"], TYPE_A);
        no_question[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert!(parse_query(&no_question).is_err());

        // Compression pointer pointing to itself.
        let mut looped = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        looped.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        assert!(parse_query(&looped).is_err());

        // Out-of-bounds pointer.
        let mut oob = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        oob.extend_from_slice(&[0xC0, 0xFF, 0, 1, 0, 1]);
        assert!(parse_query(&oob).is_err());

        // Two pointers forming a cycle.
        let mut cycle = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        cycle.extend_from_slice(&[0xC0, 0x10, 0, 1, 0, 1, 0xC0, 0x0C]);
        assert!(parse_query(&cycle).is_err());

        // Reserved label type bits.
        let mut reserved = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        reserved.extend_from_slice(&[0x40, 0, 1, 0, 1]);
        assert!(parse_query(&reserved).is_err());
    }

    #[test]
    fn follows_valid_pointer_without_looping() {
        // Question name starts at offset 12 and points backward is impossible in
        // a plain question, but a forward pointer with valid contents is bounded.
        let mut packet = vec![0x00, 0x01, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        packet.extend_from_slice(&[0xC0, 0x12, 0, 1, 0, 1]);
        packet.extend_from_slice(&[3, b'a', b'b', b'c', 0]);
        let parsed = parse_query(&packet).unwrap();
        assert_eq!(parsed.qname, "abc");
    }
}
