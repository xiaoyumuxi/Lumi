use super::*;
use crate::crypto::{
    CHUNK_MAX, ConfigData, Cipher, TAG_LEN, increment_nonce, parse_target_header, subkey,
};
use ring::aead::{Aad, Nonce};
use ring::rand::{SecureRandom, SystemRandom};

struct Cfg {
    handle: usize,
}

impl Cfg {
    fn new(cipher: &str, password: &str) -> Self {
        let json = serde_json::json!({"cipher": cipher, "password": password}).to_string();
        let handle = unsafe { create_config(json.as_ptr(), json.len()) };
        assert_ne!(handle, 0, "config rejected");
        Self { handle }
    }

    fn session(&self, kind: u8, address: &[u8], port: u16) -> Sess {
        let handle = unsafe {
            create_session(
                self.handle,
                kind,
                address.as_ptr(),
                address.len(),
                port,
            )
        };
        assert_ne!(handle, 0, "session rejected");
        Sess { handle }
    }

    fn seal_udp(&self, kind: u8, address: &[u8], port: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; payload.len() + 1024];
        let n = unsafe {
            seal_udp(
                self.handle,
                kind,
                address.as_ptr(),
                address.len(),
                port,
                payload.as_ptr(),
                payload.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert!(n >= 0, "udp seal failed: {n}");
        out.truncate(n as usize);
        out
    }

    fn open_udp(&self, packet: &[u8]) -> Result<(u8, Vec<u8>, u16, Vec<u8>), isize> {
        let mut kind = 0u8;
        let mut address = [0u8; 260];
        let mut address_len = 0usize;
        let mut port = 0u16;
        let mut out = vec![0u8; packet.len() + 1];
        let n = unsafe {
            open_udp(
                self.handle,
                packet.as_ptr(),
                packet.len(),
                &mut kind,
                address.as_mut_ptr(),
                address.len(),
                &mut address_len,
                &mut port,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        if n < 0 {
            return Err(n);
        }
        out.truncate(n as usize);
        Ok((kind, address[..address_len].to_vec(), port, out))
    }
}

impl Drop for Cfg {
    fn drop(&mut self) {
        unsafe { destroy_config(self.handle) };
    }
}

struct Sess {
    handle: usize,
}

impl Sess {
    fn seal(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; input.len() + 4096];
        let n = unsafe {
            seal(
                self.handle,
                input.as_ptr(),
                input.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert!(n >= 0, "seal failed: {n}");
        out.truncate(n as usize);
        out
    }

    fn seal_result(&mut self, input: &[u8]) -> isize {
        let mut out = vec![0u8; input.len() + 4096];
        unsafe {
            seal(
                self.handle,
                input.as_ptr(),
                input.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        }
    }

    /// Returns `(return code, consumed, plaintext)`.
    fn open(&mut self, input: &[u8]) -> (isize, usize, Vec<u8>) {
        let mut out = vec![0u8; input.len() + 64 * 1024 + 256];
        let mut consumed = 0usize;
        let ptr = if input.is_empty() {
            b"".as_ptr()
        } else {
            input.as_ptr()
        };
        let r = unsafe {
            open(
                self.handle,
                ptr,
                input.len(),
                &mut consumed,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        if r < 0 {
            out.clear();
        } else {
            out.truncate(r as usize);
        }
        (r, consumed, out)
    }
}

impl Drop for Sess {
    fn drop(&mut self) {
        unsafe { destroy_session(self.handle) };
    }
}

/// Simulates a Shadowsocks server's response stream: salt + AEAD chunks with
/// no destination header, incrementing the nonce per length/payload chunk.
fn encode_server_stream(data: &ConfigData, payload: &[u8]) -> Vec<u8> {
    let cipher = data.cipher;
    let salt_len = cipher.salt_len();
    let mut salt = vec![0u8; salt_len];
    SystemRandom::new().fill(&mut salt).unwrap();
    let key = subkey(cipher, &data.master_key, &salt).unwrap();
    let mut nonce = [0u8; 12];
    let mut out = salt;
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(CHUNK_MAX).collect()
    };
    for chunk in chunks {
        let mut len = (chunk.len() as u16).to_be_bytes();
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut len,
            )
            .unwrap();
        out.extend_from_slice(&len);
        out.extend_from_slice(tag.as_ref());
        increment_nonce(&mut nonce).unwrap();
        let start = out.len();
        out.extend_from_slice(chunk);
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut out[start..],
            )
            .unwrap();
        out.extend_from_slice(tag.as_ref());
        increment_nonce(&mut nonce).unwrap();
    }
    out
}

#[test]
fn exported_descriptor_is_v3_stream_protocol() {
    let descriptor = unsafe { &*rill_module_v3() };
    assert_eq!(descriptor.abi, 3);
    assert_eq!(descriptor.kind, rill_sdk::KIND_STREAM_PROTOCOL);
    assert_eq!(
        unsafe { std::slice::from_raw_parts(descriptor.id_ptr, descriptor.id_len) },
        b"outbound.ss"
    );
    let api = unsafe { &*(descriptor.api as *const StreamProtocolApi) };
    assert_eq!(api.abi, 3);
    assert!(api.seal_udp.is_some() && api.open_udp.is_some());
}

#[test]
fn config_rejects_invalid_cipher_password_and_shape() {
    for json in [
        r#"{"cipher":"rc4-md5","password":"secret"}"#,
        r#"{"cipher":"aes-256-gcm","password":""}"#,
        r#"{"cipher":"aes-256-gcm"}"#,
        r#"{"password":"secret"}"#,
        r#"{"cipher":"aes-256-gcm","password":"secret","extra":1}"#,
        r#"{"cipher":"aes-256-gcm","password":5}"#,
        r#"[]"#,
        r#"not json"#,
        r#""#,
    ] {
        let handle = unsafe { create_config(json.as_ptr(), json.len()) };
        assert_eq!(handle, 0, "{json}");
    }
    assert_eq!(
        unsafe { create_session(0, 1, [127, 0, 0, 1].as_ptr(), 4, 80) },
        0
    );
    let cfg = Cfg::new("aes-256-gcm", "secret");
    assert_eq!(
        unsafe { create_session(cfg.handle, 1, [127, 0, 0, 1].as_ptr(), 3, 80) },
        0
    );
    assert_eq!(
        unsafe { create_session(cfg.handle, 2, b"a.test".as_ptr(), 6, 0) },
        0
    );
    assert_eq!(
        unsafe { create_session(cfg.handle, 9, [127, 0, 0, 1].as_ptr(), 4, 80) },
        0
    );
}

#[test]
fn nonce_counter_is_little_endian_and_overflow_rejected() {
    let mut nonce = [0u8; 12];
    increment_nonce(&mut nonce).unwrap();
    assert_eq!(nonce[0], 1);
    let mut nonce = [0u8; 12];
    nonce[0] = 0xFF;
    increment_nonce(&mut nonce).unwrap();
    assert_eq!(nonce[0], 0);
    assert_eq!(nonce[1], 1);
    let mut nonce = [0xFF; 12];
    assert!(increment_nonce(&mut nonce).is_err());
}

#[test]
fn tcp_roundtrip_fragment_and_sticky_chunks() {
    let cfg = Cfg::new("aes-256-gcm", "password");
    let mut client = cfg.session(rill_sdk::ADDR_DOMAIN, b"example.test", 443);
    let mut peer = cfg.session(rill_sdk::ADDR_IPV4, &[127, 0, 0, 1], 80);
    let payload = b"hello shadowsocks";
    let wire = client.seal(payload);
    assert_eq!(wire.len(), 32 + 2 + TAG_LEN + (1 + 1 + 12 + 2) + payload.len() + TAG_LEN);

    // Byte-by-byte and mixed fragmentation, including half salt/length/payload.
    let mut plain = Vec::new();
    let mut wire_pos = 0;
    let pattern = [1usize, 1, 2, 3, 5, 8, 13, 21, 34, 55];
    let mut pi = 0;
    while wire_pos < wire.len() {
        let take = (pattern[pi % pattern.len()]).min(wire.len() - wire_pos);
        pi += 1;
        let piece = &wire[wire_pos..wire_pos + take];
        let (r, consumed, chunk) = peer.open(piece);
        assert_eq!(consumed, piece.len());
        assert!(r >= 0, "open failed: {r}");
        plain.extend_from_slice(&chunk);
        wire_pos += take;
    }
    let (kind, address, port, data) = parse_target_header(&plain).unwrap();
    assert_eq!(kind, rill_sdk::ADDR_DOMAIN);
    assert_eq!(address, b"example.test");
    assert_eq!(port, 443);
    assert_eq!(data, payload);

    // Sticky packets: two sealed writes concatenated in one open call.
    let mut client2 = cfg.session(rill_sdk::ADDR_IPV4, &[192, 0, 2, 1], 8080);
    let mut peer2 = cfg.session(rill_sdk::ADDR_IPV4, &[192, 0, 2, 2], 8080);
    let mut sticky = client2.seal(b"first");
    sticky.extend_from_slice(&client2.seal(b"second"));
    let (r, consumed, plain) = peer2.open(&sticky);
    assert_eq!(r, plain.len() as isize);
    assert!(r > 0);
    assert_eq!(consumed, sticky.len());
    let (kind, address, port, data) = parse_target_header(&plain).unwrap();
    assert_eq!((kind, address.as_slice(), port), (rill_sdk::ADDR_IPV4, &[192, 0, 2, 1][..], 8080));
    assert_eq!(data, &b"firstsecond"[..]);
}

#[test]
fn large_payload_splits_into_0x3fff_chunks() {
    let cfg = Cfg::new("chacha20-poly1305", "correct horse battery staple");
    let mut client = cfg.session(rill_sdk::ADDR_IPV6, &[0x20; 16], 8443);
    let mut peer = cfg.session(rill_sdk::ADDR_IPV4, &[127, 0, 0, 1], 80);
    let payload: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
    let wire = client.seal(&payload);
    // Salt + (2+16) length header per chunk + payload + one tag per chunk.
    let total_plain = 1 + 16 + 2 + payload.len();
    let chunks = total_plain.div_ceil(CHUNK_MAX);
    assert_eq!(wire.len(), 32 + total_plain + chunks * (2 + TAG_LEN + TAG_LEN));

    let (r, consumed, plain) = peer.open(&wire);
    assert_eq!(r, plain.len() as isize);
    assert_eq!(consumed, wire.len());
    let (kind, address, port, data) = parse_target_header(&plain).unwrap();
    assert_eq!((kind, address.as_slice(), port), (rill_sdk::ADDR_IPV6, &[0x20; 16][..], 8443));
    assert_eq!(data, payload.as_slice());

    // A second message uses the next nonce and still decrypts in sequence.
    let wire2 = client.seal(b"after");
    let (r, _, plain2) = peer.open(&wire2);
    assert_eq!(r, 5);
    assert_eq!(plain2, &b"after"[..]);
    let (r, _, plain3) = peer.open(b"");
    assert_eq!((r, plain3.len()), (0, 0));
}

#[test]
fn server_response_without_header_and_fragmented() {
    for (name, cipher) in [
        ("aes-256-gcm", Cipher::Aes256Gcm),
        ("aes-128-gcm", Cipher::Aes128Gcm),
        ("chacha20-poly1305", Cipher::ChaCha20Poly1305),
    ] {
        let cfg = Cfg::new(name, "pw");
        let data = ConfigData::new(cipher, "pw");
        let mut client = cfg.session(rill_sdk::ADDR_IPV4, &[127, 0, 0, 1], 80);
        let _opening = client.seal(b"request");
        // Drain any request bytes with a peer? Not needed; client tx already used a salt.
        let response: Vec<u8> = (0..(CHUNK_MAX + 500)).map(|i| (i % 199) as u8).collect();
        let wire = encode_server_stream(&data, &response);
        let mut received = Vec::new();
        for piece in wire.chunks(37) {
            let (r, consumed, chunk) = client.open(piece);
            assert_eq!(consumed, piece.len());
            assert!(r >= 0, "{name}: open failed {r}");
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received, response, "{name}");
    }
}

#[test]
fn tampered_ciphertext_and_truncation_are_rejected() {
    let cfg = Cfg::new("aes-256-gcm", "password");
    for pos in [0usize, 5, 31, 32, 33, 40, 49, 50, 60] {
        let mut sender = cfg.session(rill_sdk::ADDR_IPV4, &[127, 0, 0, 1], 80);
        let wire = sender.seal(b"authenticated payload");
        if pos >= wire.len() {
            continue;
        }
        let mut tampered = wire.clone();
        tampered[pos] ^= 0x01;
        let mut receiver = cfg.session(rill_sdk::ADDR_IPV4, &[127, 0, 0, 1], 80);
        let (r, _, _) = receiver.open(&tampered);
        assert!(r < 0, "tampered byte {pos} accepted");
    }
    // Truncated frames return 0 (need more) until the final tag arrives.
    let mut sender = cfg.session(rill_sdk::ADDR_IPV4, &[127, 0, 0, 1], 80);
    let wire = sender.seal(b"short");
    for cut in [1, 31, 32, 33, 34, 40, wire.len() - 1] {
        let mut receiver = cfg.session(rill_sdk::ADDR_IPV4, &[127, 0, 0, 1], 80);
        let (r, consumed, plain) = receiver.open(&wire[..cut]);
        assert_eq!(consumed, cut);
        assert_eq!(r, 0, "cut {cut}");
        assert!(plain.is_empty());
    }
    // Wrong password fails authentication even for a well-formed stream.
    let other = Cfg::new("aes-256-gcm", "different");
    let mut receiver = other.session(rill_sdk::ADDR_IPV4, &[127, 0, 0, 1], 80);
    let (r, _, _) = receiver.open(&wire);
    assert!(r < 0);
    // Capability errors are non-negative-sentinel failures, never partial data.
    let mut sender = cfg.session(rill_sdk::ADDR_IPV4, &[127, 0, 0, 1], 80);
    assert!(sender.seal_result(&vec![0u8; 10]) >= 0);
}

#[test]
fn udp_seal_and_open_roundtrip() {
    let cases: [(&str, u8, &[u8], u16); 3] = [
        ("aes-256-gcm", rill_sdk::ADDR_IPV4, &[127, 0, 0, 1], 53),
        ("aes-128-gcm", rill_sdk::ADDR_DOMAIN, b"dns.example", 5353),
        ("chacha20-poly1305", rill_sdk::ADDR_IPV6, &[0x24; 16], 443),
    ];
    for (name, kind, address, port) in cases {
        let cfg = Cfg::new(name, "pw");
        let payload = vec![7u8; 1200];
        let packet = cfg.seal_udp(kind, address, port, &payload);
        let (got_kind, got_address, got_port, got_payload) = cfg.open_udp(&packet).unwrap();
        assert_eq!(got_kind, kind, "{name}");
        assert_eq!(got_address, address, "{name}");
        assert_eq!(got_port, port, "{name}");
        assert_eq!(got_payload, payload, "{name}");
        // Each datagram uses a fresh random salt.
        let again = cfg.seal_udp(kind, address, port, &payload);
        assert_ne!(packet, again, "{name}");
        // Tampering any byte (salt, tag, header, payload) fails authentication.
        for pos in [0usize, 15, packet.len() / 2, packet.len() - 1] {
            let mut tampered = packet.clone();
            tampered[pos] ^= 0x80;
            assert!(cfg.open_udp(&tampered).is_err(), "{name} pos {pos}");
        }
        let wrong = Cfg::new(name, "other");
        assert!(wrong.open_udp(&packet).is_err(), "{name}");
        assert!(cfg.open_udp(&packet[..8]).is_err(), "{name}");
    }
}
