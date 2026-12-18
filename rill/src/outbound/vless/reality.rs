#![forbid(unsafe_code)]
//! Minimal TLS 1.3 client handshake for VLESS-REALITY.
//!
//! REALITY uses a standard TLS 1.3 handshake with two protocol-specific
//! twists:
//!   1. The ClientHello carries a 32-byte encrypted authentication block in
//!      `legacy_session_id`. It is AES-256-GCM encrypted with a key derived by
//!      HKDF-SHA256 from the X25519 shared secret and the first 20 bytes of
//!      `client_random`; the ClientHello with a zeroed session id is the AAD.
//!   2. The server responds with a temporary Ed25519 certificate whose X.509
//!      `signatureValue` is replaced by `HMAC-SHA512(authKey, pubkey)`. The
//!      client verifies that MAC instead of a WebPKI chain.
//!
//! Everything after the REALITY authentication check is ordinary TLS 1.3:
//! ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished
//! and then encrypted application data.

use ring::{
    aead::{
        AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
    },
    digest::{self, SHA256, SHA384},
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{self, UnparsedPublicKey},
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};

const MAX_RECORD_LEN: usize = 16 * 1024 + 256;
const MAX_HANDSHAKE_LEN: usize = 1 << 20;
const TLS_VERSION_1_2: u16 = 0x0303;
const TLS_VERSION_1_3: u16 = 0x0304;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RealityConfig {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
}

impl RealityConfig {
    pub(crate) fn new(public_key: [u8; 32], short_id: [u8; 8]) -> Self {
        Self {
            public_key,
            short_id,
        }
    }
}

/// Decode a 32-byte X25519 public key given as standard or URL-safe base64,
/// with or without padding.
pub(crate) fn parse_public_key(input: &str) -> Option<[u8; 32]> {
    if input.is_empty() || input.len() > 64 {
        return None;
    }
    decode_base64(input)?.try_into().ok()
}

/// Decode a 0..=8 byte REALITY short id given as hex. Missing bytes are zero.
pub(crate) fn parse_short_id(input: &str) -> Option<[u8; 8]> {
    if input.len() > 16 || !input.len().is_multiple_of(2) {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = [0u8; 8];
    for i in 0..bytes.len() / 2 {
        let hi = hex_value(bytes[2 * i])?;
        let lo = hex_value(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn b64_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let raw = input.as_bytes();
    let mut end = raw.len();
    let mut pad = 0;
    while end > 0 && raw[end - 1] == b'=' {
        end -= 1;
        pad += 1;
    }
    if pad > 2 || raw[..end].contains(&b'=') {
        return None;
    }
    if end % 4 == 1 || (pad > 0 && !(end + pad).is_multiple_of(4)) {
        return None;
    }
    let mut out = Vec::with_capacity(end * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &c in &raw[..end] {
        let v = u32::from(b64_value(c)?);
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if acc != 0 {
        return None;
    }
    Some(out)
}

/// Pure-Rust X25519 (RFC 7748) with 51-bit limbs. `ring`'s agreement API
/// consumes an ephemeral key after one exchange, while REALITY needs the same
/// ephemeral key twice: once against the server's static public key for
/// `authKey`, and again against the ServerHello `key_share` for TLS 1.3.
mod x25519 {
    type Fe = [i64; 5];
    const MASK: i64 = (1 << 51) - 1;
    const P0: i64 = (1 << 51) - 19;
    const P1: i64 = (1 << 51) - 1;

    fn zero() -> Fe {
        [0; 5]
    }

    fn one() -> Fe {
        [1, 0, 0, 0, 0]
    }

    fn add(a: Fe, b: Fe) -> Fe {
        [
            a[0] + b[0],
            a[1] + b[1],
            a[2] + b[2],
            a[3] + b[3],
            a[4] + b[4],
        ]
    }

    fn sub(a: Fe, b: Fe) -> Fe {
        [
            a[0] + 2 * P0 - b[0],
            a[1] + 2 * P1 - b[1],
            a[2] + 2 * P1 - b[2],
            a[3] + 2 * P1 - b[3],
            a[4] + 2 * P1 - b[4],
        ]
    }

    fn carry(mut t: [i128; 5]) -> Fe {
        let mask = MASK as i128;
        for _ in 0..3 {
            let c = t[0] >> 51;
            t[0] &= mask;
            t[1] += c;
            let c = t[1] >> 51;
            t[1] &= mask;
            t[2] += c;
            let c = t[2] >> 51;
            t[2] &= mask;
            t[3] += c;
            let c = t[3] >> 51;
            t[3] &= mask;
            t[4] += c;
            let c = t[4] >> 51;
            t[4] &= mask;
            t[0] += 19 * c;
        }
        // Final carry chain without wrapping so limbs fit in 51 bits or one
        // extra bit in limb 4 (handled by canonical reduction later).
        let c = t[0] >> 51;
        t[0] &= mask;
        t[1] += c;
        let c = t[1] >> 51;
        t[1] &= mask;
        t[2] += c;
        let c = t[2] >> 51;
        t[2] &= mask;
        t[3] += c;
        let c = t[3] >> 51;
        t[3] &= mask;
        t[4] += c;
        [
            t[0] as i64,
            t[1] as i64,
            t[2] as i64,
            t[3] as i64,
            t[4] as i64,
        ]
    }

    fn mul(a: Fe, b: Fe) -> Fe {
        let a0 = i128::from(a[0]);
        let a1 = i128::from(a[1]);
        let a2 = i128::from(a[2]);
        let a3 = i128::from(a[3]);
        let a4 = i128::from(a[4]);
        let b0 = i128::from(b[0]);
        let b1 = i128::from(b[1]);
        let b2 = i128::from(b[2]);
        let b3 = i128::from(b[3]);
        let b4 = i128::from(b[4]);
        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;
        let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
        carry([t0, t1, t2, t3, t4])
    }

    fn sq(a: Fe) -> Fe {
        mul(a, a)
    }

    fn invert(z: Fe) -> Fe {
        // z^(p - 2) = z^(2^255 - 21). Bits set: 0, 1, 3, and 5..=254.
        let mut result = one();
        let mut base = z;
        for bit in 0..255 {
            if bit != 2 && bit != 4 {
                result = mul(result, base);
            }
            base = sq(base);
        }
        result
    }

    fn cswap(a: &mut Fe, b: &mut Fe, swap: u8) {
        let mask = 0i64.wrapping_sub(i64::from(swap));
        for i in 0..5 {
            let t = mask & (a[i] ^ b[i]);
            a[i] ^= t;
            b[i] ^= t;
        }
    }

    fn load8(bytes: &[u8; 32], offset: usize) -> u64 {
        let mut buf = [0u8; 8];
        if offset < 32 {
            let len = (32 - offset).min(8);
            buf[..len].copy_from_slice(&bytes[offset..offset + len]);
        }
        u64::from_le_bytes(buf)
    }

    fn from_bytes(bytes: &[u8; 32]) -> Fe {
        let mut b = *bytes;
        b[31] &= 0x7f;
        let mask = MASK as u64;
        [
            (load8(&b, 0) & mask) as i64,
            ((load8(&b, 6) >> 3) & mask) as i64,
            ((load8(&b, 12) >> 6) & mask) as i64,
            ((load8(&b, 19) >> 1) & mask) as i64,
            ((load8(&b, 25) >> 4) & mask) as i64,
        ]
    }

    fn to_bytes(t: Fe) -> [u8; 32] {
        let mut t = carry([
            i128::from(t[0]),
            i128::from(t[1]),
            i128::from(t[2]),
            i128::from(t[3]),
            i128::from(t[4]),
        ]);
        let mask = MASK;
        // q = 1 when t >= p, else 0
        let q0 = (t[0] + 19) >> 51;
        let q1 = (t[1] + q0) >> 51;
        let q2 = (t[2] + q1) >> 51;
        let q3 = (t[3] + q2) >> 51;
        let q4 = (t[4] + q3) >> 51;
        t[0] += 19 * q4;
        for i in 0..4 {
            let c = t[i] >> 51;
            t[i] &= mask;
            t[i + 1] += c;
        }
        t[4] &= mask;

        let mut out = [0u8; 32];
        for (index, limb) in t.iter().enumerate() {
            let shift = index * 51;
            let byte_offset = shift / 8;
            let bit = shift % 8;
            let value = (*limb as u64) << bit;
            let bytes = value.to_le_bytes();
            let mut carry = 0u16;
            for (j, &byte) in bytes.iter().enumerate() {
                let pos = byte_offset + j;
                if pos >= 32 {
                    break;
                }
                let sum = u16::from(out[pos]) + u16::from(byte) + carry;
                out[pos] = sum as u8;
                carry = sum >> 8;
            }
        }
        out
    }

    pub(crate) fn scalar_mult(mut scalar: [u8; 32], u: [u8; 32]) -> [u8; 32] {
        scalar[0] &= 248;
        scalar[31] &= 127;
        scalar[31] |= 64;
        let x1 = from_bytes(&u);
        let mut x2 = one();
        let mut z2 = zero();
        let mut x3 = x1;
        let mut z3 = one();
        let mut swap = 0u8;
        let a24 = [121665i64, 0, 0, 0, 0];
        for t in (0..255).rev() {
            let k_t = (scalar[t / 8] >> (t % 8)) & 1;
            swap ^= k_t;
            cswap(&mut x2, &mut x3, swap);
            cswap(&mut z2, &mut z3, swap);
            swap = k_t;
            let a = add(x2, z2);
            let aa = sq(a);
            let b = sub(x2, z2);
            let bb = sq(b);
            let e = sub(aa, bb);
            let c = add(x3, z3);
            let d = sub(x3, z3);
            let da = mul(d, a);
            let cb = mul(c, b);
            let new_x3 = sq(add(da, cb));
            let new_z3 = mul(x1, sq(sub(da, cb)));
            let new_x2 = mul(aa, bb);
            let new_z2 = mul(e, add(aa, mul(a24, e)));
            x2 = new_x2;
            z2 = new_z2;
            x3 = new_x3;
            z3 = new_z3;
        }
        cswap(&mut x2, &mut x3, swap);
        cswap(&mut z2, &mut z3, swap);
        let z2_inv = invert(z2);
        to_bytes(mul(x2, z2_inv))
    }

    pub(crate) fn public_key(secret: &[u8; 32]) -> [u8; 32] {
        let mut base = [0u8; 32];
        base[0] = 9;
        scalar_mult(*secret, base)
    }

    pub(crate) fn diffie_hellman(secret: &[u8; 32], peer: &[u8; 32]) -> [u8; 32] {
        scalar_mult(*secret, *peer)
    }
}

#[derive(Clone, Copy, Debug)]
enum Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    Chacha20Sha256,
}

impl Suite {
    fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::Chacha20Sha256),
            _ => None,
        }
    }
    fn hash_alg(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes256GcmSha384 => &SHA384,
            _ => &SHA256,
        }
    }
    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
            _ => hmac::HMAC_SHA256,
        }
    }
    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            _ => 32,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            _ => 32,
        }
    }
    fn aead_alg(self) -> &'static Algorithm {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::Chacha20Sha256 => &CHACHA20_POLY1305,
        }
    }
}

fn hmac_alg_for(hash: &'static digest::Algorithm) -> hmac::Algorithm {
    if std::ptr::eq(hash, &SHA384) {
        hmac::HMAC_SHA384
    } else {
        hmac::HMAC_SHA256
    }
}

fn hkdf_extract(hash: &'static digest::Algorithm, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac_alg_for(hash), salt);
    hmac::sign(&key, ikm).as_ref().to_vec()
}

fn hkdf_expand(hash: &'static digest::Algorithm, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let key = hmac::Key::new(hmac_alg_for(hash), prk);
    let mut out = Vec::with_capacity(len);
    let mut block: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < len {
        let mut input = Vec::with_capacity(block.len() + info.len() + 1);
        input.extend_from_slice(&block);
        input.extend_from_slice(info);
        input.push(counter);
        block = hmac::sign(&key, &input).as_ref().to_vec();
        out.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

fn expand_label(
    hash: &'static digest::Algorithm,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut full_label = Vec::with_capacity(6 + label.len());
    full_label.extend_from_slice(b"tls13 ");
    full_label.extend_from_slice(label);
    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(&full_label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(hash, secret, &info, len)
}

fn derive_secret(
    hash: &'static digest::Algorithm,
    secret: &[u8],
    label: &[u8],
    transcript: &[u8],
) -> Vec<u8> {
    let digest = digest::digest(hash, transcript);
    let len = if std::ptr::eq(hash, &SHA384) { 48 } else { 32 };
    expand_label(hash, secret, label, digest.as_ref(), len)
}

fn hmac_sign_bytes(suite: Suite, key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(suite.hmac_alg(), key);
    hmac::sign(&key, data).as_ref().to_vec()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct Cipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl Cipher {
    fn new(suite: Suite, secret: &[u8]) -> io::Result<Self> {
        let hash = suite.hash_alg();
        let key_bytes = expand_label(hash, secret, b"key", b"", suite.key_len());
        let iv_vec = expand_label(hash, secret, b"iv", b"", 12);
        let iv: [u8; 12] = iv_vec
            .try_into()
            .map_err(|_| invalid_data("reality: bad iv"))?;
        let unbound = UnboundKey::new(suite.aead_alg(), &key_bytes)
            .map_err(|_| invalid_data("reality: bad key"))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let counter = self.seq.to_be_bytes();
        for (i, b) in counter.iter().enumerate() {
            nonce[4 + i] ^= *b;
        }
        nonce
    }

    fn seal_record(&mut self, inner_type: u8, data: &[u8]) -> io::Result<Vec<u8>> {
        if data.len() + 1 + 16 > MAX_RECORD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reality: record too large",
            ));
        }
        let mut plain = Vec::with_capacity(data.len() + 1);
        plain.extend_from_slice(data);
        plain.push(inner_type);
        let ciphertext_len = plain.len() + 16;
        let header = [
            0x17u8,
            0x03,
            0x03,
            (ciphertext_len >> 8) as u8,
            ciphertext_len as u8,
        ];
        let nonce = self.nonce();
        self.seq = self.seq.wrapping_add(1);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header[..]),
                &mut plain,
            )
            .map_err(|_| invalid_data("reality: encrypt failed"))?;
        let mut out = Vec::with_capacity(5 + plain.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&plain);
        Ok(out)
    }

    fn open_record(&mut self, header: &[u8; 5], payload: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        if header[0] != 0x17 || payload.len() < 17 {
            return Err(invalid_data("reality: invalid record"));
        }
        let nonce = self.nonce();
        self.seq = self.seq.wrapping_add(1);
        let mut buf = payload.to_vec();
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header[..]),
                &mut buf,
            )
            .map_err(|_| invalid_data("reality: decrypt failed"))?;
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(invalid_data("reality: empty record"));
        }
        let inner_type = plain[end - 1];
        Ok((inner_type, plain[..end - 1].to_vec()))
    }
}

fn push_extension(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn push_u24(out: &mut Vec<u8>, value: usize) {
    out.push((value >> 16) as u8);
    out.push((value >> 8) as u8);
    out.push(value as u8);
}

fn build_client_hello(
    server_name: &str,
    key_share: &[u8; 32],
    random: &[u8; 32],
) -> (Vec<u8>, usize) {
    let mut body = Vec::with_capacity(512);
    body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
    body.extend_from_slice(random);
    body.push(32);
    let session_offset = body.len();
    body.extend_from_slice(&[0u8; 32]);
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[0x01, 0x00]);

    let mut extensions = Vec::new();
    {
        let name = server_name.as_bytes();
        let mut sni = Vec::with_capacity(5 + name.len());
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        push_extension(&mut extensions, 0x0000, &sni);
    }
    push_extension(&mut extensions, 0x002b, &[0x02, 0x03, 0x04]);
    push_extension(&mut extensions, 0x000a, &[0x00, 0x02, 0x00, 0x1d]);
    {
        let algs: [u16; 6] = [0x0807, 0x0403, 0x0804, 0x0401, 0x0503, 0x0603];
        let mut list = Vec::with_capacity(2 + algs.len() * 2);
        list.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for alg in algs {
            list.extend_from_slice(&alg.to_be_bytes());
        }
        push_extension(&mut extensions, 0x000d, &list);
    }
    {
        let mut share = Vec::with_capacity(36);
        share.extend_from_slice(&36u16.to_be_bytes());
        share.extend_from_slice(&0x001du16.to_be_bytes());
        share.extend_from_slice(&32u16.to_be_bytes());
        share.extend_from_slice(key_share);
        push_extension(&mut extensions, 0x0033, &share);
    }
    {
        let protocols = ["h2", "http/1.1"];
        let mut list = Vec::new();
        for proto in protocols {
            list.push(proto.len() as u8);
            list.extend_from_slice(proto.as_bytes());
        }
        let mut alpn = Vec::with_capacity(2 + list.len());
        alpn.extend_from_slice(&(list.len() as u16).to_be_bytes());
        alpn.extend_from_slice(&list);
        push_extension(&mut extensions, 0x0010, &alpn);
    }
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut message = Vec::with_capacity(4 + body.len());
    message.push(1);
    push_u24(&mut message, body.len());
    message.extend_from_slice(&body);
    (message, 4 + session_offset)
}

struct ParsedServerHello {
    suite: Suite,
    key_share: [u8; 32],
}

fn parse_server_hello(message: &[u8]) -> io::Result<ParsedServerHello> {
    let bad = || invalid_data("reality: invalid ServerHello");
    if message.len() < 4 || message[0] != 2 {
        return Err(bad());
    }
    let body = &message[4..];
    if body.len() < 2 + 32 + 1 {
        return Err(bad());
    }
    if u16::from_be_bytes([body[0], body[1]]) != TLS_VERSION_1_2 {
        return Err(bad());
    }
    let mut pos = 34;
    let sid_len = body[pos] as usize;
    pos += 1;
    if body.len() < pos + sid_len + 3 {
        return Err(bad());
    }
    pos += sid_len;
    let suite_id = u16::from_be_bytes([body[pos], body[pos + 1]]);
    let suite = Suite::from_id(suite_id).ok_or_else(bad)?;
    pos += 2;
    if body[pos] != 0 {
        return Err(bad());
    }
    pos += 1;
    if body.len() < pos + 2 {
        return Err(bad());
    }
    let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if body.len() != pos + ext_len {
        return Err(bad());
    }
    let mut selected_version = None;
    let mut key_share = None;
    let end = pos + ext_len;
    while pos < end {
        if end - pos < 4 {
            return Err(bad());
        }
        let kind = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if end - pos < len {
            return Err(bad());
        }
        let data = &body[pos..pos + len];
        pos += len;
        match kind {
            0x002b => {
                if data.len() != 2 {
                    return Err(bad());
                }
                selected_version = Some(u16::from_be_bytes([data[0], data[1]]));
            }
            0x0033 => {
                if data.len() != 36
                    || u16::from_be_bytes([data[0], data[1]]) != 0x001d
                    || u16::from_be_bytes([data[2], data[3]]) != 32
                {
                    return Err(bad());
                }
                key_share = Some(data[4..36].try_into().unwrap());
            }
            _ => {}
        }
    }
    if selected_version != Some(TLS_VERSION_1_3) {
        return Err(bad());
    }
    let key_share: [u8; 32] = key_share.ok_or_else(bad)?;
    Ok(ParsedServerHello { suite, key_share })
}

fn take_handshake_message(buffer: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    if buffer.len() < 4 {
        return Ok(None);
    }
    let len = ((buffer[1] as usize) << 16) | ((buffer[2] as usize) << 8) | buffer[3] as usize;
    if len > MAX_HANDSHAKE_LEN {
        return Err(invalid_data("reality: handshake message too large"));
    }
    if buffer.len() < 4 + len {
        return Ok(None);
    }
    let message = buffer[..4 + len].to_vec();
    buffer.drain(..4 + len);
    Ok(Some(message))
}

fn der_tlv(input: &[u8]) -> io::Result<(u8, &[u8], &[u8])> {
    let bad = || invalid_data("reality: invalid certificate");
    if input.len() < 2 {
        return Err(bad());
    }
    let tag = input[0];
    let first = input[1];
    let (len, header) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(bad());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | b as usize;
        }
        (len, 2 + count)
    };
    if input.len() < header + len {
        return Err(bad());
    }
    Ok((tag, &input[header..header + len], &input[header + len..]))
}

const ED25519_OID: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];

/// Parse the temporary Ed25519 certificate, returning its 32-byte public key
/// and the 64-byte field that REALITY replaces with an HMAC-SHA512 tag.
fn parse_certificate(der: &[u8]) -> io::Result<([u8; 32], [u8; 64])> {
    let bad = || invalid_data("reality: invalid certificate");
    let (tag, cert, rest) = der_tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(bad());
    }
    let (tag, tbs, rest) = der_tlv(cert)?;
    if tag != 0x30 {
        return Err(bad());
    }
    let (tag, _sig_alg, rest) = der_tlv(rest)?;
    if tag != 0x30 {
        return Err(bad());
    }
    let (tag, sig_bits, rest) = der_tlv(rest)?;
    if tag != 0x03 || !rest.is_empty() || sig_bits.len() != 65 || sig_bits[0] != 0 {
        return Err(bad());
    }
    let signature: [u8; 64] = sig_bits[1..].try_into().unwrap();

    let mut fields = Vec::new();
    let mut cursor = tbs;
    while !cursor.is_empty() {
        let (tag, body, next) = der_tlv(cursor)?;
        fields.push((tag, body));
        cursor = next;
    }
    let start = usize::from(fields.first().is_some_and(|(t, _)| *t == 0xa0));
    let (tag, spki_body) = fields.get(start + 5).ok_or_else(bad)?;
    if *tag != 0x30 {
        return Err(bad());
    }
    let (alg_tag, alg_body, rest) = der_tlv(spki_body)?;
    if alg_tag != 0x30 || alg_body != ED25519_OID {
        return Err(bad());
    }
    let (bits_tag, bits_body, rest) = der_tlv(rest)?;
    if bits_tag != 0x03 || !rest.is_empty() || bits_body.len() != 33 || bits_body[0] != 0 {
        return Err(bad());
    }
    let public_key: [u8; 32] = bits_body[1..].try_into().unwrap();
    Ok((public_key, signature))
}

fn parse_certificate_message(body: &[u8]) -> io::Result<([u8; 32], [u8; 64])> {
    let bad = || invalid_data("reality: invalid Certificate");
    // client context length (u8) + context
    if body.is_empty() {
        return Err(bad());
    }
    let ctx_len = body[0] as usize;
    let mut pos = 1 + ctx_len;
    if body.len() < pos + 3 {
        return Err(bad());
    }
    let list_len =
        ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | body[pos + 2] as usize;
    pos += 3;
    if body.len() < pos + list_len || list_len < 3 {
        return Err(bad());
    }
    let cert_len =
        ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | body[pos + 2] as usize;
    pos += 3;
    if list_len < 3 + cert_len || body.len() < pos + cert_len {
        return Err(bad());
    }
    parse_certificate(&body[pos..pos + cert_len])
}

fn parse_certificate_verify(body: &[u8]) -> io::Result<(u16, &[u8])> {
    if body.len() < 4 {
        return Err(invalid_data("reality: invalid CertificateVerify"));
    }
    let scheme = u16::from_be_bytes([body[0], body[1]]);
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if body.len() != 4 + sig_len {
        return Err(invalid_data("reality: invalid CertificateVerify"));
    }
    Ok((scheme, &body[4..]))
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

async fn read_raw_record(tcp: &mut TcpStream) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut header = [0u8; 5];
    tcp.read_exact(&mut header).await?;
    if header[0] == 0x15 {
        return Ok((header, Vec::new()));
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_RECORD_LEN {
        return Err(invalid_data("reality: record too large"));
    }
    let mut payload = vec![0u8; len];
    tcp.read_exact(&mut payload).await?;
    Ok((header, payload))
}

/// Perform the REALITY TLS 1.3 client handshake over `tcp`.
pub(crate) async fn connect(
    mut tcp: TcpStream,
    server_name: &str,
    config: &RealityConfig,
) -> io::Result<RealityStream> {
    let rng = SystemRandom::new();
    let mut random = [0u8; 32];
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    random[..4].copy_from_slice(&timestamp.to_be_bytes());
    rng.fill(&mut random[4..])
        .map_err(|_| io::Error::other("reality: rng failed"))?;
    let mut secret = [0u8; 32];
    rng.fill(&mut secret)
        .map_err(|_| io::Error::other("reality: rng failed"))?;

    let client_public = x25519::public_key(&secret);
    let reality_shared = x25519::diffie_hellman(&secret, &config.public_key);
    let prk = hkdf_extract(&SHA256, &random[..20], &reality_shared);
    let auth_key = hkdf_expand(&SHA256, &prk, b"REALITY", 32);

    let (mut client_hello, session_offset) =
        build_client_hello(server_name, &client_public, &random);
    let aad = client_hello.clone();
    let mut auth_plain = Vec::with_capacity(16);
    auth_plain.extend_from_slice(&[1, 8, 24, 0]);
    auth_plain.extend_from_slice(&timestamp.to_be_bytes());
    auth_plain.extend_from_slice(&config.short_id);
    let auth_key_ring =
        UnboundKey::new(&AES_256_GCM, &auth_key).map_err(|_| invalid_data("reality: bad key"))?;
    let auth_cipher = LessSafeKey::new(auth_key_ring);
    let nonce: [u8; 12] = random[20..32].try_into().unwrap();
    let mut session = auth_plain;
    auth_cipher
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad[..]),
            &mut session,
        )
        .map_err(|_| invalid_data("reality: session encryption failed"))?;
    if session.len() != 32 {
        return Err(invalid_data("reality: session encryption failed"));
    }
    client_hello[session_offset..session_offset + 32].copy_from_slice(&session);

    let mut record = Vec::with_capacity(5 + client_hello.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(client_hello.len() as u16).to_be_bytes());
    record.extend_from_slice(&client_hello);
    tcp.write_all(&record).await?;
    tcp.flush().await?;

    let mut hs_buf = Vec::new();
    let server_hello = loop {
        let (header, payload) = read_raw_record(&mut tcp).await?;
        match header[0] {
            0x14 => continue,
            0x16 => {
                hs_buf.extend_from_slice(&payload);
                if let Some(message) = take_handshake_message(&mut hs_buf)? {
                    if message[0] != 2 {
                        return Err(invalid_data("reality: expected ServerHello"));
                    }
                    break message;
                }
            }
            0x15 => return Err(invalid_data("reality: server alert")),
            _ => return Err(invalid_data("reality: unexpected record")),
        }
    };
    if !hs_buf.is_empty() {
        return Err(invalid_data("reality: unexpected trailing handshake data"));
    }
    let parsed = parse_server_hello(&server_hello)?;
    let suite = parsed.suite;
    let hash = suite.hash_alg();
    let hash_len = suite.hash_len();

    let ecdhe = x25519::diffie_hellman(&secret, &parsed.key_share);
    if ecdhe.iter().all(|b| *b == 0) {
        return Err(invalid_data("reality: invalid key share"));
    }

    let mut transcript = Vec::new();
    transcript.extend_from_slice(&client_hello);
    transcript.extend_from_slice(&server_hello);

    let zeros = vec![0u8; hash_len];
    let early_secret = hkdf_extract(hash, &zeros, &zeros);
    let derived_early = derive_secret(hash, &early_secret, b"derived", &[]);
    let handshake_secret = hkdf_extract(hash, &derived_early, &ecdhe);
    let client_hs_secret = derive_secret(hash, &handshake_secret, b"c hs traffic", &transcript);
    let server_hs_secret = derive_secret(hash, &handshake_secret, b"s hs traffic", &transcript);

    let mut server_hs_cipher = Cipher::new(suite, &server_hs_secret)?;
    let mut cert_pubkey: Option<[u8; 32]> = None;
    let mut stage = 0u8;
    let mut finished = false;
    while !finished {
        while let Some(message) = take_handshake_message(&mut hs_buf)? {
            let kind = message[0];
            match kind {
                8 => {
                    if stage != 0 {
                        return Err(invalid_data("reality: unexpected EncryptedExtensions"));
                    }
                    transcript.extend_from_slice(&message);
                    stage = 1;
                }
                11 => {
                    if stage != 1 {
                        return Err(invalid_data("reality: unexpected Certificate"));
                    }
                    let (pubkey, signature) = parse_certificate_message(&message[4..])?;
                    let hmac_key = hmac::Key::new(hmac::HMAC_SHA512, &auth_key);
                    let expected = hmac::sign(&hmac_key, &pubkey);
                    if !constant_time_eq(expected.as_ref(), &signature) {
                        return Err(invalid_data("reality: certificate authentication failed"));
                    }
                    cert_pubkey = Some(pubkey);
                    transcript.extend_from_slice(&message);
                    stage = 2;
                }
                15 => {
                    if stage != 2 {
                        return Err(invalid_data("reality: unexpected CertificateVerify"));
                    }
                    let pubkey =
                        cert_pubkey.ok_or_else(|| invalid_data("reality: missing certificate"))?;
                    let (scheme, sig) = parse_certificate_verify(&message[4..])?;
                    if scheme != 0x0807 {
                        return Err(invalid_data(
                            "reality: unsupported CertificateVerify scheme",
                        ));
                    }
                    let mut content = Vec::with_capacity(64 + 34 + 1 + hash_len);
                    content.extend_from_slice(&[0x20u8; 64]);
                    content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                    content.push(0);
                    let transcript_hash = digest::digest(hash, &transcript);
                    content.extend_from_slice(transcript_hash.as_ref());
                    UnparsedPublicKey::new(&signature::ED25519, pubkey)
                        .verify(&content, sig)
                        .map_err(|_| invalid_data("reality: invalid CertificateVerify"))?;
                    transcript.extend_from_slice(&message);
                    stage = 3;
                }
                20 => {
                    if stage != 3 {
                        return Err(invalid_data("reality: unexpected Finished"));
                    }
                    let transcript_hash = digest::digest(hash, &transcript);
                    let finished_key =
                        expand_label(hash, &server_hs_secret, b"finished", b"", hash_len);
                    let expected = hmac_sign_bytes(suite, &finished_key, transcript_hash.as_ref());
                    if !constant_time_eq(&message[4..], &expected) {
                        return Err(invalid_data("reality: invalid server Finished"));
                    }
                    transcript.extend_from_slice(&message);
                    finished = true;
                    break;
                }
                _ => return Err(invalid_data("reality: unexpected handshake message")),
            }
        }
        if finished {
            break;
        }
        let (header, payload) = read_raw_record(&mut tcp).await?;
        match header[0] {
            0x14 => continue,
            0x17 => {
                let (inner_type, content) = server_hs_cipher.open_record(&header, &payload)?;
                match inner_type {
                    22 => hs_buf.extend_from_slice(&content),
                    21 => return Err(invalid_data("reality: server alert")),
                    _ => return Err(invalid_data("reality: unexpected inner record")),
                }
            }
            0x15 => return Err(invalid_data("reality: server alert")),
            _ => return Err(invalid_data("reality: unexpected record")),
        }
    }

    let derived_hs = derive_secret(hash, &handshake_secret, b"derived", &[]);
    let master_secret = hkdf_extract(hash, &derived_hs, &zeros);
    let server_app_secret = derive_secret(hash, &master_secret, b"s ap traffic", &transcript);
    let client_app_secret = derive_secret(hash, &master_secret, b"c ap traffic", &transcript);

    let client_finished_key = expand_label(hash, &client_hs_secret, b"finished", b"", hash_len);
    let transcript_hash = digest::digest(hash, &transcript);
    let verify_data = hmac_sign_bytes(suite, &client_finished_key, transcript_hash.as_ref());
    let mut client_finished = Vec::with_capacity(4 + verify_data.len());
    client_finished.push(20);
    client_finished.extend_from_slice(&[0, 0, verify_data.len() as u8]);
    client_finished.extend_from_slice(&verify_data);

    let mut client_hs_cipher = Cipher::new(suite, &client_hs_secret)?;
    let finished_record = client_hs_cipher.seal_record(22, &client_finished)?;
    // Middlebox compatibility ChangeCipherSpec.
    tcp.write_all(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]).await?;
    tcp.write_all(&finished_record).await?;
    tcp.flush().await?;

    Ok(RealityStream {
        tcp,
        read_cipher: Cipher::new(suite, &server_app_secret)?,
        write_cipher: Cipher::new(suite, &client_app_secret)?,
        raw: Vec::new(),
        plain: Vec::new(),
        plain_pos: 0,
        pending_out: Vec::new(),
        out_pos: 0,
        eof: false,
        write_closed: false,
    })
}

/// TLS 1.3 application-data stream returned by [`connect`].
pub(crate) struct RealityStream {
    tcp: TcpStream,
    read_cipher: Cipher,
    write_cipher: Cipher,
    raw: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    pending_out: Vec<u8>,
    out_pos: usize,
    eof: bool,
    write_closed: bool,
}

impl RealityStream {
    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.pending_out.len() {
            match Pin::new(&mut self.tcp).poll_write(cx, &self.pending_out[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
            }
        }
        self.pending_out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for RealityStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let me = &mut *self;
        loop {
            if me.plain_pos < me.plain.len() {
                let n = dst.remaining().min(me.plain.len() - me.plain_pos);
                dst.put_slice(&me.plain[me.plain_pos..me.plain_pos + n]);
                me.plain_pos += n;
                if me.plain_pos == me.plain.len() {
                    me.plain.clear();
                    me.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if me.raw.len() >= 5 {
                let len = u16::from_be_bytes([me.raw[3], me.raw[4]]) as usize;
                if len > MAX_RECORD_LEN {
                    return Poll::Ready(Err(invalid_data("reality: record too large")));
                }
                if me.raw.len() >= 5 + len {
                    let header: [u8; 5] = me.raw[..5].try_into().unwrap();
                    let payload = me.raw[5..5 + len].to_vec();
                    me.raw.drain(..5 + len);
                    if header[0] == 0x14 {
                        continue;
                    }
                    match me.read_cipher.open_record(&header, &payload) {
                        Ok((23, data)) => {
                            me.plain = data;
                            me.plain_pos = 0;
                            continue;
                        }
                        Ok((22, _)) => continue,
                        Ok((21, _)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                "reality: peer alert",
                            )));
                        }
                        Ok(_) => continue,
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                }
            }
            if me.eof {
                if me.raw.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "reality: truncated record",
                )));
            }
            let mut tmp = [0u8; 16 * 1024];
            let mut buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut me.tcp).poll_read(cx, &mut buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = buf.filled();
                    if filled.is_empty() {
                        me.eof = true;
                    } else {
                        me.raw.extend_from_slice(filled);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for RealityStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.flush_pending(cx))?;
        let me = &mut *self;
        let n = data.len().min(16 * 1024);
        let record = me.write_cipher.seal_record(23, &data[..n])?;
        me.pending_out = record;
        me.out_pos = 0;
        if let Poll::Ready(Err(e)) = me.flush_pending(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.flush_pending(cx))?;
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.flush_pending(cx))?;
        let me = &mut *self;
        match Pin::new(&mut me.tcp).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                me.write_closed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(input: &str) -> [u8; 32] {
        let bytes = input.as_bytes();
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = (hex_value(bytes[2 * i]).unwrap() << 4) | hex_value(bytes[2 * i + 1]).unwrap();
        }
        out
    }

    #[test]
    fn x25519_rfc7748_vectors() {
        let alice_secret = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_public = x25519::public_key(&alice_secret);
        assert_eq!(
            alice_public,
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        let bob_secret = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_public = x25519::public_key(&bob_secret);
        assert_eq!(
            bob_public,
            hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        assert_eq!(
            x25519::diffie_hellman(&alice_secret, &bob_public),
            hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        );
        assert_eq!(
            x25519::diffie_hellman(&bob_secret, &alice_public),
            hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        );
        // RFC 7748 section 6.1 vector.
        let scalar = hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let point = hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            x25519::scalar_mult(scalar, point),
            hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        );
    }

    #[test]
    fn base64_and_hex_parsers() {
        let key = [7u8; 32];
        let standard = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
        let url_safe = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
        assert_eq!(parse_public_key(standard), Some(key));
        assert_eq!(parse_public_key(url_safe), Some(key));
        assert!(parse_public_key("short").is_none());
        assert!(parse_public_key(&"A".repeat(200)).is_none());
        assert_eq!(parse_short_id("").unwrap(), [0u8; 8]);
        assert_eq!(parse_short_id("0102").unwrap(), [1, 2, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            parse_short_id("0102030405060708").unwrap(),
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert!(parse_short_id("0").is_none());
        assert!(parse_short_id("010203040506070809").is_none());
        assert!(parse_short_id("zz").is_none());
    }
}
