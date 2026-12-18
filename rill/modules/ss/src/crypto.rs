use crate::md5::evp_bytes_to_key;
use ring::{
    aead::{self, LessSafeKey, UnboundKey},
    hkdf::{self, HKDF_SHA1_FOR_LEGACY_USE_ONLY},
    rand::{SecureRandom, SystemRandom},
};

pub(crate) const TAG_LEN: usize = 16;
pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const CHUNK_MAX: usize = 0x3FFF;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cipher {
    Aes256Gcm,
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl Cipher {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "aes-256-gcm" => Some(Self::Aes256Gcm),
            "aes-128-gcm" => Some(Self::Aes128Gcm),
            "chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    pub(crate) fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub(crate) fn salt_len(self) -> usize {
        self.key_len()
    }

    fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes256Gcm => &aead::AES_256_GCM,
            Self::Aes128Gcm => &aead::AES_128_GCM,
            Self::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ConfigData {
    pub(crate) cipher: Cipher,
    pub(crate) master_key: Vec<u8>,
}

impl ConfigData {
    pub(crate) fn new(cipher: Cipher, password: &str) -> Self {
        Self {
            cipher,
            master_key: evp_bytes_to_key(password.as_bytes(), cipher.key_len()),
        }
    }
}

struct KeyLen(usize);
impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Shadowsocks per-session subkey: HKDF-SHA1(salt, master_key, "ss-subkey").
pub(crate) fn subkey(cipher: Cipher, master_key: &[u8], salt: &[u8]) -> Result<LessSafeKey, ()> {
    if master_key.len() != cipher.key_len() || salt.len() != cipher.salt_len() {
        return Err(());
    }
    let salt = hkdf::Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let prk = salt.extract(master_key);
    let okm = prk
        .expand(&[b"ss-subkey"], KeyLen(cipher.key_len()))
        .map_err(|_| ())?;
    let mut key = [0u8; 32];
    okm.fill(&mut key[..cipher.key_len()]).map_err(|_| ())?;
    let unbound = UnboundKey::new(cipher.algorithm(), &key[..cipher.key_len()])
        .map_err(|_| ())?;
    let key_guard = LessSafeKey::new(unbound);
    key.fill(0);
    Ok(key_guard)
}

pub(crate) fn random_bytes(buf: &mut [u8]) -> Result<(), ()> {
    SystemRandom::new().fill(buf).map_err(|_| ())
}

/// Little-endian 96-bit nonce counter. Rejects reuse after 2^96 operations.
pub(crate) fn increment_nonce(nonce: &mut [u8; NONCE_LEN]) -> Result<(), ()> {
    if *nonce == [0xFF; NONCE_LEN] {
        return Err(());
    }
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
    Ok(())
}

/// Encode an SDK address kind + address + port into a Shadowsocks ATYP header.
pub(crate) fn target_header(kind: u8, address: &[u8], port: u16) -> Result<Vec<u8>, ()> {
    if port == 0 {
        return Err(());
    }
    let mut out = Vec::with_capacity(address.len() + 4);
    match kind {
        rill_sdk::ADDR_IPV4 => {
            if address.len() != 4 {
                return Err(());
            }
            out.push(1);
            out.extend_from_slice(address);
        }
        rill_sdk::ADDR_DOMAIN => {
            if address.is_empty() || address.len() > 255 {
                return Err(());
            }
            out.push(3);
            out.push(address.len() as u8);
            out.extend_from_slice(address);
        }
        rill_sdk::ADDR_IPV6 => {
            if address.len() != 16 {
                return Err(());
            }
            out.push(4);
            out.extend_from_slice(address);
        }
        _ => return Err(()),
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Decode a Shadowsocks ATYP header into `(sdk_kind, address, port, rest)`.
pub(crate) fn parse_target_header(data: &[u8]) -> Result<(u8, Vec<u8>, u16, &[u8]), ()> {
    let (&atyp, rest) = data.split_first().ok_or(())?;
    let (kind, address, rest) = match atyp {
        1 => {
            let (ip, rest) = rest.split_first_chunk::<4>().ok_or(())?;
            (rill_sdk::ADDR_IPV4, ip.to_vec(), rest)
        }
        3 => {
            let (&len, after) = rest.split_first().ok_or(())?;
            if len == 0 {
                return Err(());
            }
            let (name, rest) = after.split_at_checked(len as usize).ok_or(())?;
            (rill_sdk::ADDR_DOMAIN, name.to_vec(), rest)
        }
        4 => {
            let (ip, rest) = rest.split_first_chunk::<16>().ok_or(())?;
            (rill_sdk::ADDR_IPV6, ip.to_vec(), rest)
        }
        _ => return Err(()),
    };
    let (port, rest) = rest.split_first_chunk::<2>().ok_or(())?;
    let port = u16::from_be_bytes(*port);
    if port == 0 {
        return Err(());
    }
    Ok((kind, address, port, rest))
}
