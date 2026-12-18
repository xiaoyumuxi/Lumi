//! Shadowsocks AEAD stream-protocol module (ABI v3, kind `KIND_STREAM_PROTOCOL`).
//! Supports `aes-256-gcm`, `aes-128-gcm` and `chacha20-poly1305` over TCP and UDP.
mod crypto;
mod md5;
#[cfg(test)]
mod tests;

use crypto::{CHUNK_MAX, ConfigData, Cipher, NONCE_LEN, TAG_LEN};
use ring::aead::{Aad, LessSafeKey, Nonce};
use rill_sdk::{ModuleDescriptor, ModuleEntry, StreamProtocolApi};
use std::{panic::catch_unwind, slice};

struct Config {
    data: ConfigData,
}

enum RxStage {
    Salt {
        buf: Vec<u8>,
    },
    Length {
        buf: [u8; 18],
        have: usize,
    },
    Payload {
        len: usize,
        buf: Vec<u8>,
        have: usize,
    },
}

struct Session {
    cipher: Cipher,
    master_key: Vec<u8>,
    target_header: Vec<u8>,
    tx_key: LessSafeKey,
    tx_nonce: [u8; NONCE_LEN],
    tx_salt: Vec<u8>,
    tx_started: bool,
    tx_failed: bool,
    rx_key: Option<LessSafeKey>,
    rx_nonce: [u8; NONCE_LEN],
    rx_stage: RxStage,
    rx_poisoned: bool,
}

impl Session {
    fn tx_total(&self, in_len: usize) -> Option<usize> {
        let overlay = if self.tx_started {
            in_len
        } else {
            self.target_header.len().checked_add(in_len)?
        };
        let chunks = overlay.div_ceil(CHUNK_MAX);
        let mut total = if self.tx_started {
            0
        } else {
            self.tx_salt.len()
        };
        total = total.checked_add(overlay)?;
        total = total.checked_add(chunks.checked_mul(2 + TAG_LEN + TAG_LEN)?)?;
        Some(total)
    }

    /// Seal one or more plaintext chunks. The first call prefixes the salt and
    /// the encrypted destination header; later chunks are bounded by 0x3FFF.
    fn seal_data(&mut self, input: &[u8], out: &mut [u8]) -> Result<usize, ()> {
        if self.tx_started && input.is_empty() {
            return Ok(0);
        }
        let salt_len = self.tx_salt.len();
        let mut pos = 0usize;
        if !self.tx_started {
            if out.len() < salt_len {
                return Err(());
            }
            out[..salt_len].copy_from_slice(&self.tx_salt);
            pos = salt_len;
        }
        let mut nonce = self.tx_nonce;
        let mut header: &[u8] = if self.tx_started {
            &[]
        } else {
            &self.target_header
        };
        let mut data = input;
        while !header.is_empty() || !data.is_empty() {
            let chunk_len = CHUNK_MAX.min(header.len() + data.len());
            let len_plain = u16::try_from(chunk_len).map_err(|_| ())?.to_be_bytes();
            let mut len_plain = [len_plain[0], len_plain[1]];
            let len_tag = self
                .tx_key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::empty(),
                    &mut len_plain,
                )
                .map_err(|_| ())?;
            out[pos..pos + 2].copy_from_slice(&len_plain);
            out[pos + 2..pos + 2 + TAG_LEN].copy_from_slice(len_tag.as_ref());
            pos += 2 + TAG_LEN;
            crypto::increment_nonce(&mut nonce)?;

            let take_header = chunk_len.min(header.len());
            out[pos..pos + take_header].copy_from_slice(&header[..take_header]);
            let take_data = chunk_len - take_header;
            out[pos + take_header..pos + chunk_len].copy_from_slice(&data[..take_data]);
            let payload_start = pos;
            let tag = self
                .tx_key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::empty(),
                    &mut out[payload_start..payload_start + chunk_len],
                )
                .map_err(|_| ())?;
            out[pos + chunk_len..pos + chunk_len + TAG_LEN].copy_from_slice(tag.as_ref());
            pos += chunk_len + TAG_LEN;
            crypto::increment_nonce(&mut nonce)?;

            header = &header[take_header..];
            data = &data[take_data..];
        }
        self.tx_nonce = nonce;
        self.tx_started = true;
        Ok(pos)
    }

    fn rx_open(
        &mut self,
        input: &[u8],
        out: &mut [u8],
        consumed: &mut usize,
    ) -> Result<usize, ()> {
        if self.rx_poisoned {
            return Err(());
        }
        let mut cursor = 0usize;
        let mut out_pos = 0usize;
        let mut stage = std::mem::replace(&mut self.rx_stage, RxStage::Salt { buf: Vec::new() });
        let result = self.rx_open_inner(input, out, &mut cursor, &mut out_pos, &mut stage);
        *consumed = cursor;
        match result {
            Ok(()) => {
                self.rx_stage = stage;
                Ok(out_pos)
            }
            Err(()) => {
                self.rx_poisoned = true;
                Err(())
            }
        }
    }

    fn rx_open_inner(
        &mut self,
        input: &[u8],
        out: &mut [u8],
        cursor: &mut usize,
        out_pos: &mut usize,
        stage: &mut RxStage,
    ) -> Result<(), ()> {
        loop {
            if *cursor >= input.len() {
                return Ok(());
            }
            match stage {
                RxStage::Salt { buf } => {
                    let salt_len = self.cipher.salt_len();
                    let take = (salt_len - buf.len()).min(input.len() - *cursor);
                    buf.extend_from_slice(&input[*cursor..*cursor + take]);
                    *cursor += take;
                    if buf.len() == salt_len {
                        let salt = std::mem::take(buf);
                        let key = crypto::subkey(self.cipher, &self.master_key, &salt)?;
                        self.rx_key = Some(key);
                        self.rx_nonce = [0u8; NONCE_LEN];
                        *stage = RxStage::Length {
                            buf: [0u8; 18],
                            have: 0,
                        };
                    }
                }
                RxStage::Length { buf, have } => {
                    let take = (18 - *have).min(input.len() - *cursor);
                    buf[*have..*have + take].copy_from_slice(&input[*cursor..*cursor + take]);
                    *have += take;
                    *cursor += take;
                    if *have == 18 {
                        let len = {
                            let key = self.rx_key.as_ref().ok_or(())?;
                            let nonce = Nonce::assume_unique_for_key(self.rx_nonce);
                            let plaintext = key
                                .open_in_place(nonce, Aad::empty(), &mut buf[..])
                                .map_err(|_| ())?;
                            if plaintext.len() != 2 {
                                return Err(());
                            }
                            u16::from_be_bytes([plaintext[0], plaintext[1]]) as usize
                        };
                        crypto::increment_nonce(&mut self.rx_nonce)?;
                        if len == 0 || len > CHUNK_MAX {
                            return Err(());
                        }
                        *stage = RxStage::Payload {
                            len,
                            buf: vec![0u8; len + TAG_LEN],
                            have: 0,
                        };
                    }
                }
                RxStage::Payload { len, buf, have } => {
                    let total = *len + TAG_LEN;
                    let take = (total - *have).min(input.len() - *cursor);
                    buf[*have..*have + take].copy_from_slice(&input[*cursor..*cursor + take]);
                    *have += take;
                    *cursor += take;
                    if *have == total {
                        if out.len() - *out_pos < *len {
                            return Err(());
                        }
                        let plaintext_len = *len;
                        {
                            let key = self.rx_key.as_ref().ok_or(())?;
                            let nonce = Nonce::assume_unique_for_key(self.rx_nonce);
                            let plaintext = key
                                .open_in_place(nonce, Aad::empty(), &mut buf[..])
                                .map_err(|_| ())?;
                            if plaintext.len() != plaintext_len {
                                return Err(());
                            }
                            out[*out_pos..*out_pos + plaintext_len].copy_from_slice(plaintext);
                        }
                        *out_pos += plaintext_len;
                        crypto::increment_nonce(&mut self.rx_nonce)?;
                        *stage = RxStage::Length {
                            buf: [0u8; 18],
                            have: 0,
                        };
                    }
                }
            }
        }
    }
}

fn parse_config(json: &[u8]) -> Result<Config, ()> {
    let value: serde_json::Value = serde_json::from_slice(json).map_err(|_| ())?;
    let object = value.as_object().ok_or(())?;
    if object.len() != 2
        || !object.contains_key("cipher")
        || !object.contains_key("password")
    {
        return Err(());
    }
    let cipher_name = object.get("cipher").and_then(|v| v.as_str()).ok_or(())?;
    let cipher = Cipher::parse(cipher_name).ok_or(())?;
    let password = object
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or(())?;
    if password.is_empty() {
        return Err(());
    }
    Ok(Config {
        data: ConfigData::new(cipher, password),
    })
}

unsafe fn create_config(ptr: *const u8, len: usize) -> usize {
    catch_unwind(|| {
        if len > 1024 * 1024 || (ptr.is_null() && len != 0) {
            return 0;
        }
        // SAFETY: the SDK guarantees readable bytes for this call only.
        let bytes = if len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(ptr, len) }
        };
        match parse_config(bytes) {
            Ok(config) => Box::into_raw(Box::new(config)) as usize,
            Err(()) => 0,
        }
    })
    .unwrap_or(0)
}

unsafe fn destroy_config(cfg: usize) {
    let _ = catch_unwind(|| {
        if cfg != 0 {
            // SAFETY: destroy is called exactly once for a live handle.
            drop(unsafe { Box::from_raw(cfg as *mut Config) });
        }
    });
}

unsafe fn create_session(
    cfg: usize,
    addr_kind: u8,
    addr_ptr: *const u8,
    addr_len: usize,
    port: u16,
) -> usize {
    catch_unwind(|| {
        if cfg == 0 || (addr_ptr.is_null() && addr_len != 0) || addr_len > 256 {
            return 0;
        }
        // SAFETY: the config handle is live until destroy_config.
        let config = unsafe { &*(cfg as *const Config) };
        let address = if addr_len == 0 {
            &[][..]
        } else {
            // SAFETY: the SDK guarantees readable bytes for this call only.
            unsafe { slice::from_raw_parts(addr_ptr, addr_len) }
        };
        let Ok(header) = crypto::target_header(addr_kind, address, port) else {
            return 0;
        };
        let cipher = config.data.cipher;
        let mut salt = vec![0u8; cipher.salt_len()];
        if crypto::random_bytes(&mut salt).is_err() {
            return 0;
        }
        let Ok(tx_key) = crypto::subkey(cipher, &config.data.master_key, &salt) else {
            return 0;
        };
        let session = Session {
            cipher,
            master_key: config.data.master_key.clone(),
            target_header: header,
            tx_key,
            tx_nonce: [0u8; NONCE_LEN],
            tx_salt: salt,
            tx_started: false,
            tx_failed: false,
            rx_key: None,
            rx_nonce: [0u8; NONCE_LEN],
            rx_stage: RxStage::Salt {
                buf: Vec::with_capacity(cipher.salt_len()),
            },
            rx_poisoned: false,
        };
        Box::into_raw(Box::new(session)) as usize
    })
    .unwrap_or(0)
}

unsafe fn destroy_session(session: usize) {
    let _ = catch_unwind(|| {
        if session != 0 {
            // SAFETY: destroy is called exactly once for a live handle.
            drop(unsafe { Box::from_raw(session as *mut Session) });
        }
    });
}

unsafe fn seal(
    session: usize,
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize {
    catch_unwind(|| {
        if session == 0
            || (in_ptr.is_null() && in_len != 0)
            || (out_ptr.is_null() && out_cap != 0)
            || in_len > (1 << 28)
        {
            return -1;
        }
        // SAFETY: buffers are live for this call and caller-owned.
        let input = if in_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(in_ptr, in_len) }
        };
        // SAFETY: the session handle is live until destroy_session.
        let state = unsafe { &mut *(session as *mut Session) };
        if state.tx_failed {
            return -1;
        }
        let Some(total) = state.tx_total(in_len) else {
            state.tx_failed = true;
            return -1;
        };
        if total > out_cap {
            return -2;
        }
        let out = if total == 0 {
            &mut [][..]
        } else {
            // SAFETY: the caller grants write access to out_cap bytes.
            unsafe { slice::from_raw_parts_mut(out_ptr, total) }
        };
        match state.seal_data(input, out) {
            Ok(written) => written as isize,
            Err(()) => {
                state.tx_failed = true;
                -3
            }
        }
    })
    .unwrap_or(-4)
}

unsafe fn open(
    session: usize,
    in_ptr: *const u8,
    in_len: usize,
    consumed_out: *mut usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize {
    catch_unwind(|| {
        if consumed_out.is_null() {
            return -1;
        }
        // SAFETY: consumed_out is a caller-owned pointer for this call.
        unsafe { *consumed_out = 0 };
        if session == 0
            || (in_ptr.is_null() && in_len != 0)
            || (out_ptr.is_null() && out_cap != 0)
        {
            return -1;
        }
        // SAFETY: buffers are live for this call and caller-owned.
        let input = if in_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(in_ptr, in_len) }
        };
        let out = if out_cap == 0 {
            &mut [][..]
        } else {
            // SAFETY: the caller grants write access to out_cap bytes.
            unsafe { slice::from_raw_parts_mut(out_ptr, out_cap) }
        };
        // SAFETY: the session handle is live until destroy_session.
        let state = unsafe { &mut *(session as *mut Session) };
        let mut consumed = 0usize;
        let result = state.rx_open(input, out, &mut consumed);
        // SAFETY: consumed_out is live for this call.
        unsafe { *consumed_out = consumed };
        match result {
            Ok(written) => written as isize,
            Err(()) => -3,
        }
    })
    .unwrap_or(-4)
}

unsafe fn seal_udp(
    cfg: usize,
    addr_kind: u8,
    addr_ptr: *const u8,
    addr_len: usize,
    port: u16,
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize {
    catch_unwind(|| {
        if cfg == 0
            || (addr_ptr.is_null() && addr_len != 0)
            || (in_ptr.is_null() && in_len != 0)
            || out_ptr.is_null()
            || addr_len > 256
            || in_len > 65535
        {
            return -1;
        }
        // SAFETY: the config handle is live until destroy_config.
        let config = unsafe { &*(cfg as *const Config) };
        // SAFETY: buffers are live for this call and caller-owned.
        let address = if addr_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(addr_ptr, addr_len) }
        };
        let payload = if in_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(in_ptr, in_len) }
        };
        let Ok(header) = crypto::target_header(addr_kind, address, port) else {
            return -1;
        };
        let cipher = config.data.cipher;
        let salt_len = cipher.salt_len();
        let plain_len = header.len() + payload.len();
        let Some(total) = salt_len.checked_add(plain_len).and_then(|n| n.checked_add(TAG_LEN))
        else {
            return -1;
        };
        if total > out_cap {
            return -2;
        }
        // SAFETY: the caller grants write access to out_cap bytes.
        let out = unsafe { slice::from_raw_parts_mut(out_ptr, total) };
        if crypto::random_bytes(&mut out[..salt_len]).is_err() {
            return -3;
        }
        let Ok(key) = crypto::subkey(cipher, &config.data.master_key, &out[..salt_len]) else {
            return -3;
        };
        out[salt_len..salt_len + header.len()].copy_from_slice(&header);
        out[salt_len + header.len()..salt_len + plain_len].copy_from_slice(payload);
        let tag = match key.seal_in_place_separate_tag(
            Nonce::assume_unique_for_key([0u8; NONCE_LEN]),
            Aad::empty(),
            &mut out[salt_len..salt_len + plain_len],
        ) {
            Ok(tag) => tag,
            Err(_) => return -3,
        };
        out[salt_len + plain_len..].copy_from_slice(tag.as_ref());
        total as isize
    })
    .unwrap_or(-4)
}

unsafe fn open_udp(
    cfg: usize,
    in_ptr: *const u8,
    in_len: usize,
    addr_kind_out: *mut u8,
    addr_out: *mut u8,
    addr_cap: usize,
    addr_len_out: *mut usize,
    port_out: *mut u16,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize {
    catch_unwind(|| {
        if cfg == 0
            || (in_ptr.is_null() && in_len != 0)
            || addr_kind_out.is_null()
            || addr_len_out.is_null()
            || port_out.is_null()
            || (addr_out.is_null() && addr_cap != 0)
            || (out_ptr.is_null() && out_cap != 0)
        {
            return -1;
        }
        // SAFETY: output pointers are caller-owned and valid for this call.
        unsafe {
            *addr_kind_out = 0;
            *addr_len_out = 0;
            *port_out = 0;
        }
        // SAFETY: the config handle is live until destroy_config.
        let config = unsafe { &*(cfg as *const Config) };
        // SAFETY: buffers are live for this call and caller-owned.
        let input = if in_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(in_ptr, in_len) }
        };
        let cipher = config.data.cipher;
        let salt_len = cipher.salt_len();
        if input.len() < salt_len + TAG_LEN + 1 {
            return -3;
        }
        let Ok(key) = crypto::subkey(cipher, &config.data.master_key, &input[..salt_len]) else {
            return -3;
        };
        let mut buffer = input[salt_len..].to_vec();
        let plaintext = match key.open_in_place(
            Nonce::assume_unique_for_key([0u8; NONCE_LEN]),
            Aad::empty(),
            &mut buffer,
        ) {
            Ok(plaintext) => plaintext,
            Err(_) => return -3,
        };
        let Ok((kind, address, port, payload)) = crypto::parse_target_header(plaintext) else {
            return -3;
        };
        if address.len() > addr_cap || payload.len() > out_cap {
            return -2;
        }
        // SAFETY: output buffers were validated with sufficient capacity.
        unsafe {
            *addr_kind_out = kind;
            *addr_len_out = address.len();
            *port_out = port;
            if !address.is_empty() {
                std::ptr::copy_nonoverlapping(address.as_ptr(), addr_out, address.len());
            }
            if !payload.is_empty() {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), out_ptr, payload.len());
            }
        }
        payload.len() as isize
    })
    .unwrap_or(-4)
}

static API: StreamProtocolApi = StreamProtocolApi {
    abi: rill_sdk::ABI,
    create_config,
    destroy_config,
    create_session,
    destroy_session,
    seal,
    open,
    seal_udp: Some(seal_udp),
    open_udp: Some(open_udp),
};

static ID: &[u8] = b"outbound.ss";

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    abi: rill_sdk::ABI,
    kind: rill_sdk::KIND_STREAM_PROTOCOL,
    id_ptr: ID.as_ptr(),
    id_len: ID.len(),
    api: &API as *const StreamProtocolApi as *const core::ffi::c_void,
};

const _: ModuleEntry = rill_module_v3;

#[unsafe(no_mangle)]
pub fn rill_module_v3() -> *const ModuleDescriptor {
    &DESCRIPTOR
}
