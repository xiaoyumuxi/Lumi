//! Private, same-build Rust ABI. No allocator-owned objects cross this boundary.
//! The host retains the loaded image for the lifetime of all calls and instances.
#![no_std]

pub const ABI: u32 = 3;

/// Built-in Direct module: socket creation only.
pub const KIND_DIRECT: u32 = 1;
/// VLESS codec module: request header and response validation.
pub const KIND_VLESS_CODEC: u32 = 2;
/// Session-oriented module owning its own runtime (e.g. HY2).
pub const KIND_SESSION: u32 = 3;
/// Generic caller-owned byte-stream protocol state machine (e.g. SS AEAD).
pub const KIND_STREAM_PROTOCOL: u32 = 4;

/// Family, high/low IP bits, port, scope. Returns a transferred socket or -1.
pub type Connect = unsafe fn(u8, u64, u64, u16, u32) -> i64;
/// UUID (16 bytes), command, port, address kind, bytes/length, output/capacity.
/// All buffers are caller-owned for this call only. Returns written size or zero.
pub type VlessHeader = unsafe fn(*const u8, u8, u16, u8, *const u8, usize, *mut u8, usize) -> usize;
pub type VlessResponse = unsafe fn(u8, u8) -> i32;

/// Uniform ABI v3 entry descriptor returned by `rill_module_v3`.
#[repr(C)]
pub struct ModuleDescriptor {
    pub abi: u32,
    pub kind: u32,
    pub id_ptr: *const u8,
    pub id_len: usize,
    pub api: *const core::ffi::c_void,
}

// The descriptor is immutable static data published by a resident module image.
unsafe impl Sync for ModuleDescriptor {}

pub type ModuleEntry = unsafe fn() -> *const ModuleDescriptor;

/// Direct vtable.
#[repr(C)]
pub struct DirectApi {
    pub abi: u32,
    pub connect: Connect,
    pub udp: Connect,
}

/// VLESS codec vtable.
#[repr(C)]
pub struct VlessApi {
    pub abi: u32,
    pub header: VlessHeader,
    pub response: VlessResponse,
}

/// Session module vtable. A handle cannot outlive the image that created it.
#[repr(C)]
pub struct Hy2Api {
    pub abi: u32,
    /// Borrow UTF-8 configuration for this call. Zero denotes failure.
    pub create: unsafe fn(*const u8, usize) -> usize,
    /// Transfer one connected socket even on error. Borrow target until return.
    /// kind 1: TCP; 2: UDP. Zero means enqueued, not yet connected.
    pub open: unsafe fn(usize, i64, *const u8, usize, u8) -> i32,
    /// Exactly once, after all opens have returned. Stops and joins the worker.
    pub destroy: unsafe fn(usize),
}

/// Address kinds shared by stream protocol sessions. Same encoding as VLESS:
/// 1 = IPv4 (4 bytes), 2 = domain (1..=255 bytes), 3 = IPv6 (16 bytes).
pub const ADDR_IPV4: u8 = 1;
pub const ADDR_DOMAIN: u8 = 2;
pub const ADDR_IPV6: u8 = 3;

/// Encrypt/encode one UDP datagram for a destination. Returns written bytes on
/// success, negative on error or insufficient capacity.
pub type SealUdp = unsafe fn(
    cfg: usize,
    addr_kind: u8,
    addr_ptr: *const u8,
    addr_len: usize,
    port: u16,
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize;

/// Decrypt/decode one UDP datagram. Writes the source address and payload into
/// caller-owned buffers. Returns payload length (>= 0), negative on error.
pub type OpenUdp = unsafe fn(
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
) -> isize;

/// Generic byte-stream protocol state machine. Every buffer is caller-owned for
/// the duration of the call; no heap object or future crosses this boundary.
#[repr(C)]
pub struct StreamProtocolApi {
    pub abi: u32,
    /// Borrow UTF-8 JSON configuration for this call. Returns an opaque config
    /// handle, or 0 on failure.
    pub create_config: unsafe fn(cfg_ptr: *const u8, cfg_len: usize) -> usize,
    pub destroy_config: unsafe fn(cfg: usize),
    /// Create one connection encryption state machine for a destination.
    /// Returns an opaque session handle, or 0 on failure.
    pub create_session: unsafe fn(
        cfg: usize,
        addr_kind: u8,
        addr_ptr: *const u8,
        addr_len: usize,
        port: u16,
    ) -> usize,
    pub destroy_session: unsafe fn(session: usize),
    /// Encode/encrypt plaintext into the caller buffer. The first call emits
    /// any handshake prologue (salt), the encoded destination header and data.
    /// Returns written bytes (>= 0), negative on error/capacity.
    pub seal: unsafe fn(
        session: usize,
        in_ptr: *const u8,
        in_len: usize,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> isize,
    /// Decode/decrypt ciphertext into the caller buffer. Writes the number of
    /// input bytes consumed to `consumed_out`. Returns plaintext bytes (> 0),
    /// 0 when more ciphertext is required, or negative on authentication or
    /// protocol failure.
    pub open: unsafe fn(
        session: usize,
        in_ptr: *const u8,
        in_len: usize,
        consumed_out: *mut usize,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> isize,
    pub seal_udp: Option<SealUdp>,
    pub open_udp: Option<OpenUdp>,
}
