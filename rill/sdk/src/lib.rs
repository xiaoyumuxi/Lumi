//! Private, same-build Rust ABI. No allocator-owned objects cross this boundary.
//! The host retains the loaded image for the lifetime of all calls and instances.
#![no_std]

pub const ABI: u32 = 2;
/// Family, high/low IP bits, port, scope. Returns a transferred socket or -1.
pub type Connect = unsafe fn(u8, u64, u64, u16, u32) -> i64;
/// UUID (16 bytes), command, port, address kind, bytes/length, output/capacity.
/// All buffers are caller-owned for this call only. Returns written size or zero.
pub type VlessHeader = unsafe fn(*const u8, u8, u16, u8, *const u8, usize, *mut u8, usize) -> usize;
pub type VlessResponse = unsafe fn(u8, u8) -> i32;
pub type Hy2Entry = unsafe fn() -> *const Hy2Api;

/// All calls must return normally. A handle cannot outlive the image that created it.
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
