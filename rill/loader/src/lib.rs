use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::Path;

use libloading::Library;
use ring::{digest, signature};
use tempfile::TempDir;

#[cfg(test)]
mod tests;
#[cfg(windows)]
mod windows;

const MAX_LIBRARY: u64 = 64 * 1024 * 1024;
const TARGET: &str = env!("RILL_TARGET");
#[cfg(unix)]
use std::os::fd::OwnedFd as Handle;
#[cfg(windows)]
use std::os::windows::io::OwnedSocket as Handle;

use rill_sdk::{
    ABI, DirectApi, Hy2Api, KIND_DIRECT, KIND_SESSION, KIND_STREAM_PROTOCOL, KIND_VLESS_CODEC,
    ModuleDescriptor, ModuleEntry, StreamProtocolApi, VlessApi,
};
use std::sync::Mutex;

/// A module name is used in file names and manifest IDs, so accept only a
/// conservative lowercase identifier: 1..=32 bytes, first alphanumeric.
pub fn valid_module_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_'
        })
}

fn library_name(name: &str) -> String {
    use std::env::consts::{DLL_PREFIX, DLL_SUFFIX};
    format!("{DLL_PREFIX}{name}{DLL_SUFFIX}")
}

struct Resident {
    // Fields drop in declaration order: unload before removing the DLL.
    library: Library,
    _directory: TempDir,
}

struct Startup {
    frozen: bool,
    residents: Vec<Resident>,
}

static STARTUP: Mutex<Startup> = Mutex::new(Startup {
    frozen: false,
    residents: Vec::new(),
});

/// Wait for any in-flight load and permanently close this process's loader.
pub fn freeze() {
    STARTUP.lock().unwrap_or_else(|e| e.into_inner()).frozen = true;
}

extern "C" fn cleanup() {
    let mut startup = STARTUP.lock().unwrap_or_else(|e| e.into_inner());
    startup.frozen = true;
    let residents = std::mem::take(&mut startup.residents);
    drop(startup);
    drop(residents);
}

pub struct DirectModule {
    connect: rill_sdk::Connect,
    udp: rill_sdk::Connect,
}

impl DirectModule {
    /// Returns an owned nonblocking stream. Connection completion may still be pending.
    pub fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        tcp_stream(self.call(self.connect, addr)?)
    }

    /// Returns an owned, connected nonblocking datagram socket.
    pub fn udp(&self, addr: SocketAddr) -> io::Result<UdpSocket> {
        udp_socket(self.call(self.udp, addr)?)
    }

    fn call(&self, connect: rill_sdk::Connect, addr: SocketAddr) -> io::Result<Handle> {
        let (family, hi, lo, scope) = address_parts(addr);
        // SAFETY: the signed, build-matched v3 implementation supports concurrent
        // calls, and the process registry keeps its code mapped.
        let raw = unsafe { connect(family, hi, lo, addr.port(), scope) };
        // SAFETY: v3 transfers ownership on success, never a borrowed handle.
        unsafe { adopt(raw) }
    }
}

fn tcp_stream(handle: Handle) -> io::Result<TcpStream> {
    let stream = TcpStream::from(handle);
    stream.set_nonblocking(true)?;
    Ok(stream)
}

fn udp_socket(handle: Handle) -> io::Result<UdpSocket> {
    let socket = UdpSocket::from(handle);
    socket.set_nonblocking(true)?;
    socket.peer_addr()?;
    Ok(socket)
}

fn address_parts(addr: SocketAddr) -> (u8, u64, u64, u32) {
    match addr {
        SocketAddr::V4(v4) => (4, 0, u32::from(*v4.ip()) as u64, 0),
        SocketAddr::V6(v6) => {
            let bits = u128::from(*v6.ip());
            (6, (bits >> 64) as u64, bits as u64, v6.scope_id())
        }
    }
}

// SAFETY: any representable nonnegative handle must be an owned socket.
unsafe fn adopt(raw: i64) -> io::Result<Handle> {
    if raw < 0 {
        return Err(io::Error::other("direct connect failed"));
    }
    #[cfg(unix)]
    let handle = {
        use std::os::fd::FromRawFd;
        let fd = i32::try_from(raw).map_err(|_| invalid("invalid direct fd"))?;
        // SAFETY: v3 transfers sole ownership of a live descriptor on success.
        unsafe { Handle::from_raw_fd(fd) }
    };
    #[cfg(windows)]
    let handle = {
        use std::os::windows::io::{FromRawSocket, RawSocket};
        let socket = RawSocket::try_from(raw).map_err(|_| invalid("invalid direct socket"))?;
        if socket == RawSocket::MAX {
            return Err(invalid("invalid direct socket"));
        }
        // SAFETY: v3 transfers sole ownership of a live Winsock socket.
        unsafe { Handle::from_raw_socket(socket) }
    };
    Ok(handle)
}

pub fn load_direct(dir: &Path) -> io::Result<DirectModule> {
    with_module("direct", KIND_DIRECT, dir, |descriptor| {
        let api = api_table::<DirectApi>(descriptor.api)?;
        if api.abi != ABI {
            return Err(invalid("invalid Direct ABI"));
        }
        // SAFETY: both signatures are fixed by the authenticated Direct v3 ABI.
        Ok(DirectModule {
            connect: api.connect,
            udp: api.udp,
        })
    })
}

pub struct VlessModule {
    header: rill_sdk::VlessHeader,
    response: rill_sdk::VlessResponse,
}

impl VlessModule {
    pub fn header(
        &self,
        uuid: &[u8; 16],
        command: u8,
        port: u16,
        kind: u8,
        address: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut out = [0; 300];
        // SAFETY: all buffers are live for the call; v3 respects capacity and retains no pointers.
        let len = unsafe {
            (self.header)(
                uuid.as_ptr(),
                command,
                port,
                kind,
                address.as_ptr(),
                address.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        if len == 0 || len > out.len() {
            return Err(invalid("invalid VLESS header length"));
        }
        Ok(out[..len].to_vec())
    }

    pub fn response(&self, prefix: [u8; 2]) -> io::Result<usize> {
        // SAFETY: the resident v3 function accepts any two bytes.
        usize::try_from(unsafe { (self.response)(prefix[0], prefix[1]) })
            .map_err(|_| invalid("invalid VLESS response"))
    }
}

pub fn load_vless(dir: &Path) -> io::Result<VlessModule> {
    with_module("vless", KIND_VLESS_CODEC, dir, |descriptor| {
        let api = api_table::<VlessApi>(descriptor.api)?;
        if api.abi != ABI {
            return Err(invalid("invalid VLESS ABI"));
        }
        // SAFETY: both signatures are fixed by the authenticated VLESS v3 ABI.
        Ok(VlessModule {
            header: api.header,
            response: api.response,
        })
    })
}

pub struct Hy2Module {
    api: &'static Hy2Api,
}

impl Hy2Module {
    pub fn api(&self) -> &Hy2Api {
        self.api
    }
}

pub fn load_hy2(dir: &Path) -> io::Result<Hy2Module> {
    with_module("hy2", KIND_SESSION, dir, |descriptor| {
        let api = api_table::<Hy2Api>(descriptor.api)?;
        if api.abi != ABI {
            return Err(invalid("invalid Hy2 ABI"));
        }
        Ok(Hy2Module { api })
    })
}

#[derive(Clone, Copy)]
struct StreamFns {
    create_config: unsafe fn(*const u8, usize) -> usize,
    destroy_config: unsafe fn(usize),
    create_session: unsafe fn(usize, u8, *const u8, usize, u16) -> usize,
    destroy_session: unsafe fn(usize),
    seal: unsafe fn(usize, *const u8, usize, *mut u8, usize) -> isize,
    open: unsafe fn(usize, *const u8, usize, *mut usize, *mut u8, usize) -> isize,
    seal_udp: Option<rill_sdk::SealUdp>,
    open_udp: Option<rill_sdk::OpenUdp>,
}

/// Safe wrapper around a generic stream-protocol module (`KIND_STREAM_PROTOCOL`).
/// Handles are RAII and every buffer crosses the boundary only for one call.
#[derive(Clone, Copy)]
pub struct StreamProtocolModule {
    fns: StreamFns,
}

impl StreamProtocolModule {
    /// Validate and wrap a descriptor returned by a resident `rill_module_v3`.
    /// Used both by the dynamic loader and by statically linked modules.
    pub fn from_descriptor(name: &str, descriptor: &ModuleDescriptor) -> io::Result<Self> {
        if !valid_module_name(name) {
            return Err(invalid("invalid module name"));
        }
        if descriptor.abi != ABI {
            return Err(invalid("invalid stream protocol ABI"));
        }
        if descriptor.id_ptr.is_null() || descriptor.id_len == 0 || descriptor.id_len > 64 {
            return Err(invalid("invalid module ID"));
        }
        // SAFETY: the module guarantees id_ptr/id_len describe resident bytes.
        let id = unsafe { std::slice::from_raw_parts(descriptor.id_ptr, descriptor.id_len) };
        let expected = format!("outbound.{name}");
        if id != expected.as_bytes() {
            return Err(invalid("invalid module ID"));
        }
        if descriptor.kind != KIND_STREAM_PROTOCOL {
            return Err(invalid("invalid module kind"));
        }
        let api = api_table::<StreamProtocolApi>(descriptor.api)?;
        if api.abi != ABI {
            return Err(invalid("invalid stream protocol ABI"));
        }
        Ok(Self {
            fns: StreamFns {
                create_config: api.create_config,
                destroy_config: api.destroy_config,
                create_session: api.create_session,
                destroy_session: api.destroy_session,
                seal: api.seal,
                open: api.open,
                seal_udp: api.seal_udp,
                open_udp: api.open_udp,
            },
        })
    }

    /// Borrow UTF-8 JSON configuration for one module call. Zero fails closed.
    pub fn create_config(&self, config: &[u8]) -> io::Result<StreamProtocolConfig> {
        let ptr = if config.is_empty() {
            b"".as_ptr()
        } else {
            config.as_ptr()
        };
        // SAFETY: the buffer is live for the call and the module retains nothing.
        let handle = unsafe { (self.fns.create_config)(ptr, config.len()) };
        if handle == 0 {
            return Err(invalid("stream protocol config rejected"));
        }
        Ok(StreamProtocolConfig {
            handle,
            fns: self.fns,
        })
    }
}

pub struct StreamProtocolConfig {
    handle: usize,
    fns: StreamFns,
}

/// One decoded UDP datagram: source address and payload.
pub struct UdpPacket {
    pub kind: u8,
    pub address: Vec<u8>,
    pub port: u16,
    pub payload: Vec<u8>,
}

impl StreamProtocolConfig {
    /// Create one connection encryption state machine for a destination.
    /// Address kind follows the SDK encoding (1 IPv4, 2 domain, 3 IPv6).
    pub fn create_session(
        &self,
        kind: u8,
        address: &[u8],
        port: u16,
    ) -> io::Result<StreamProtocolSession> {
        if port == 0 || !matches!(kind, 1 | 2 | 3) {
            return Err(invalid("invalid stream protocol target"));
        }
        let ptr = if address.is_empty() {
            b"".as_ptr()
        } else {
            address.as_ptr()
        };
        // SAFETY: the address buffer is valid for the call; the module copies it.
        let handle =
            unsafe { (self.fns.create_session)(self.handle, kind, ptr, address.len(), port) };
        if handle == 0 {
            return Err(invalid("stream protocol session rejected"));
        }
        Ok(StreamProtocolSession {
            handle,
            fns: self.fns,
        })
    }

    pub fn seal_udp(
        &self,
        kind: u8,
        address: &[u8],
        port: u16,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        if port == 0 || !matches!(kind, 1 | 2 | 3) {
            return Err(invalid("invalid stream protocol target"));
        }
        let seal = self
            .fns
            .seal_udp
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "UDP not supported"))?;
        let addr_ptr = if address.is_empty() {
            b"".as_ptr()
        } else {
            address.as_ptr()
        };
        let in_ptr = if payload.is_empty() {
            b"".as_ptr()
        } else {
            payload.as_ptr()
        };
        let cap = payload.len().saturating_add(1024);
        let mut out = vec![0u8; cap];
        // SAFETY: all buffers are live for the call; out is caller-owned with cap bytes.
        let written = unsafe {
            seal(
                self.handle,
                kind,
                addr_ptr,
                address.len(),
                port,
                in_ptr,
                payload.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        if written < 0 {
            return Err(invalid("stream protocol UDP seal failed"));
        }
        let written = written as usize;
        if written > out.len() {
            return Err(invalid("invalid stream protocol UDP seal length"));
        }
        out.truncate(written);
        Ok(out)
    }

    pub fn open_udp(&self, packet: &[u8]) -> io::Result<UdpPacket> {
        let open = self
            .fns
            .open_udp
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "UDP not supported"))?;
        let in_ptr = if packet.is_empty() {
            b"".as_ptr()
        } else {
            packet.as_ptr()
        };
        let mut kind = 0u8;
        let mut addr = [0u8; 260];
        let mut addr_len = 0usize;
        let mut port = 0u16;
        let mut out = vec![0u8; packet.len().saturating_add(1)];
        // SAFETY: every pointer refers to a live buffer for the duration of the call.
        let written = unsafe {
            open(
                self.handle,
                in_ptr,
                packet.len(),
                &mut kind,
                addr.as_mut_ptr(),
                addr.len(),
                &mut addr_len,
                &mut port,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        if written < 0 {
            return Err(invalid("stream protocol UDP open failed"));
        }
        let written = written as usize;
        if written > out.len() || addr_len > addr.len() || port == 0 || !matches!(kind, 1 | 2 | 3)
        {
            return Err(invalid("invalid stream protocol UDP packet"));
        }
        out.truncate(written);
        Ok(UdpPacket {
            kind,
            address: addr[..addr_len].to_vec(),
            port,
            payload: out,
        })
    }
}

impl Drop for StreamProtocolConfig {
    fn drop(&mut self) {
        if self.handle != 0 {
            // SAFETY: destroy is called exactly once for a live handle.
            unsafe { (self.fns.destroy_config)(self.handle) };
            self.handle = 0;
        }
    }
}

pub struct StreamProtocolSession {
    handle: usize,
    fns: StreamFns,
}

impl StreamProtocolSession {
    /// Encode/encrypt plaintext into the caller-owned output buffer.
    pub fn seal_into(&mut self, input: &[u8], out: &mut [u8]) -> io::Result<usize> {
        let in_ptr = if input.is_empty() {
            b"".as_ptr()
        } else {
            input.as_ptr()
        };
        let out_ptr = out.as_mut_ptr();
        // SAFETY: input/output are live for the call and disjoint by Rust aliasing.
        let written = unsafe {
            (self.fns.seal)(self.handle, in_ptr, input.len(), out_ptr, out.len())
        };
        if written < 0 {
            return Err(invalid("stream protocol seal failed"));
        }
        let written = written as usize;
        if written > out.len() {
            return Err(invalid("invalid stream protocol seal length"));
        }
        Ok(written)
    }

    /// Convenience variant allocating enough room for protocol framing overhead.
    pub fn seal(&mut self, input: &[u8]) -> io::Result<Vec<u8>> {
        let cap = input.len().saturating_add(4096).max(64);
        let mut out = vec![0u8; cap];
        let written = self.seal_into(input, &mut out)?;
        out.truncate(written);
        Ok(out)
    }

    /// Decode/decrypt ciphertext into caller buffer. Returns `(consumed, written)`.
    /// `written == 0` means more ciphertext is required; a negative module result
    /// is reported as an `InvalidData` error.
    pub fn open_into(&mut self, input: &[u8], out: &mut [u8]) -> io::Result<(usize, usize)> {
        let in_ptr = if input.is_empty() {
            b"".as_ptr()
        } else {
            input.as_ptr()
        };
        let out_ptr = out.as_mut_ptr();
        let mut consumed = 0usize;
        // SAFETY: all buffers are live for the call; the module writes bounded outputs.
        let written = unsafe {
            (self.fns.open)(
                self.handle,
                in_ptr,
                input.len(),
                &mut consumed,
                out_ptr,
                out.len(),
            )
        };
        if written < 0 {
            return Err(invalid("stream protocol open failed"));
        }
        let written = written as usize;
        if written > out.len() || consumed > input.len() {
            return Err(invalid("invalid stream protocol open length"));
        }
        Ok((consumed, written))
    }

    /// Convenience variant allocating room for buffered protocol state plus input.
    pub fn open(&mut self, input: &[u8]) -> io::Result<(usize, Vec<u8>)> {
        let cap = input.len().saturating_add(64 * 1024).saturating_add(256);
        let mut out = vec![0u8; cap];
        let (consumed, written) = self.open_into(input, &mut out)?;
        out.truncate(written);
        Ok((consumed, out))
    }
}

impl Drop for StreamProtocolSession {
    fn drop(&mut self) {
        if self.handle != 0 {
            // SAFETY: destroy is called exactly once for a live handle.
            unsafe { (self.fns.destroy_session)(self.handle) };
            self.handle = 0;
        }
    }
}

pub fn load_stream_protocol(module: &str, dir: &Path) -> io::Result<StreamProtocolModule> {
    if !valid_module_name(module) {
        return Err(invalid("invalid module name"));
    }
    with_module(module, KIND_STREAM_PROTOCOL, dir, |descriptor| {
        StreamProtocolModule::from_descriptor(module, descriptor)
    })
}

fn during_startup<T>(f: impl FnOnce(&mut Startup) -> io::Result<T>) -> io::Result<T> {
    let mut startup = STARTUP
        .lock()
        .map_err(|_| io::Error::other("loader poisoned"))?;
    if startup.frozen {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "module loading frozen",
        ));
    }
    f(&mut startup)
}

fn with_module<T>(
    name: &str,
    kind: u32,
    dir: &Path,
    resolve: impl FnOnce(&ModuleDescriptor) -> io::Result<T>,
) -> io::Result<T> {
    if !valid_module_name(name) {
        return Err(invalid("invalid module name"));
    }
    during_startup(|startup| {
        let resident = open(name, dir)?;
        // Even a rejected entry point must not cause a runtime unload.
        startup.residents.push(resident);
        let library = &startup.residents.last().unwrap().library;
        // SAFETY: the symbol follows the fixed ModuleEntry signature in the
        // authenticated module build.
        let entry = unsafe { library.get::<ModuleEntry>(b"rill_module_v3\0") }
            .map_err(|_| invalid("missing module entry"))?;
        let entry = *entry;
        // SAFETY: the entry returns a pointer to a resident immutable descriptor
        // or null; it may not unwind across this boundary.
        let raw = unsafe { entry() };
        // SAFETY: null is rejected before dereferencing.
        let descriptor = unsafe { raw.as_ref() }.ok_or_else(|| invalid("null module descriptor"))?;
        if descriptor.abi != ABI {
            return Err(invalid("invalid module ABI"));
        }
        if descriptor.id_ptr.is_null() || descriptor.id_len == 0 || descriptor.id_len > 64 {
            return Err(invalid("invalid module ID"));
        }
        // SAFETY: the module guarantees id_ptr/id_len describe resident bytes.
        let id = unsafe { std::slice::from_raw_parts(descriptor.id_ptr, descriptor.id_len) };
        let expected = format!("outbound.{name}");
        if id != expected.as_bytes() {
            return Err(invalid("invalid module ID"));
        }
        if descriptor.kind != kind {
            return Err(invalid("invalid module kind"));
        }
        resolve(descriptor)
    })
}

/// Check alignment/null and borrow an immutable vtable stored in a resident image.
fn api_table<T>(ptr: *const core::ffi::c_void) -> io::Result<&'static T> {
    if ptr.is_null() || (ptr as usize) % core::mem::align_of::<T>() != 0 {
        return Err(invalid("invalid module API"));
    }
    // SAFETY: the authenticated module guarantees a valid immutable static table
    // in its resident image for the lifetime of the process.
    Ok(unsafe { &*(ptr as *const T) })
}

fn open(name: &str, dir: &Path) -> io::Result<Resident> {
    let key = configured_hex(option_env!("RILL_MODULE_PUBLIC_KEY"))?;
    let build = configured_hex(option_env!("RILL_BUILD_ID"))?;
    let mut public_key = [0; 32];
    for (i, byte) in public_key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&key[2 * i..2 * i + 2], 16)
            .map_err(|_| invalid("invalid module public key"))?;
    }
    let image = verified_image(name, dir, &public_key, build)?;
    let (directory, path) = stage(name, &image)?;
    // Register only once, even if the first OS load fails and is retried.
    static CLEANUP: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    // SAFETY: the callback and registry live in the host executable.
    if !CLEANUP.get_or_init(|| unsafe { libc::atexit(cleanup) == 0 }) {
        return Err(io::Error::other("cannot register module cleanup"));
    }
    // SAFETY: only authenticated bytes from this exact build are staged. The
    // official module contract includes safe initialization and teardown.
    #[cfg(unix)]
    let library = unsafe { Library::new(&path) }.map_err(io::Error::other)?;
    #[cfg(windows)]
    let library: Library = {
        use libloading::os::windows::{LOAD_LIBRARY_SEARCH_SYSTEM32, Library};
        unsafe { Library::load_with_flags(&path, LOAD_LIBRARY_SEARCH_SYSTEM32) }
            .map_err(io::Error::other)?
            .into()
    };
    Ok(Resident {
        library,
        _directory: directory,
    })
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn configured_hex(value: Option<&str>) -> io::Result<&str> {
    value
        .filter(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "missing or invalid module build configuration",
            )
        })
}

fn verified_image(name: &str, dir: &Path, key: &[u8; 32], build: &str) -> io::Result<Vec<u8>> {
    if !valid_module_name(name) {
        return Err(invalid("invalid module name"));
    }
    let metadata = dir.symlink_metadata()?;
    if !metadata.is_dir() || is_link(&metadata) {
        return Err(invalid("expected module directory"));
    }
    let manifest = read_file(&dir.join(format!("{name}.manifest")), 1024)?;
    let sig = read_file(&dir.join(format!("{name}.sig")), 64)?;
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(&manifest, &sig)
        .map_err(|_| invalid("invalid module signature"))?;
    let image = read_file(&dir.join(library_name(name)), MAX_LIBRARY)?;
    let hash = digest::digest(&digest::SHA256, &image);
    let mut expected = format!(
        "rill-module-v1\nid=outbound.{name}\nabi={ABI}\nbuild={build}\ntarget={TARGET}\nsha256="
    );
    for byte in hash.as_ref() {
        use std::fmt::Write;
        write!(expected, "{byte:02x}").unwrap();
    }
    expected.push('\n');
    if manifest != expected.as_bytes() {
        return Err(invalid("module manifest or digest mismatch"));
    }
    Ok(image)
}

fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        metadata.is_symlink()
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
}

fn read_file(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let check = |meta: fs::Metadata| {
        if !meta.is_file() || is_link(&meta) || meta.len() == 0 || meta.len() > limit {
            return Err(invalid("invalid module file type or size"));
        }
        Ok(())
    };
    check(path.symlink_metadata()?)?;
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    check(file.metadata()?)?;
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.is_empty() || data.len() as u64 > limit {
        return Err(invalid("invalid module file size"));
    }
    Ok(data)
}

fn stage(name: &str, image: &[u8]) -> io::Result<(TempDir, std::path::PathBuf)> {
    if !valid_module_name(name) {
        return Err(invalid("invalid module name"));
    }
    let mut builder = tempfile::Builder::new();
    let prefix = format!("rill-{name}-");
    builder.prefix(&prefix).rand_bytes(16);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let directory = builder.tempdir_in(std::env::temp_dir().canonicalize()?)?;
    #[cfg(unix)]
    let path = directory.path().join(library_name(name));
    #[cfg(windows)]
    let path = windows::private_child(directory.path())?.join(library_name(name));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.write_all(image)?;
    drop(file);
    Ok((directory, path))
}
