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

#[derive(Clone, Copy)]
enum Kind {
    Direct,
    Vless,
    Hy2,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Vless => "vless",
            Self::Hy2 => "hy2",
        }
    }

    fn library(self) -> String {
        use std::env::consts::{DLL_PREFIX, DLL_SUFFIX};
        format!("{DLL_PREFIX}{}{DLL_SUFFIX}", self.name())
    }
}

const MAX_LIBRARY: u64 = 64 * 1024 * 1024;
const TARGET: &str = env!("RILL_TARGET");
#[cfg(unix)]
use std::os::fd::OwnedFd as Handle;
#[cfg(windows)]
use std::os::windows::io::OwnedSocket as Handle;

use rill_sdk::{Connect, Hy2Api, Hy2Entry, VlessHeader, VlessResponse};
use std::sync::Mutex;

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
    connect: Connect,
    udp: Connect,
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

    fn call(&self, connect: Connect, addr: SocketAddr) -> io::Result<Handle> {
        let (family, hi, lo, scope) = address_parts(addr);
        // SAFETY: the signed, build-matched v2 implementation supports concurrent
        // calls, and the process registry keeps its code mapped.
        let raw = unsafe { connect(family, hi, lo, addr.port(), scope) };
        // SAFETY: v2 transfers ownership on success, never a borrowed handle.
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
        // SAFETY: v2 transfers sole ownership of a live descriptor on success.
        unsafe { Handle::from_raw_fd(fd) }
    };
    #[cfg(windows)]
    let handle = {
        use std::os::windows::io::{FromRawSocket, RawSocket};
        let socket = RawSocket::try_from(raw).map_err(|_| invalid("invalid direct socket"))?;
        if socket == RawSocket::MAX {
            return Err(invalid("invalid direct socket"));
        }
        // SAFETY: v2 transfers sole ownership of a live Winsock socket.
        unsafe { Handle::from_raw_socket(socket) }
    };
    Ok(handle)
}

pub fn load_direct(dir: &Path) -> io::Result<DirectModule> {
    load(Kind::Direct, dir, |library| {
        // SAFETY: both signatures are fixed by the authenticated Direct v2 ABI.
        unsafe {
            Ok(DirectModule {
                connect: *library
                    .get::<Connect>(b"rill_direct_connect_v2\0")
                    .map_err(io::Error::other)?,
                udp: *library
                    .get::<Connect>(b"rill_direct_udp_v2\0")
                    .map_err(io::Error::other)?,
            })
        }
    })
}

pub struct VlessModule {
    header: VlessHeader,
    response: VlessResponse,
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
        // SAFETY: all buffers are live for the call; v2 respects capacity and retains no pointers.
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
        // SAFETY: the resident v2 function accepts any two bytes.
        usize::try_from(unsafe { (self.response)(prefix[0], prefix[1]) })
            .map_err(|_| invalid("invalid VLESS response"))
    }
}

pub fn load_vless(dir: &Path) -> io::Result<VlessModule> {
    load(Kind::Vless, dir, |library| {
        // SAFETY: both signatures are fixed by the authenticated VLESS v2 ABI.
        unsafe {
            Ok(VlessModule {
                header: *library
                    .get::<VlessHeader>(b"rill_vless_header_v2\0")
                    .map_err(io::Error::other)?,
                response: *library
                    .get::<VlessResponse>(b"rill_vless_response_v2\0")
                    .map_err(io::Error::other)?,
            })
        }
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
    load(Kind::Hy2, dir, |library| {
        // SAFETY: the authenticated entry returns null or an immutable table
        // in the resident image, valid until process teardown.
        let entry =
            unsafe { library.get::<Hy2Entry>(b"rill_hy2_v2\0") }.map_err(io::Error::other)?;
        hy2_module(unsafe { entry().as_ref() })
    })
}

fn hy2_module(api: Option<&'static Hy2Api>) -> io::Result<Hy2Module> {
    let api = api.ok_or_else(|| invalid("null Hy2 API"))?;
    if api.abi != 2 {
        return Err(invalid("invalid Hy2 ABI"));
    }
    Ok(Hy2Module { api })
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

fn load<T>(
    kind: Kind,
    dir: &Path,
    resolve: impl FnOnce(&Library) -> io::Result<T>,
) -> io::Result<T> {
    during_startup(|startup| {
        let resident = open(kind, dir)?;
        // Even a rejected entry point must not cause a runtime unload.
        startup.residents.push(resident);
        resolve(&startup.residents.last().unwrap().library)
    })
}

fn open(kind: Kind, dir: &Path) -> io::Result<Resident> {
    let key = configured_hex(option_env!("RILL_MODULE_PUBLIC_KEY"))?;
    let build = configured_hex(option_env!("RILL_BUILD_ID"))?;
    let mut public_key = [0; 32];
    for (i, byte) in public_key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&key[2 * i..2 * i + 2], 16)
            .map_err(|_| invalid("invalid module public key"))?;
    }
    let image = verified_image(kind, dir, &public_key, build)?;
    let (directory, path) = stage(kind, &image)?;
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

fn verified_image(kind: Kind, dir: &Path, key: &[u8; 32], build: &str) -> io::Result<Vec<u8>> {
    let metadata = dir.symlink_metadata()?;
    if !metadata.is_dir() || is_link(&metadata) {
        return Err(invalid("expected module directory"));
    }
    let name = kind.name();
    let manifest = read_file(&dir.join(format!("{name}.manifest")), 1024)?;
    let sig = read_file(&dir.join(format!("{name}.sig")), 64)?;
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(&manifest, &sig)
        .map_err(|_| invalid("invalid module signature"))?;
    let image = read_file(&dir.join(kind.library()), MAX_LIBRARY)?;
    let hash = digest::digest(&digest::SHA256, &image);
    let mut expected = format!(
        "rill-module-v1\nid=outbound.{name}\nabi=2\nbuild={build}\ntarget={TARGET}\nsha256="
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

fn stage(kind: Kind, image: &[u8]) -> io::Result<(TempDir, std::path::PathBuf)> {
    let mut builder = tempfile::Builder::new();
    let prefix = format!("rill-{}-", kind.name());
    builder.prefix(&prefix).rand_bytes(16);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let directory = builder.tempdir_in(std::env::temp_dir().canonicalize()?)?;
    #[cfg(unix)]
    let path = directory.path().join(kind.library());
    #[cfg(windows)]
    let path = windows::private_child(directory.path())?.join(kind.library());
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.write_all(image)?;
    drop(file);
    Ok((directory, path))
}
