//! Dynamic ABI from the vendor's signed Wintun 0.14.1 release. No search by
//! basename, automatic download, preexisting adapter, or driver removal.
use crate::plane::PacketIo;
use ring::digest::{SHA256, digest};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    ptr,
    sync::Arc,
    time::Duration,
};
use windows_sys::{
    Win32::{
        Foundation::*,
        NetworkManagement::Ndis::NET_LUID_LH,
        Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_SHARE_READ},
        System::LibraryLoader::*,
    },
    core::{GUID, w},
};

const DIR: &str = r"C:\Program Files\LumiTun";
const DLL: &str = r"C:\Program Files\LumiTun\wintun.dll";
use lumi_tun_helper::WINTUN_AMD64_SHA256 as PIN;

struct Module(HMODULE);
impl Drop for Module {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}

pub struct Driver {
    _module: Module,
    create: unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> HANDLE,
    close: unsafe extern "system" fn(HANDLE),
    luid: unsafe extern "system" fn(HANDLE, *mut NET_LUID_LH),
    start: unsafe extern "system" fn(HANDLE, u32) -> HANDLE,
    end: unsafe extern "system" fn(HANDLE),
    receive: unsafe extern "system" fn(HANDLE, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(HANDLE, *const u8),
    allocate: unsafe extern "system" fn(HANDLE, u32) -> *mut u8,
    send: unsafe extern "system" fn(HANDLE, *const u8),
}

impl Driver {
    pub fn load() -> io::Result<Self> {
        let exe = Path::new(DIR).join("lumi-tun-helper.exe");
        if !cfg!(target_arch = "x86_64") || std::env::current_exe()? != exe {
            return Err(io::Error::other(
                "仅支持受保护的 Program Files\\LumiTun x64 安装",
            ));
        }
        for path in [
            Path::new(r"C:\Program Files"),
            Path::new(DIR),
            &exe,
            Path::new(DLL),
        ] {
            if fs::symlink_metadata(path)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::other("拒绝从重解析点加载服务或驱动"));
            }
        }
        // Keep writes and deletion denied from verification through LoadLibrary.
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(DLL)?;
        let mut bytes = Vec::new();
        (&mut file).take(4 * 1024 * 1024).read_to_end(&mut bytes)?;
        let hash: String = digest(&SHA256, &bytes)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if hash != PIN || file.metadata()?.len() != bytes.len() as u64 {
            return Err(io::Error::other("Wintun 0.14.1 amd64 SHA-256 不匹配"));
        }
        let path = super::wide(DLL);
        // SAFETY: only resolve exact vendor exports after pinning the image.
        // Module ownership outlives every function pointer and session.
        unsafe {
            if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) == 0 {
                return Err(io::Error::last_os_error());
            }
            let handle =
                LoadLibraryExW(path.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let module = Module(handle);
            macro_rules! get {
                ($name:literal) => {{
                    let f = GetProcAddress(handle, concat!("Wintun", $name, "\0").as_ptr())
                        .ok_or_else(io::Error::last_os_error)?;
                    #[allow(clippy::missing_transmute_annotations)]
                    std::mem::transmute(f)
                }};
            }
            Ok(Self {
                _module: module,
                create: get!("CreateAdapter"),
                close: get!("CloseAdapter"),
                luid: get!("GetAdapterLUID"),
                start: get!("StartSession"),
                end: get!("EndSession"),
                receive: get!("ReceivePacket"),
                release: get!("ReleaseReceivePacket"),
                allocate: get!("AllocateSendPacket"),
                send: get!("SendPacket"),
            })
        }
    }

    pub fn open(self: &Arc<Self>) -> io::Result<(Arc<Session>, NET_LUID_LH)> {
        // Never open an adapter by its human-readable name. A fresh GUID means
        // that all changed settings belong to this session alone.
        unsafe {
            let adapter = (self.create)(w!("LumiTun"), w!("Lumi"), ptr::null());
            if adapter.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut luid = NET_LUID_LH::default();
            (self.luid)(adapter, &mut luid);
            let ring = (self.start)(adapter, 4 * 1024 * 1024);
            if ring.is_null() {
                let e = io::Error::last_os_error();
                (self.close)(adapter);
                return Err(e);
            }
            Ok((
                Arc::new(Session {
                    driver: self.clone(),
                    adapter,
                    ring,
                }),
                luid,
            ))
        }
    }
}

pub struct Session {
    driver: Arc<Driver>,
    adapter: HANDLE,
    ring: HANDLE,
}
// SAFETY: Wintun explicitly permits concurrent ring operations. Only the last
// reference can end the session, remove the adapter and unload the DLL.
unsafe impl Send for Session {}
unsafe impl Sync for Session {}
unsafe impl Send for Driver {}
unsafe impl Sync for Driver {}
impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            (self.driver.end)(self.ring);
            (self.driver.close)(self.adapter);
        }
    }
}

impl Session {
    fn try_receive(&self) -> io::Result<Option<Vec<u8>>> {
        // Copy and release exactly once, with no await while holding ring memory.
        unsafe {
            let mut len = 0;
            let packet = (self.driver.receive)(self.ring, &mut len);
            if packet.is_null() {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                    return Ok(None);
                }
                return Err(e);
            }
            let data = std::slice::from_raw_parts(packet, len as usize).to_vec();
            (self.driver.release)(self.ring, packet);
            Ok(Some(data))
        }
    }
}

impl PacketIo for Arc<Session> {
    async fn receive(&self, _: &mut [u8]) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(ip) = self.try_receive()? {
                tokio::task::consume_budget().await;
                return Ok(Some(ip));
            }
            // Bounded, cancellable idle wait: never block the SCM/control loop.
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() || packet.len() > 65535 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // SAFETY: allocate exactly the IP length; send consumes the allocation.
        unsafe {
            let ptr = (self.driver.allocate)(self.ring, packet.len() as u32);
            if ptr.is_null() {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) {
                    return Ok(());
                }
                return Err(e);
            }
            ptr::copy_nonoverlapping(packet.as_ptr(), ptr, packet.len());
            (self.driver.send)(self.ring, ptr);
        }
        Ok(())
    }
}
