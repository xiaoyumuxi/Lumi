mod relay;

use rill_sdk::{Hy2Api, ModuleDescriptor, ModuleEntry};
use rsteria2::{Config, ReconnectableClient};
use std::{
    net::TcpStream,
    panic::catch_unwind,
    ptr::NonNull,
    sync::Arc,
    thread::{self, JoinHandle},
};
use tokio::{runtime::Builder, sync::mpsc};

static API: Hy2Api = Hy2Api {
    abi: rill_sdk::ABI,
    create,
    open,
    destroy,
};

static ID: &[u8] = b"outbound.hy2";

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    abi: rill_sdk::ABI,
    kind: rill_sdk::KIND_SESSION,
    id_ptr: ID.as_ptr(),
    id_len: ID.len(),
    api: &API as *const Hy2Api as *const core::ffi::c_void,
};

const _: ModuleEntry = rill_module_v3;

#[unsafe(no_mangle)]
pub fn rill_module_v3() -> *const ModuleDescriptor {
    &DESCRIPTOR
}

#[derive(serde::Deserialize)]
struct Settings {
    buffer_kib: usize,
    buffer_max_kib: usize,
    server_addr: String,
    server_name: String,
    auth: String,
    ca_pem: String,
    tx_bps: u64,
    rx_bps: u64,
}

struct Node {
    queue: mpsc::Sender<Request>,
    worker: JoinHandle<()>,
}

struct Request {
    pipe: TcpStream,
    target: Option<String>,
}

fn start(settings: Settings) -> std::io::Result<Node> {
    rill_relay::configure(settings.buffer_kib, settings.buffer_max_kib)?;
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let (queue, mut requests) = mpsc::channel(128);
    let worker = thread::Builder::new()
        .name("rill-hy2".into())
        .spawn(move || {
            runtime.block_on(async move {
                let client = Arc::new(ReconnectableClient::new(Config {
                    server_addr: settings.server_addr,
                    server_name: settings.server_name,
                    auth: settings.auth,
                    ca_pem: settings.ca_pem,
                    tx_bps: settings.tx_bps,
                    rx_bps: settings.rx_bps,
                    fast_open: false,
                    ..Config::default()
                }));
                while let Some(request) = requests.recv().await {
                    if requests.is_closed() {
                        break;
                    }
                    tokio::spawn(relay::serve(client.clone(), request));
                }
            });
            // Dropping this node's runtime cancels all relays, including pending
            // handshakes and rsteria2's own tasks, before the thread returns.
        })?;
    Ok(Node { queue, worker })
}

unsafe fn create(ptr: *const u8, len: usize) -> usize {
    catch_unwind(|| {
        if ptr.is_null() || len > isize::MAX as usize {
            return 0;
        }
        // The SDK guarantees readable bytes only until this call returns.
        let json = unsafe { std::slice::from_raw_parts(ptr, len) };
        let Ok(settings) = serde_json::from_slice(json) else {
            return 0;
        };
        match start(settings) {
            Ok(node) => Box::into_raw(Box::new(node)) as usize,
            Err(_) => 0,
        }
    })
    .unwrap_or(0)
}

unsafe fn take_pipe(raw: i64) -> Option<TcpStream> {
    if raw < 0 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::fd::FromRawFd;
        Some(unsafe { TcpStream::from_raw_fd(raw.try_into().ok()?) })
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::FromRawSocket;
        Some(unsafe { TcpStream::from_raw_socket(raw.try_into().ok()?) })
    }
}

unsafe fn open(ctx: usize, raw: i64, ptr: *const u8, len: usize, kind: u8) -> i32 {
    catch_unwind(|| {
        // Adopt before validation so every rejection closes the transferred end.
        let Some(pipe) = (unsafe { take_pipe(raw) }) else {
            return -1;
        };
        let Some(node) = NonNull::new(ctx as *mut Node) else {
            return -1;
        };
        // SDK: destroy is called exactly once, after all opens return.
        let node = unsafe { node.as_ref() };
        let Ok(slot) = node.queue.try_reserve() else {
            return -1;
        };
        let target = match kind {
            1 if !ptr.is_null() && (1..=u16::MAX as usize).contains(&len) => {
                let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
                let Ok(addr) = std::str::from_utf8(bytes) else {
                    return -1;
                };
                Some(addr.to_owned())
            }
            2 if len == 0 => None,
            _ => return -1,
        };
        slot.send(Request { pipe, target });
        0
    })
    .unwrap_or(-1)
}

unsafe fn destroy(ctx: usize) {
    let _ = catch_unwind(|| {
        if ctx != 0 {
            let Node { queue, worker } = *unsafe { Box::from_raw(ctx as *mut Node) };
            drop(queue);
            let _ = worker.join();
        }
    });
}

#[cfg(test)]
mod tests;
