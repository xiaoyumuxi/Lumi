//! Windows SCM entry, SID-restricted local control and session supervision.
#[path = "windows_network.rs"]
mod network;
#[path = "windows_peers.rs"]
pub(crate) mod peers;
#[path = "wintun.rs"]
mod wintun;
#[path = "windows_worker.rs"]
pub(crate) mod worker;

use crate::{
    plane::{DataPlaneConfig, Plane},
    transaction::{Plan, Transaction},
};
use lumi_tun_helper::{HELPER_VERSION, StartParams, WINDOWS_PIPE, WINDOWS_SERVICE};
use serde_json::{Value, json};
use std::{
    ffi::c_void,
    io,
    os::windows::io::AsRawHandle,
    ptr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
    sync::oneshot,
    task::JoinHandle,
    time::{sleep, timeout},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    System::{Pipes::GetNamedPipeClientProcessId, Services::*},
};

static SID: OnceLock<String> = OnceLock::new();
static STOP: tokio::sync::Notify = tokio::sync::Notify::const_new();
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub fn dispatch(sid: &str) -> io::Result<()> {
    if !lumi_tun_helper::windows_user_sid(sid) {
        return Err(io::Error::other("需要授权桌面用户的本地或域账户 SID"));
    }
    SID.set(sid.to_owned())
        .map_err(|_| io::Error::other("服务已注册"))?;
    let mut name = wide(WINDOWS_SERVICE);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SCM owns the service thread; this call blocks until service_main returns.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => STOP.notify_one(),
        SERVICE_CONTROL_INTERROGATE => (),
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    }
    0
}
fn report(handle: SERVICE_STATUS_HANDLE, state: u32, error: u32) -> io::Result<()> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: error,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 15000 } else { 0 },
    };
    if unsafe { SetServiceStatus(handle, &status) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(wide(WINDOWS_SERVICE).as_ptr(), Some(control), ptr::null())
    };
    if handle.is_null() {
        return;
    }
    let result = std::panic::catch_unwind(|| -> io::Result<()> {
        report(handle, SERVICE_START_PENDING, 0)?;
        let driver = Arc::new(wintun::Driver::load()?);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(serve(handle, driver))
    });
    let code = match result {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => e
            .raw_os_error()
            .map(|c| c as u32)
            .unwrap_or(ERROR_INVALID_DATA),
        Err(_) => ERROR_EXCEPTION_IN_SERVICE,
    };
    let _ = report(handle, SERVICE_STOPPED, code);
}

fn pipe(first: bool) -> io::Result<NamedPipeServer> {
    let sid = SID.get().ok_or_else(|| io::Error::other("缺少用户 SID"))?;
    create_pipe(WINDOWS_PIPE, sid, first)
}

fn create_pipe(name: &str, sid: &str, first: bool) -> io::Result<NamedPipeServer> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SYNCHRONIZE,
    };
    // CreateFileW also checks FILE_READ_ATTRIBUTES when opening a named pipe.
    // Do not use GENERIC_WRITE: it includes FILE_CREATE_PIPE_INSTANCE.
    const ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    const _: () =
        assert!(ACCESS & windows_sys::Win32::Storage::FileSystem::FILE_CREATE_PIPE_INSTANCE == 0);
    let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;0x{ACCESS:08X};;;{sid})"));
    let mut descriptor = ptr::null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let result = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&raw mut attrs).cast());
        LocalFree(descriptor);
        result
    }
}

#[cfg(test)]
#[tokio::test]
async fn desktop_can_open_control_pipe_without_instance_rights() {
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::*;
    let name = format!(r"\\.\pipe\LumiTun-test-{}", std::process::id());
    // The server and client run under the same token in this test. Use the
    // token's owner SID to exercise the real DACL without needing SCM or UAC.
    let server = create_pipe(&name, "OW", true).unwrap();
    let _client = OpenOptions::new()
        .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(&name)
        .unwrap();
    server.connect().await.unwrap();
}

struct Job {
    owner: u32,
    peers: peers::Peers,
    tailnet: bool,
    active: Arc<AtomicBool>,
    admit: Option<oneshot::Sender<()>>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<io::Result<()>>,
}
impl Job {
    async fn stop(self) -> io::Result<()> {
        drop(self.admit);
        let _ = self.stop.send(());
        self.task.await?
    }
}

async fn supervise(
    driver: Arc<wintun::Driver>,
    owner: u32,
    params: StartParams,
    plan: Plan,
    plane: Plane,
    active: Arc<AtomicBool>,
    mut stop: oneshot::Receiver<()>,
) -> io::Result<()> {
    let client = worker::Process::open(owner)?;
    let worker = tokio::select! {
        biased;
        _=&mut stop=>return Ok(()),
        result=worker::wait(owner,&params)=>result?,
    };
    let alive = || client.alive() && worker.alive();
    if !alive() {
        return Err(io::Error::other("Lumi 或 Rill 已退出"));
    }
    lumi_tun_helper::windows_routes::preflight(&params.fake_ip_range)?;
    let (session, luid) = driver.open()?;
    let mut tx = Transaction::new(network::Adapter::snapshot(luid, plan)?);
    // Keep an adapter reference outside both futures until every inverse has
    // run. A plane exit (including clean EOF) is always a tunnel failure.
    let devices = peers::DeviceRoutes::new(luid, plane.peers.clone())?;
    let system_dns = plane.system_dns();
    let forwarding = plane.run(session.clone());
    tokio::pin!(forwarding);
    let outcome = tokio::select! {
        biased;
        _=&mut stop=>Ok(()),
        result=&mut forwarding=>result.and(Err(io::Error::other("Wintun 数据面已退出"))),
        result=async {
            let ready=if alive(){worker.check_ports(&params)}else{Err(io::Error::other("上游已退出"))};
            tx.activate(ready,async {
                network::check_path(luid,plan)?;
                worker::dns(plan.local,plan.dns,53).await?;
                if !alive(){return Err(io::Error::other("上游已退出"))}
                worker.check_ports(&params)
            }).await?;
            // The explicit DNS round trip above proves the data path, not that
            // applications use it. On failure the outer rollback also undoes DNS.
            system_dns.verify(plan.dns).await?;
            if !alive(){return Err(io::Error::other("Lumi 或 Rill 已退出"))}
            worker.check_ports(&params)?;
            tx.verify_dns()?;
            network::check_path(luid,plan)?;
            devices.sync()?;
            active.store(true,Ordering::Release);
            let mut timeouts = 0;
            loop {
                sleep(Duration::from_secs(2)).await;
                if !alive(){return Err(io::Error::other("Lumi 或 Rill 已退出"))}
                worker.check_ports(&params)?;
                tx.verify_dns()?;
                network::check_path(luid,plan)?;
                devices.sync()?;
                // Tolerate brief resume jitter, never an ownership or routing change.
                let result = async {
                    worker::probe(&params).await?;
                    worker::dns(plan.local,plan.dns,53).await
                }.await;
                match result {
                    Ok(()) => timeouts = 0,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut && timeouts < 2 => timeouts += 1,
                    Err(e) => return Err(e),
                }
            }
        }=>result,
    };
    active.store(false, Ordering::Release);
    drop(devices);
    match tx.rollback() {
        Ok(()) => outcome,
        Err(e) => Err(io::Error::other(format!("{outcome:?}; TUN 回滚失败: {e}"))),
    }
}

#[derive(Default)]
struct State {
    job: Option<Job>,
    error: Option<String>,
}
impl State {
    async fn stop(&mut self) -> io::Result<()> {
        if let Some(job) = self.job.take() {
            job.stop().await?;
        }
        Ok(())
    }
    async fn request(
        &mut self,
        owner: u32,
        request: Value,
        driver: &Arc<wintun::Driver>,
    ) -> Result<Value, String> {
        if self.job.as_ref().is_some_and(|j| j.task.is_finished()) {
            self.error = self.stop().await.err().map(|e| e.to_string());
        }
        if self.job.as_ref().is_some_and(|j| j.owner != owner) {
            return Err("TUN 已由另一个进程占用".into());
        }
        match request["op"].as_str() {
            Some("/peers") => {
                let job = self.job.as_ref().ok_or("TUN 未运行")?;
                if !job.tailnet {
                    return Err("当前会话未启用组网分流".into());
                }
                job.peers.request(&request["params"]["peers"])?;
                Ok(json!({"ok":true}))
            }
            Some("/health") => {
                let (managed, skipped) = self
                    .job
                    .as_ref()
                    .map(|j| j.peers.counts())
                    .unwrap_or_default();
                let active = self
                    .job
                    .as_ref()
                    .is_some_and(|j| j.active.load(Ordering::Acquire) && !j.task.is_finished());
                Ok(
                    json!({"ok":true,"service":WINDOWS_SERVICE,"version":HELPER_VERSION,"managedPeers":managed,"skippedPeers":skipped,"active":active,"pending":self.job.is_some()&&!active,"error":self.error}),
                )
            }
            Some("/prepare") => {
                if self.job.is_some() {
                    return Err("TUN 已启动或正在准备".into());
                }
                let p = StartParams::from_json(&request["params"].to_string())?;
                let plan = Plan::new(&p)?;
                // Return migration conflicts synchronously, before the core commits tunMode.
                lumi_tun_helper::windows_routes::preflight(&p.fake_ip_range)
                    .map_err(|e| e.to_string())?;
                let plane = Plane::for_fakeip(
                    DataPlaneConfig {
                        mixed_port: p.mixed_port,
                        dns_port: p.dns_port,
                        mtu: p.mtu,
                    },
                    plan,
                )
                .map_err(|e| e.to_string())?;
                let (stop, rx) = oneshot::channel();
                let active = Arc::new(AtomicBool::new(false));
                let (admit, accepted) = oneshot::channel();
                let peers = plane.peers.clone();
                let tailnet = p.tailnet;
                let work = supervise(driver.clone(), owner, p, plan, plane, active.clone(), rx);
                let task = tokio::spawn(async move {
                    if accepted.await.is_err() {
                        return Ok(());
                    }
                    work.await
                });
                self.job = Some(Job {
                    owner,
                    peers,
                    tailnet,
                    active,
                    admit: Some(admit),
                    stop,
                    task,
                });
                self.error = None;
                Ok(json!({"ok":true,"active":false,"pending":true}))
            }
            Some("/stop") => {
                self.stop().await.map_err(|e| e.to_string())?;
                if let Some(error) = self.error.take() {
                    return Err(error);
                }
                Ok(json!({"ok":true,"active":false,"pending":false}))
            }
            _ => Err("无效的控制请求".into()),
        }
    }
}

async fn serve(handle: SERVICE_STATUS_HANDLE, driver: Arc<wintun::Driver>) -> io::Result<()> {
    let mut listener = pipe(true)?;
    report(handle, SERVICE_RUNNING, 0)?;
    let mut state = State::default();
    let result = loop {
        tokio::select! {
            biased;
            _=STOP.notified()=>break Ok(()),
            connected=listener.connect()=>if let Err(e)=connected {break Err(e)},
        }
        // Create the next instance before releasing the current one.
        let mut stream = match pipe(false) {
            Ok(next) => std::mem::replace(&mut listener, next),
            Err(e) => break Err(e),
        };
        let mut pid = 0;
        if unsafe { GetNamedPipeClientProcessId(stream.as_raw_handle(), &mut pid) } == 0 || pid == 0
        {
            continue;
        }
        let Ok(Ok(request)) = timeout(
            Duration::from_secs(2),
            lumi_tun_helper::read_control_frame(&mut stream),
        )
        .await
        else {
            continue;
        };
        let prepare = request["op"] == "/prepare";
        let reply = state
            .request(pid, request, &driver)
            .await
            .unwrap_or_else(|error| json!({"ok":false,"error":error}));
        let sent = timeout(Duration::from_secs(2), async {
            lumi_tun_helper::write_control_frame(&mut stream, &reply).await?;
            stream.read_u8().await
        })
        .await;
        if prepare && reply["pending"] == true {
            if matches!(sent, Ok(Ok(1))) {
                if let Some(admit) = state.job.as_mut().and_then(|job| job.admit.take()) {
                    let _ = admit.send(());
                }
            } else {
                state.error = state.stop().await.err().map(|e| e.to_string());
            }
        }
    };
    let _ = report(handle, SERVICE_STOP_PENDING, 0);
    state.stop().await?;
    result
}
