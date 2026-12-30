//! The daemon prepares TUN before spawning Rill. Wait for *its child*, not
//! merely someone listening on the two requested loopback ports.
use lumi_tun_helper::{StartParams, probe_socks5};
use std::{
    io,
    net::Ipv4Addr,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    time::Duration,
};
use tokio::time::{sleep, timeout};
use windows_sys::Win32::{
    Foundation::*,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::AF_INET,
    System::{Diagnostics::ToolHelp::*, Threading::*},
};

pub struct Process(OwnedHandle, u32);
impl Process {
    pub fn open(pid: u32) -> io::Result<Self> {
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(OwnedHandle::from_raw_handle(handle), pid))
        }
    }
    pub fn check_ports(&self, p: &StartParams) -> io::Result<()> {
        crate::transaction::check_upstream(
            self.1,
            listener(true, p.mixed_port)?,
            listener(false, p.dns_port)?,
        )
    }
    pub fn alive(&self) -> bool {
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }
}

fn is_worker(pid: u32, owner: u32) -> io::Result<bool> {
    unsafe {
        let handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let snapshot = OwnedHandle::from_raw_handle(handle);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut more = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
        while more != 0 {
            if entry.th32ProcessID == pid {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|c| *c == 0)
                    .unwrap_or(entry.szExeFile.len());
                return Ok(entry.th32ParentProcessID == owner
                    && String::from_utf16_lossy(&entry.szExeFile[..end])
                        .eq_ignore_ascii_case("rill.exe"));
            }
            more = Process32NextW(snapshot.as_raw_handle(), &mut entry);
        }
        Ok(false)
    }
}

fn listener(tcp: bool, port: u16) -> io::Result<Option<u32>> {
    // IPv4 OWNER_PID tables are a DWORD count followed by DWORD-only rows.
    // Bound allocation and validate the count before walking the returned data.
    let mut bytes = 0;
    let query = |ptr, size: *mut u32| unsafe {
        if tcp {
            GetExtendedTcpTable(
                ptr,
                size,
                0,
                AF_INET.into(),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        } else {
            GetExtendedUdpTable(ptr, size, 0, AF_INET.into(), UDP_TABLE_OWNER_PID, 0)
        }
    };
    if query(std::ptr::null_mut(), &mut bytes) != ERROR_INSUFFICIENT_BUFFER
        || !(4..=16 * 1024 * 1024).contains(&bytes)
    {
        return Err(io::Error::other("无法读取上游端口表"));
    }
    // The system table can grow between the size query and the read. Retry
    // only that race, never an ownership conflict or an unexpected error.
    let mut data = Vec::<u32>::new();
    for attempt in 0..3 {
        if !(4..=16 * 1024 * 1024).contains(&bytes) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        data.resize((bytes as usize).div_ceil(4), 0);
        let code = query(data.as_mut_ptr().cast(), &mut bytes);
        if code == ERROR_SUCCESS {
            break;
        }
        if code != ERROR_INSUFFICIENT_BUFFER || attempt == 2 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
    }
    let (width, offset) = if tcp {
        (size_of::<MIB_TCPROW_OWNER_PID>() / 4, 1)
    } else {
        (size_of::<MIB_UDPROW_OWNER_PID>() / 4, 0)
    };
    let rows = data[1..].chunks_exact(width);
    if data[0] as usize > rows.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut found = None;
    for row in rows.take(data[0] as usize) {
        let ip = Ipv4Addr::from(row[offset].to_ne_bytes());
        if (ip == Ipv4Addr::LOCALHOST || ip.is_unspecified())
            && u16::from_be(row[offset + 1] as u16) == port
        {
            let pid = row[width - 1];
            if found.replace(pid).is_some_and(|p| p != pid) {
                return Err(io::Error::other("上游端口归属冲突"));
            }
        }
    }
    Ok(found)
}

pub async fn wait(owner: u32, p: &StartParams) -> io::Result<Process> {
    timeout(Duration::from_secs(8), async {
        loop {
            if let (Some(tcp), Some(udp)) =
                (listener(true, p.mixed_port)?, listener(false, p.dns_port)?)
            {
                let worker = Process::open(tcp)?;
                if tcp != udp || !is_worker(tcp, owner)? {
                    return Err(io::Error::other("上游不是当前 Lumi 的 Rill 子进程"));
                }
                probe(p).await?;
                worker.check_ports(p)?;
                return Ok(worker);
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| io::Error::other("等待 Rill SOCKS/DNS 超时"))?
}

pub async fn probe(p: &StartParams) -> io::Result<()> {
    timeout(Duration::from_secs(2), async {
        probe_socks5(p.mixed_port).await?;
        dns(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, p.dns_port).await
    })
    .await?
}

/// A per-session challenge: a configured adapter DNS address is not proof that
/// Windows actually selected it. Only the in-flight test name is answered here.
#[derive(Clone, Default)]
pub(crate) struct SystemDns(std::sync::Arc<std::sync::Mutex<Option<Challenge>>>);

struct Challenge {
    name: String,
    address: Ipv4Addr,
    seen: bool,
}

impl SystemDns {
    pub(crate) fn answer(&self, packet: &[u8]) -> Option<Vec<u8>> {
        use rill::dns::wire;
        // Avoid locking or parsing normal queries. The nonce is 32 hex digits.
        if packet.get(12) != Some(&32) {
            return None;
        }
        let mut state = self.0.lock().ok()?;
        let probe = state.as_mut()?;
        let query = wire::parse_query(packet).ok()?;
        if query.qname != probe.name || query.qclass != wire::CLASS_IN {
            return None;
        }
        if query.qtype == wire::TYPE_A {
            probe.seen = true;
            Some(wire::build_a_response(&query, probe.address, 0))
        } else {
            Some(wire::build_empty_noerror(&query))
        }
    }

    pub(crate) fn begin(&self, address: Ipv4Addr) -> io::Result<String> {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("无法生成 DNS 探测名"))?;
        let name = format!("{:032x}.test", u128::from_be_bytes(nonce));
        *self.0.lock().unwrap() = Some(Challenge {
            name: name.clone(),
            address,
            seen: false,
        });
        // Absolute name, no user suffix, profile data or real target domain.
        Ok(name + ".")
    }

    pub(crate) fn finish(&self, mut answers: impl Iterator<Item = std::net::SocketAddr>) -> bool {
        let Some(probe) = self.0.lock().unwrap().take() else {
            return false;
        };
        probe.seen
            && answers.next().is_some_and(|a| a.ip() == probe.address)
            && answers.all(|a| a.ip() == probe.address)
    }

    pub(crate) async fn verify(&self, address: Ipv4Addr) -> io::Result<()> {
        // Let the Windows DNS client observe the interface change. Never bind
        // to a server or reuse a name (even a negative result can be cached).
        for delay in [150, 400, 800] {
            sleep(Duration::from_millis(delay)).await;
            let name = self.begin(address)?;
            let result = timeout(
                Duration::from_secs(2),
                tokio::net::lookup_host((name.as_str(), 0)),
            )
            .await;
            if let Ok(Ok(answers)) = result {
                if self.finish(answers) {
                    return Ok(());
                }
            } else {
                self.0.lock().unwrap().take();
            }
        }
        Err(io::Error::other(
            "Windows 默认 DNS 未通过 Lumi 验证。请检查其他 TUN、VPN 或系统 DNS 策略，关闭冲突的 TUN 后重试。",
        ))
    }
}

pub async fn dns(local: Ipv4Addr, ip: Ipv4Addr, port: u16) -> io::Result<()> {
    // Non-IN class: Rill answers REFUSED locally, without DNS or Internet I/O.
    let query =
        b"\x31\x65\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04lumi\x07invalid\x00\x00\x01\x00\x03";
    let socket = tokio::net::UdpSocket::bind((local, 0)).await?;
    socket.connect((ip, port)).await?;
    socket.send(query).await?;
    let mut answer = [0u8; 512];
    let n = timeout(Duration::from_secs(2), socket.recv(&mut answer)).await??;
    let expected = rill::dns::wire::build_rcode(
        &rill::dns::wire::parse_query(query)?,
        rill::dns::RCODE_REFUSED,
    );
    if answer[..n] != expected {
        return Err(io::Error::other("Rill DNS 探测响应无效"));
    }
    Ok(())
}
