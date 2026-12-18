use rill_sdk::{DirectApi, ModuleDescriptor, ModuleEntry};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
};

fn address(family: u8, hi: u64, lo: u64, port: u16, scope: u32) -> Option<SocketAddr> {
    match family {
        4 if hi == 0 && scope == 0 => Some((Ipv4Addr::from(u32::try_from(lo).ok()?), port).into()),
        6 => {
            let ip = Ipv6Addr::from((u128::from(hi) << 64) | u128::from(lo));
            Some(SocketAddrV6::new(ip, port, 0, scope).into())
        }
        _ => None,
    }
}

fn pending(error: &io::Error) -> bool {
    #[cfg(unix)]
    return error.raw_os_error() == Some(libc::EINPROGRESS);
    #[cfg(windows)]
    return error.kind() == io::ErrorKind::WouldBlock;
}

fn open_stream(addr: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    match socket.connect(&addr.into()) {
        Ok(()) => Ok(socket),
        Err(error) if pending(&error) => Ok(socket),
        Err(error) => Err(error),
    }
}

/// Rust ABI. A nonnegative result transfers ownership to the caller, who must
/// wait for writability and check SO_ERROR before using the stream.
fn direct_connect(family: u8, hi: u64, lo: u64, port: u16, scope: u32) -> i64 {
    let Some(addr) = address(family, hi, lo, port, scope) else {
        return -1;
    };
    let Ok(socket) = open_stream(addr) else {
        return -1;
    };
    transfer(socket)
}

/// Rust ABI. Success transfers a connected, nonblocking datagram socket.
fn direct_udp(family: u8, hi: u64, lo: u64, port: u16, scope: u32) -> i64 {
    let Some(addr) = address(family, hi, lo, port, scope) else {
        return -1;
    };
    let Ok(socket) = open_datagram(addr) else {
        return -1;
    };
    transfer(socket)
}

static API: DirectApi = DirectApi {
    abi: rill_sdk::ABI,
    connect: direct_connect,
    udp: direct_udp,
};

static ID: &[u8] = b"outbound.direct";

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    abi: rill_sdk::ABI,
    kind: rill_sdk::KIND_DIRECT,
    id_ptr: ID.as_ptr(),
    id_len: ID.len(),
    api: &API as *const DirectApi as *const core::ffi::c_void,
};

const _: ModuleEntry = rill_module_v3;

#[unsafe(no_mangle)]
pub fn rill_module_v3() -> *const ModuleDescriptor {
    &DESCRIPTOR
}

fn open_datagram(addr: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    let local = match addr {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    socket.bind(&local.into())?;
    socket.connect(&addr.into())?;
    Ok(socket)
}

fn transfer(socket: Socket) -> i64 {
    #[cfg(unix)]
    {
        use std::os::fd::IntoRawFd;
        i64::from(socket.into_raw_fd())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawSocket, IntoRawSocket};
        // Check before relinquishing ownership so an unrepresentable socket closes.
        if socket.as_raw_socket() as u64 > i64::MAX as u64 {
            return -1;
        }
        socket.into_raw_socket() as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn rejects_invalid_encodings() {
        for (family, hi, lo, scope) in
            [(5, 0, 0, 0), (4, 1, 0, 0), (4, 0, 1 << 32, 0), (4, 0, 0, 1)]
        {
            assert!(direct_connect(family, hi, lo, 80, scope) < 0);
            assert!(direct_udp(family, hi, lo, 80, scope) < 0);
        }
    }

    #[test]
    fn preserves_ipv6_halves_and_scope() {
        assert_eq!(
            address(6, 0xfe80_0000_0000_0001, 0x0002_0000_0000_abcd, 443, 7),
            Some("[fe80::1:2:0:0:abcd%7]:443".parse().unwrap())
        );
    }

    #[test]
    fn refusal_is_not_pending() {
        assert!(!pending(&io::ErrorKind::ConnectionRefused.into()));
    }

    // SAFETY: raw must be a fresh result of a module call.
    unsafe fn take_socket(raw: i64) -> Socket {
        assert!(raw >= 0);
        // SAFETY: the successful call transferred this socket exactly once.
        #[cfg(unix)]
        let socket = unsafe { <Socket as std::os::fd::FromRawFd>::from_raw_fd(raw as _) };
        #[cfg(windows)]
        let socket =
            unsafe { <Socket as std::os::windows::io::FromRawSocket>::from_raw_socket(raw as _) };
        #[cfg(unix)]
        assert!(socket.nonblocking().unwrap());
        socket
    }

    #[test]
    fn transfers_connected_udp_socket() {
        use std::net::UdpSocket;
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let limit = Some(std::time::Duration::from_secs(2));
        peer.set_read_timeout(limit).unwrap();
        let addr = peer.local_addr().unwrap();
        let raw = direct_udp(4, 0, 0x7f00_0001, addr.port(), 0);
        // SAFETY: the module just transferred sole ownership.
        let socket = UdpSocket::from(unsafe { take_socket(raw) });
        assert_eq!(socket.peer_addr().unwrap(), addr);
        socket.set_read_timeout(limit).unwrap();
        let mut buf = [0; 4];
        assert_eq!(
            socket.recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(socket.send(b"ping").unwrap(), 4);
        let (n, src) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(src, socket.local_addr().unwrap());
    }

    #[test]
    fn transfers_nonblocking_loopback_socket() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let raw = direct_connect(4, 0, 0x7f00_0001, addr.port(), 0);
        // SAFETY: the module just transferred sole ownership.
        let socket = unsafe { take_socket(raw) };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while socket.peer_addr().is_err() {
            assert!(socket.take_error().unwrap().is_none());
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(socket.peer_addr().unwrap().as_socket(), Some(addr));
    }
}
