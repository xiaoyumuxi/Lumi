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

fn connect(addr: SocketAddr) -> io::Result<Socket> {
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
#[unsafe(no_mangle)]
pub fn rill_direct_connect_v1(family: u8, hi: u64, lo: u64, port: u16, scope: u32) -> i64 {
    let Some(addr) = address(family, hi, lo, port, scope) else {
        return -1;
    };
    let Ok(socket) = connect(addr) else {
        return -1;
    };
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
            assert!(rill_direct_connect_v1(family, hi, lo, 80, scope) < 0);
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

    #[test]
    fn transfers_nonblocking_loopback_socket() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let raw = rill_direct_connect_v1(4, 0, 0x7f00_0001, addr.port(), 0);
        assert!(raw >= 0);
        // SAFETY: the successful call transferred this socket exactly once.
        #[cfg(unix)]
        let socket = unsafe { <Socket as std::os::fd::FromRawFd>::from_raw_fd(raw as _) };
        #[cfg(windows)]
        let socket =
            unsafe { <Socket as std::os::windows::io::FromRawSocket>::from_raw_socket(raw as _) };
        #[cfg(unix)]
        assert!(socket.nonblocking().unwrap());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while socket.peer_addr().is_err() {
            assert!(socket.take_error().unwrap().is_none());
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(socket.peer_addr().unwrap().as_socket(), Some(addr));
    }
}
