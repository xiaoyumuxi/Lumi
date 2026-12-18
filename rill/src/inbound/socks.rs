use std::{
    io,
    net::{IpAddr, SocketAddr},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

pub enum Request {
    Connect(Target),
    Associate(Target),
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Host {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}
impl Target {
    pub fn address(&self) -> String {
        match &self.host {
            Host::Ip(ip) => SocketAddr::new(*ip, self.port).to_string(),
            Host::Domain(name) => format!("{name}:{}", self.port),
        }
    }
}


pub fn check_inbound(socket: &TcpStream, allow_lan: bool) -> io::Result<()> {
    let local = socket.local_addr()?;
    let peer = socket.peer_addr()?;
    let local_ok = if allow_lan {
        crate::bind_ip_allowed(local.ip(), true)
    } else {
        local.ip().is_loopback()
    };
    if !crate::is_allowed_client(peer.ip(), allow_lan) || !local_ok {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub async fn reply(socket: &mut TcpStream, code: u8) -> io::Result<()> {
    socket.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

impl From<SocketAddr> for Target {
    fn from(addr: SocketAddr) -> Self {
        Self {
            host: Host::Ip(addr.ip()),
            port: addr.port(),
        }
    }
}

fn domain(bytes: &[u8]) -> Option<Host> {
    if !(1..=255).contains(&bytes.len())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(b))
    {
        return None;
    }
    Some(Host::Domain(String::from_utf8(bytes.to_vec()).ok()?))
}

impl Target {
    pub fn from_address(addr: &str) -> Option<Self> {
        let target = if let Ok(socket) = addr.parse::<SocketAddr>() {
            Self::from(socket)
        } else {
            let (name, port) = addr.rsplit_once(':')?;
            Self {
                host: domain(name.as_bytes())?,
                port: port.parse().ok()?,
            }
        };
        (target.port != 0).then_some(target)
    }

    // A successful BND reply and an unfragmented UDP packet share the
    // same three-byte prefix length and SOCKS address encoding.
    pub fn packet(&self, prefix: [u8; 3], data: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(22 + data.len());
        packet.extend(prefix);
        match &self.host {
            Host::Ip(IpAddr::V4(ip)) => {
                packet.push(1);
                packet.extend(ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                packet.push(4);
                packet.extend(ip.octets());
            }
            Host::Domain(name) => {
                packet.extend([3, name.len() as u8]);
                packet.extend_from_slice(name.as_bytes());
            }
        }
        packet.extend(self.port.to_be_bytes());
        packet.extend_from_slice(data);
        packet
    }
}

pub fn datagram(packet: &[u8]) -> Option<(Target, &[u8])> {
    // RSV must be zero; we do not support SOCKS fragmentation (FRAG != 0).
    let [0, 0, 0, atyp, rest @ ..] = packet else {
        return None;
    };
    let (host, rest) = match atyp {
        1 => {
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            (Host::Ip((*ip).into()), rest)
        }
        4 => {
            let (ip, rest) = rest.split_first_chunk::<16>()?;
            (Host::Ip((*ip).into()), rest)
        }
        3 => {
            let (&len, rest) = rest.split_first()?;
            let (name, rest) = rest.split_at_checked(len as usize)?;
            (domain(name)?, rest)
        }
        _ => return None,
    };
    let (port, data) = rest.split_first_chunk()?;
    let port = u16::from_be_bytes(*port);
    (port != 0).then_some((Target { host, port }, data))
}

pub async fn handshake(socket: &mut TcpStream) -> io::Result<Request> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    if socket.read_u8().await? != 5 {
        return Err(invalid());
    }
    let mut buf = [0; 255];
    let count = socket.read_u8().await? as usize;
    socket.read_exact(&mut buf[..count]).await?;
    if !buf[..count].contains(&0) {
        socket.write_all(&[5, 255]).await?;
        return Err(invalid());
    }
    socket.write_all(&[5, 0]).await?;
    let mut header = [0; 4];
    socket.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        reply(socket, 1).await?;
        return Err(invalid());
    }
    if !matches!(header[1], 1 | 3) {
        reply(socket, 7).await?;
        return Err(invalid());
    }
    let host = match header[3] {
        1 => {
            let mut ip = [0; 4];
            socket.read_exact(&mut ip).await?;
            Host::Ip(ip.into())
        }
        4 => {
            let mut ip = [0; 16];
            socket.read_exact(&mut ip).await?;
            Host::Ip(ip.into())
        }
        3 => {
            let len = socket.read_u8().await? as usize;
            let name = &mut buf[..len];
            socket.read_exact(name).await?;
            let Some(host) = domain(name) else {
                reply(socket, 8).await?;
                return Err(invalid());
            };
            host
        }
        _ => {
            reply(socket, 8).await?;
            return Err(invalid());
        }
    };
    let port = socket.read_u16().await?;
    let target = Target { host, port };
    if header[1] == 3 {
        return Ok(Request::Associate(target));
    }
    if port == 0 {
        reply(socket, 1).await?;
        return Err(invalid());
    }
    Ok(Request::Connect(target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_round_trip_and_truncation() {
        for addr in ["127.0.0.1:53", "[::1]:443", "dns.example:5353"] {
            let target = Target::from_address(addr).unwrap();
            assert_eq!(target.address(), addr);
            let header = target.packet([0; 3], &[]);
            for end in 0..header.len() {
                assert!(datagram(&header[..end]).is_none());
            }
            let packet = target.packet([0; 3], b"abc");
            assert_eq!(datagram(&packet), Some((target, &b"abc"[..])));
        }
    }

    #[test]
    fn rejects_frag_reserved_bad_address_and_port() {
        let valid = [0, 0, 0, 3, 1, b'a', 0, 53];
        for (i, value) in [
            (0, 1),
            (1, 1),
            (2, 1),
            (2, 128),
            (3, 2),
            (4, 0),
            (5, b':'),
            (7, 0),
        ] {
            let mut packet = valid;
            packet[i] = value;
            assert!(datagram(&packet).is_none());
        }
    }
}
