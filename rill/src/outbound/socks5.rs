//! Loopback SOCKS5 outbound (used to reach a local Tailscale/tsnet SOCKS proxy).
use super::{Outbound, Parameters};
use crate::{
    dispatch::Driver,
    model::{Proxy, Server},
    socks::{Host, Target},
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

pub(crate) fn factory(p: &mut Parameters) -> Result<Outbound, &'static str> {
    let args = p.args.clone().finish();
    for pair in args.windows(2) {
        if matches!(pair[0].to_str(), Some("--module-dir" | "--server"))
            && pair[1].as_encoded_bytes().starts_with(b"--")
        {
            return Err("invalid arguments");
        }
    }
    let server = p.server()?;
    if !loopback(&server.host) {
        return Err("SOCKS5 server must be a loopback IP");
    }
    let node = p.remote_node(server, None, Proxy::Socks5);
    node.validate()?;
    build(match node.route {
        crate::model::Route::Remote { server, .. } => server,
        crate::model::Route::Direct => return Err("invalid arguments"),
    })
}

fn loopback(host: &str) -> bool {
    host.parse::<IpAddr>()
        .ok()
        .is_some_and(|ip| ip.is_loopback() || matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())))
}

pub(crate) fn build(server: Server) -> Result<Outbound, &'static str> {
    if !loopback(&server.host) {
        return Err("SOCKS5 server must be a loopback IP");
    }
    let address = SocketAddr::new(
        server.host.parse().map_err(|_| "invalid server")?,
        server.port,
    );
    Ok(Outbound::new(Socks5 { address }))
}

struct Socks5 {
    address: SocketAddr,
}

impl Driver for Socks5 {
    type Connection = TcpStream;

    async fn open(&self, target: &Target) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect(self.address).await?;
        let _ = stream.set_nodelay(true);
        // RFC 1928 greeting: version 5, one method, no authentication.
        stream.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await?;
        if greeting != [5, 0] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 authentication rejected",
            ));
        }
        let mut request = Vec::with_capacity(32);
        request.extend_from_slice(&[5, 1, 0]);
        match &target.host {
            Host::Ip(IpAddr::V4(ip)) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
            Host::Domain(name) => {
                let len = u8::try_from(name.len())
                    .ok()
                    .filter(|len| *len > 0)
                    .ok_or(io::Error::from(io::ErrorKind::InvalidInput))?;
                request.push(3);
                request.push(len);
                request.extend_from_slice(name.as_bytes());
            }
        }
        request.extend_from_slice(&target.port.to_be_bytes());
        stream.write_all(&request).await?;

        let mut head = [0; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != 5 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 reply",
            ));
        }
        if head[1] != 0 {
            return Err(reply_error(head[1]));
        }
        match head[3] {
            1 => {
                let mut rest = [0; 4 + 2];
                stream.read_exact(&mut rest).await?;
            }
            4 => {
                let mut rest = [0; 16 + 2];
                stream.read_exact(&mut rest).await?;
            }
            3 => {
                let len = stream.read_u8().await? as usize;
                let mut rest = vec![0; len + 2];
                stream.read_exact(&mut rest).await?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SOCKS5 bound address",
                ));
            }
        }
        Ok(stream)
    }
}

fn reply_error(code: u8) -> io::Error {
    let kind = match code {
        2 => io::ErrorKind::PermissionDenied,
        3 => io::ErrorKind::NetworkUnreachable,
        4 => io::ErrorKind::HostUnreachable,
        5 => io::ErrorKind::ConnectionRefused,
        6 => io::ErrorKind::TimedOut,
        7 => io::ErrorKind::Unsupported,
        8 => io::ErrorKind::AddrNotAvailable,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("SOCKS5 request failed: {code}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_only() {
        for ok in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
            assert!(loopback(ok), "{ok}");
        }
        for bad in [
            "0.0.0.0",
            "100.64.0.1",
            "10.0.0.1",
            "example.com",
            "localhost",
        ] {
            assert!(!loopback(bad), "{bad}");
        }
    }

    #[test]
    fn rejects_non_loopback_server() {
        let mut p = Parameters {
            name: "socks".into(),
            timeout: std::time::Duration::from_secs(1),
            args: pico_args::Arguments::from_vec(
                ["socks5", "--server", "100.64.0.1:1080"]
                    .iter()
                    .map(Into::into)
                    .collect(),
            ),
        };
        // The mode name is consumed by the registry, not the factory.
        let mut args = p.args.clone().finish();
        args.remove(0);
        p.args = pico_args::Arguments::from_vec(args);
        assert_eq!(
            factory(&mut p).err(),
            Some("SOCKS5 server must be a loopback IP")
        );
    }
}
