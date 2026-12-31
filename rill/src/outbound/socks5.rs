//! Loopback SOCKS5 outbound for the embedded Tailscale/tsnet proxy.
use super::Outbound;
use crate::{
    dispatch::Driver,
    model::Server,
    socks::{self, Host, Target},
    udp,
};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{sleep, timeout},
};

pub(crate) fn build(server: Server) -> Result<Outbound, &'static str> {
    let address = SocketAddr::new(
        server.host.parse().map_err(|_| "invalid server")?,
        server.port,
    );
    Ok(Outbound::new(Socks5 { address }))
}

#[derive(Clone, Copy)]
struct Socks5 {
    address: SocketAddr,
}

impl Socks5 {
    async fn greet(self) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect(self.address).await?;
        let _ = stream.set_nodelay(true);
        stream.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await?;
        if greeting != [5, 0] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 authentication rejected",
            ));
        }
        Ok(stream)
    }

    async fn request(
        stream: &mut TcpStream,
        cmd: u8,
        target: &Target,
    ) -> io::Result<Option<SocketAddr>> {
        if matches!(&target.host, Host::Domain(name) if !(1..=255).contains(&name.len())) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        stream.write_all(&target.packet([5, cmd, 0], &[])).await?;
        let mut head = [0; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != 5 || head[2] != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if head[1] != 0 {
            return Err(reply_error(head[1]));
        }
        let ip = match head[3] {
            1 => {
                let mut bytes = [0; 4];
                stream.read_exact(&mut bytes).await?;
                bytes.into()
            }
            4 => {
                let mut bytes = [0; 16];
                stream.read_exact(&mut bytes).await?;
                bytes.into()
            }
            3 => {
                let len = stream.read_u8().await? as usize;
                stream.read_exact(&mut [0; 257][..len + 2]).await?;
                return Ok(None);
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        Ok(Some(SocketAddr::new(ip, stream.read_u16().await?)))
    }

    async fn relay(self) -> io::Result<(TcpStream, UdpSocket)> {
        let mut control = self.greet().await?;
        let socket = UdpSocket::bind((control.local_addr()?.ip(), 0)).await?;
        let hint = Target::from(socket.local_addr()?);
        let relay = Self::request(&mut control, 3, &hint)
            .await?
            .filter(|addr| {
                addr.ip().is_loopback() && addr.ip() == self.address.ip() && addr.port() != 0
            })
            .ok_or(io::ErrorKind::PermissionDenied)?;
        // Pin both ends. Never resolve a BND domain or send to a nonlocal relay.
        socket.connect(relay).await?;
        Ok((control, socket))
    }

    async fn run(self, mut flow: udp::Flow, deadline: Duration) -> io::Result<()> {
        let (mut control, socket) = timeout(deadline, self.relay()).await??;
        let mut buf = vec![0; udp::BUFFER];
        loop {
            tokio::select! {
                _ = control.read_u8() => return Ok(()),
                _ = sleep(udp::IDLE) => return Ok(()),
                data = flow.recv() => {
                    let Some(data) = data else {return Ok(())};
                    let packet = flow.dst.packet([0;3], &data);
                    if packet.len() <= 65507 { timeout(udp::IDLE, socket.send(&packet)).await??; }
                }
                n = socket.recv(&mut buf) => {
                    if let Some((source, payload)) = socks::datagram(&buf[..n?])
                        && source == flow.dst {
                        flow.respond(&source, payload).await;
                    }
                }
            }
        }
    }
}

// Distinguish an unavailable loopback helper from an upstream CONNECT
// rejection. Preserve the original kind for logs and retry policy.
#[derive(Debug)]
pub(crate) struct HelperHandshake(io::Error);

impl std::fmt::Display for HelperHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "local SOCKS5 handshake: {}", self.0)
    }
}

impl std::error::Error for HelperHandshake {}

impl Driver for Socks5 {
    type Connection = TcpStream;

    async fn open(&self, target: &Target) -> io::Result<TcpStream> {
        let mut stream = self
            .greet()
            .await
            .map_err(|e| io::Error::new(e.kind(), HelperHandshake(e)))?;
        Self::request(&mut stream, 1, target).await?;
        Ok(stream)
    }

    async fn udp_flow(&self, flow: udp::Flow, deadline: Duration) -> io::Result<()> {
        self.run(flow, deadline).await
    }

    async fn associate(
        &self,
        control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        let resolver = udp::resolver();
        udp::serve_fixed(control, hint, deadline, |mut flow| {
            let driver = *self;
            let dns = resolver.clone();
            async move {
                if let Some(dns) = dns {
                    flow.dst = dns.restore_target(&flow.dst);
                    if matches!(flow.dst.host, Host::Ip(ip) if dns.is_fake_ip(ip)) {
                        return Err(io::ErrorKind::HostUnreachable.into());
                    }
                }
                driver.run(flow, deadline).await
            }
        })
        .await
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
