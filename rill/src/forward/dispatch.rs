//! Shared SOCKS entry point. The caller selects a driver once, not per packet.
use crate::{forward::udp::scope_allow_lan, socks::{self, Request, Target}};
pub use crate::is_allowed_client;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};

/// Runtime capability separate from a protocol's configuration and secrets.
/// Implement `open` for ordinary byte streams. Framed protocols can also
/// override `relay`. Datagram support is opt-in, never a direct fallback.
pub trait Driver: Sync {
    type Connection: AsyncRead + AsyncWrite + Unpin + Send;

    fn open(&self, target: &Target) -> impl Future<Output = io::Result<Self::Connection>> + Send;

    fn relay(
        &self,
        local: TcpStream,
        remote: Self::Connection,
    ) -> impl Future<Output = io::Result<()>> + Send {
        rill_relay::relay(local, remote)
    }

    fn relay_stream<L: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        local: L,
        remote: Self::Connection,
    ) -> impl Future<Output = io::Result<()>> + Send {
        rill_relay::relay(local, remote)
    }

    fn associate(
        &self,
        mut control: TcpStream,
        _hint: Target,
        _deadline: Duration,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move { socks::reply(&mut control, 7).await }
    }
}

/// Serve one accepted connection (loopback only).
pub async fn handle(socket: TcpStream, driver: &impl Driver, deadline: Duration) -> io::Result<()> {
    handle_with_lan(socket, driver, deadline, false).await
}

/// Serve one accepted connection with the configured LAN sharing policy.
/// `deadline` bounds negotiation and opening, not the lifetime of established,
/// possibly idle streams.
pub async fn handle_with_lan(
    mut socket: TcpStream,
    driver: &impl Driver,
    deadline: Duration,
    allow_lan: bool,
) -> io::Result<()> {
    crate::socks::check_inbound(&socket, allow_lan)?;
    let target = match timeout(deadline, socks::handshake(&mut socket)).await?? {
        Request::Connect(target) => target,
        Request::Associate(hint) => {
            return scope_allow_lan(allow_lan, driver.associate(socket, hint, deadline)).await;
        }
    };
    let remote = match timeout(deadline, driver.open(&target)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            let code = match err.kind() {
                io::ErrorKind::PermissionDenied => 2,
                io::ErrorKind::NetworkUnreachable => 3,
                io::ErrorKind::HostUnreachable => 4,
                io::ErrorKind::ConnectionRefused => 5,
                io::ErrorKind::TimedOut => 6,
                io::ErrorKind::Unsupported => 7,
                _ => 1,
            };
            return socks::reply(&mut socket, code).await;
        }
        Err(_) => return socks::reply(&mut socket, 6).await,
    };
    socks::reply(&mut socket, 0).await?;
    driver.relay(socket, remote).await
}
