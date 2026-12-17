//! Loopback-only SOCKS5 and HTTP CONNECT on a single listener.
use crate::{dispatch, http};
use std::{io, time::Duration};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout},
};

pub async fn handle(
    socket: TcpStream,
    driver: &impl dispatch::Driver,
    deadline: Duration,
) -> io::Result<()> {
    if !socket.local_addr()?.ip().is_loopback() || !socket.peer_addr()?.ip().is_loopback() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Leave every byte for the protocol parser. Only negotiation is timed,
    // never the lifetime of a tunnel or UDP control connection.
    let start = Instant::now();
    let mut first = [0];
    if timeout(deadline, socket.peek(&mut first)).await?? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let remaining = deadline
        .checked_sub(start.elapsed())
        .ok_or(io::ErrorKind::TimedOut)?;
    match first[0] {
        5 => dispatch::handle(socket, driver, remaining).await,
        // The HTTP parser rejects non-CONNECT methods with 405.
        b'A'..=b'Z' => http::handle(socket, driver, remaining).await,
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}
