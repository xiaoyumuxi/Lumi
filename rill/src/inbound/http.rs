//! CONNECT tunnels and ordinary HTTP/1 forward proxy requests.
mod forward;
use crate::socks::Target;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const MAX_HEADER: usize = 16 * 1024;
const BAD_REQUEST: &str = "400 Bad Request";

pub async fn handle(
    socket: TcpStream,
    driver: &impl crate::dispatch::Driver,
    deadline: Duration,
) -> io::Result<()> {
    handle_with_lan(socket, driver, deadline, false).await
}

pub async fn handle_with_lan(
    mut socket: TcpStream,
    driver: &impl crate::dispatch::Driver,
    deadline: Duration,
    allow_lan: bool,
) -> io::Result<()> {
    crate::socks::check_inbound(&socket, allow_lan)?;
    let target = match timeout(deadline, handshake(&mut socket)).await {
        Ok(Ok(Handshake::Tunnel(target))) => target,
        Ok(Ok(Handshake::Forward(head))) => {
            return forward::serve(socket, head, driver, deadline).await;
        }
        Ok(Err(status)) => return reject(&mut socket, status).await,
        Err(_) => return reject(&mut socket, "408 Request Timeout").await,
    };
    let remote = match timeout(deadline, driver.open(&target)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) if err.kind() == io::ErrorKind::PermissionDenied => {
            return reject(&mut socket, "403 Forbidden").await;
        }
        Ok(Err(err)) if err.kind() != io::ErrorKind::TimedOut => {
            return reject(&mut socket, "502 Bad Gateway").await;
        }
        _ => return reject(&mut socket, "504 Gateway Timeout").await,
    };
    socket
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    driver.relay(socket, remote).await
}

async fn reject(socket: &mut TcpStream, status: &str) -> io::Result<()> {
    let response = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    socket.write_all(response.as_bytes()).await
}

enum Handshake {
    Tunnel(Target),
    Forward(Vec<u8>),
}

async fn handshake(socket: &mut TcpStream) -> Result<Handshake, &'static str> {
    // Peek before consuming: relay needs the original socket, including any
    // tunnel bytes sent in the same write as the final CRLF.
    let mut buf = vec![0; MAX_HEADER];
    let mut used = 0;
    while used < MAX_HEADER {
        let n = socket
            .peek(&mut buf[used..])
            .await
            .map_err(|_| BAD_REQUEST)?;
        if n == 0 {
            return Err(BAD_REQUEST);
        }
        let start = used.saturating_sub(3);
        let end = buf[start..used + n]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|pos| start + pos + 4);
        let next = end.unwrap_or(used + n);
        socket
            .read_exact(&mut buf[used..next])
            .await
            .map_err(|_| BAD_REQUEST)?;
        if end.is_some() {
            buf.truncate(next);
            if buf.starts_with(b"CONNECT ") {
                return parse(&buf[..next - 4]).map(Handshake::Tunnel);
            }
            return Ok(Handshake::Forward(buf));
        }
        used = next;
    }
    Err("431 Request Header Fields Too Large")
}

fn parse(header: &[u8]) -> Result<Target, &'static str> {
    let mut lines = std::str::from_utf8(header)
        .map_err(|_| BAD_REQUEST)?
        .split("\r\n");
    let mut request = lines.next().ok_or(BAD_REQUEST)?.split(' ');
    let (Some(method), Some(authority), Some(version), None) = (
        request.next(),
        request.next(),
        request.next(),
        request.next(),
    ) else {
        return Err(BAD_REQUEST);
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || !token(method) {
        return Err(BAD_REQUEST);
    }
    debug_assert_eq!(method, "CONNECT");
    let (host, port) = authority.rsplit_once(':').ok_or(BAD_REQUEST)?;
    if !port.bytes().all(|b| b.is_ascii_digit()) || host.contains('%') {
        return Err(BAD_REQUEST);
    }
    let target = Target::from_address(authority).ok_or(BAD_REQUEST)?;
    let mut has_host = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(BAD_REQUEST)?;
        if !token(name) || value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err(BAD_REQUEST);
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") {
            if has_host || value.is_empty() || value.contains([' ', '\t', ',']) {
                return Err(BAD_REQUEST);
            }
            has_host = true;
        }
        if name.eq_ignore_ascii_case("transfer-encoding")
            || (name.eq_ignore_ascii_case("content-length") && value != "0")
        {
            return Err(BAD_REQUEST);
        }
    }
    if version == "HTTP/1.1" && !has_host {
        return Err(BAD_REQUEST);
    }
    Ok(target)
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
