#![cfg(feature = "static-direct")]

use std::{net::SocketAddr, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpSocket, TcpStream},
    process::{Child, Command},
    time::timeout,
};

#[path = "support/forward.rs"]
mod forward;

const LOCAL: &str = "127.0.0.1:0";
const LIMIT: Duration = Duration::from_secs(10);

async fn start(ms: &str) -> (Child, SocketAddr) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rill"))
        .kill_on_drop(true)
        .args([
            "--listen",
            LOCAL,
            "--timeout-ms",
            ms,
            "--inbound",
            "http",
            "direct",
        ])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .await
        .unwrap();
    let addr: SocketAddr = line.split_whitespace().last().unwrap().parse().unwrap();
    assert!(addr.ip().is_loopback());
    (child, addr)
}

async fn tunnel(proxy: SocketAddr, listener: TcpListener, host: &str, version: &str) {
    let authority = format!("{host}:{}", listener.local_addr().unwrap().port());
    let mut request = format!("CONNECT {authority} HTTP/{version}\r\n");
    if version == "1.1" {
        request.push_str(&format!(
            "Host: {authority}\r\nProxy-Connection: keep-alive\r\n"
        ));
    }
    let payload = b"\x16\x03\x01\xff\x00\r\n\r\n";
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client
        .write_all(&[request.as_bytes(), b"\r\n", payload].concat())
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut data = Vec::new();
    peer.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, payload);
    peer.write_all(b"reply").await.unwrap();
    peer.shutdown().await.unwrap();
    data.clear();
    client.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"HTTP/1.1 200 Connection Established\r\n\r\nreply");
}

#[tokio::test]
async fn preserves_first_packet_and_half_close() {
    timeout(LIMIT, async {
        let (_child, addr) = start("5000").await;
        tunnel(
            addr,
            TcpListener::bind(LOCAL).await.unwrap(),
            "127.0.0.1",
            "1.1",
        )
        .await;
        tunnel(
            addr,
            TcpListener::bind(LOCAL).await.unwrap(),
            "localhost",
            "1.0",
        )
        .await;
        if let Ok(listener) = TcpListener::bind("[::1]:0").await {
            tunnel(addr, listener, "[::1]", "1.1").await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn forwards_ordinary_http_requests() {
    timeout(LIMIT, async {
        let (_child, addr) = start("5000").await;
        forward::round_trip(addr).await;
        forward::streaming_and_chunked(addr).await;
        forward::http10_head_expect_and_ipv6(addr).await;
        forward::upgrade_tunnel(addr).await;
    })
    .await
    .unwrap();
}

async fn rejection(addr: SocketAddr, request: &str) -> u16 {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 ") && response.ends_with("\r\n\r\n"));
    response.split_whitespace().nth(1).unwrap().parse().unwrap()
}

async fn rejects(addr: SocketAddr, request: &str, code: u16) {
    assert_eq!(rejection(addr, request).await, code);
}

#[tokio::test]
async fn rejects_invalid_requests_and_failed_open() {
    timeout(LIMIT, async {
        let (_child, addr) = start("1000").await;
        for bad in [
            "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "GET https://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "GET http://localhost/ HTTP/1.1\r\n\r\n",
            "GET http://user@localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "GET http://localhost:0/ HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ] {
            rejects(addr, bad, 400).await;
        }
        for line in [
            "CONNECT localhost HTTP/1.1",
            "CONNECT localhost:0 HTTP/1.1",
            "CONNECT localhost:65536 HTTP/1.1",
            "CONNECT ::1:443 HTTP/1.1",
            "CONNECT user@localhost:443 HTTP/1.1",
            "CONNECT localhost:443 HTTP/2.0",
            "CONNECT localhost:443 HTTP/1.1\r\ninvalid",
            "CONNECT localhost:443 HTTP/1.1\r\nContent-Length: 1",
            "CONNECT localhost:443 HTTP/1.1\r\nTransfer-Encoding: chunked",
        ] {
            rejects(addr, &format!("{line}\r\nHost: localhost\r\n\r\n"), 400).await;
        }
        rejects(addr, &"x".repeat(16 * 1024), 431).await;
        // Reserve a port without listening, so another test cannot claim it.
        let closed = TcpSocket::new_v4().unwrap();
        closed.bind(LOCAL.parse().unwrap()).unwrap();
        let target = closed.local_addr().unwrap();
        // A bound but non-listening socket may refuse or time out, depending on the OS.
        let code = rejection(addr, &format!("CONNECT {target} HTTP/1.0\r\n\r\n")).await;
        assert!(matches!(code, 502 | 504), "unexpected status {code}");
        let code = rejection(
            addr,
            &format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\r\n"),
        )
        .await;
        assert!(matches!(code, 502 | 504), "unexpected status {code}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn times_out_incomplete_headers() {
    timeout(LIMIT, async {
        let (_child, addr) = start("200").await;
        rejects(addr, "CONNECT localhost:443 HTTP/1.1\r\n", 408).await;
    })
    .await
    .unwrap();
}
