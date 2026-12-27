#![cfg(feature = "static-direct")]

use rill::Target;
use std::{io, net::SocketAddr, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, Command},
    time::{sleep, timeout},
};

#[path = "support/forward.rs"]
mod forward;

const LOCAL: &str = "127.0.0.1:0";
const LIMIT: Duration = Duration::from_secs(10);

async fn start(ms: &str, preset: bool) -> (Child, SocketAddr) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rill"));
    cmd.kill_on_drop(true)
        .stderr(Stdio::piped())
        .args(["--listen", LOCAL, "--timeout-ms", ms]);
    let file;
    if preset {
        file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            r#"{"name":"local","modules":["inbound.mixed","outbound.direct"]}"#,
        )
        .unwrap();
        cmd.arg("--preset").arg(file.path());
    } else {
        cmd.args(["--inbound", "mixed", "direct"]);
    }
    let mut child = cmd.spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .await
        .unwrap();
    let addr: SocketAddr = line
        .trim_end()
        .strip_prefix("Mixed listening on ")
        .unwrap_or_else(|| panic!("unexpected startup: {line}"))
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    (child, addr)
}

async fn tunnel(proxy: SocketAddr, target: &TcpListener, http: bool) {
    let addr = target.local_addr().unwrap();
    let (mut request, success): (_, &[u8]) = if http {
        (
            format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").into_bytes(),
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
        )
    } else {
        let mut request = vec![5, 1, 0];
        request.extend(Target::from(addr).packet([5, 1, 0], &[]));
        (request, &[5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
    };
    let mut client = TcpStream::connect(proxy).await.unwrap();
    request.extend_from_slice(b"early\0\xff");
    client.write_all(&request).await.unwrap();
    client.shutdown().await.unwrap();
    let (mut peer, _) = target.accept().await.unwrap();
    let mut data = Vec::new();
    peer.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"early\0\xff");
    peer.write_all(b"reply").await.unwrap();
    peer.shutdown().await.unwrap();
    data.clear();
    client.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, [success, b"reply"].concat());
}

#[tokio::test]
async fn both_protocols_preserve_early_data_and_half_close_on_one_port() {
    timeout(LIMIT, async {
        let (mut child, proxy) = start("5000", false).await;
        let target = TcpListener::bind(LOCAL).await.unwrap();
        tunnel(proxy, &target, false).await;
        tunnel(proxy, &target, true).await;
        child.kill().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn preset_udp_associate_lives_until_control_eof() {
    timeout(LIMIT, async {
        let (mut child, proxy) = start("5000", true).await;
        let mut control = TcpStream::connect(proxy).await.unwrap();
        control
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0; 12];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..10], &[5, 0, 5, 0, 0, 1, 127, 0, 0, 1]);
        let relay = SocketAddr::new(proxy.ip(), u16::from_be_bytes([reply[10], reply[11]]));
        let client = UdpSocket::bind(LOCAL).await.unwrap();
        let peer = UdpSocket::bind(LOCAL).await.unwrap();
        let target = Target::from(peer.local_addr().unwrap());
        client
            .send_to(&target.packet([0; 3], b"ping"), relay)
            .await
            .unwrap();
        let mut buf = [0; 64];
        let (n, src) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        peer.send_to(b"pong", src).await.unwrap();
        let (n, src) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(src, relay);
        assert_eq!(&buf[..n], target.packet([0; 3], b"pong"));
        control.shutdown().await.unwrap();
        assert_eq!(control.read(&mut buf).await.unwrap(), 0);
        let _released = UdpSocket::bind(relay).await.unwrap();
        child.kill().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn forwards_ordinary_http_on_mixed_port() {
    timeout(LIMIT, async {
        let (mut child, proxy) = start("5000", false).await;
        forward::round_trip(proxy).await;
        forward::streaming_and_chunked(proxy).await;
        forward::http10_head_expect_and_ipv6(proxy).await;
        forward::upgrade_tunnel(proxy).await;
        child.kill().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_origin_form_http_and_unknown_protocols_without_opening_target() {
    timeout(LIMIT, async {
        let (mut child, proxy) = start("5000", false).await;
        let target = TcpListener::bind(LOCAL).await.unwrap();
        let addr = target.local_addr().unwrap();
        let mut http = TcpStream::connect(proxy).await.unwrap();
        let get = format!("GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        http.write_all(get.as_bytes()).await.unwrap();
        let mut response = String::new();
        http.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 400 "), "{response}");

        let mut unknown = TcpStream::connect(proxy).await.unwrap();
        unknown
            .write_all(&Target::from(addr).packet([4, 1, 0], &[]))
            .await
            .unwrap();
        // Closing a socket with unread input can produce a reset rather than EOF.
        match timeout(Duration::from_secs(1), unknown.read_u8())
            .await
            .unwrap()
        {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
                ) => {}
            result => panic!("unexpected protocol response: {result:?}"),
        }
        child.kill().await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), target.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn first_byte_and_handshake_share_one_timeout() {
    timeout(LIMIT, async {
        let (mut child, proxy) = start("1000", false).await;
        let mut idle = TcpStream::connect(proxy).await.unwrap();
        let mut partial = TcpStream::connect(proxy).await.unwrap();
        sleep(Duration::from_millis(600)).await;
        partial.write_all(b"C").await.unwrap();
        timeout(Duration::from_millis(750), async {
            assert_eq!(idle.read(&mut [0]).await.unwrap(), 0);
            let mut response = String::new();
            partial.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with("HTTP/1.1 408 "));
        })
        .await
        .unwrap();
        child.kill().await.unwrap();
    })
    .await
    .unwrap();
}
