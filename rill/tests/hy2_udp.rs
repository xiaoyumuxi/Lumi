use std::{io::Write, net::SocketAddr, process::Stdio, sync::Arc, time::Duration};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpStream, UdpSocket},
    process::Command,
    time::timeout,
};
use tokio_rustls::rustls::{self, pki_types::PrivatePkcs8KeyDer};

const LOCAL: &str = "127.0.0.1:0";
const LIMIT: Duration = Duration::from_secs(10);
const AUTH: &str = "synthetic-auth";

fn server() -> (quinn::Endpoint, NamedTempFile) {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut ca = NamedTempFile::new().unwrap();
    ca.write_all(key.cert.pem().as_bytes()).unwrap();
    #[allow(deprecated)] // Same ring provider as rsteria2.
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![key.cert.der().clone()],
        PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
    )
    .unwrap();
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(cfg).unwrap();
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        LOCAL.parse().unwrap(),
    )
    .unwrap();
    (endpoint, ca)
}

async fn exercise(enabled: bool) {
    let (endpoint, ca) = server();
    let mut child = Command::new(env!("CARGO_BIN_EXE_rill"))
        .kill_on_drop(true)
        .env("RILL_HY2_AUTH", AUTH)
        .args(["--listen", LOCAL, "hy2", "--server"])
        .arg(endpoint.local_addr().unwrap().to_string())
        .args(["--sni", "localhost", "--ca"])
        .arg(ca.path())
        .args(
            std::env::var_os("RILL_TEST_MODULES")
                .into_iter()
                .flat_map(|p| ["--module-dir".into(), p]),
        )
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    stderr.read_line(&mut line).await.unwrap();
    let proxy: SocketAddr = line
        .trim()
        .strip_prefix("SOCKS5 listening on ")
        .unwrap()
        .parse()
        .unwrap();
    assert!(proxy.ip().is_loopback());

    let authenticate = async {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut h3 =
            h3::server::Connection::<_, &[u8]>::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .unwrap();
        let (req, mut stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        assert_eq!(req.method(), "POST");
        assert_eq!(req.uri(), "https://hysteria/auth");
        assert_eq!(req.headers()["Hysteria-Auth"], AUTH);
        stream
            .send_response(
                http::Response::builder()
                    .status(233)
                    .header("Hysteria-CC-RX", "auto")
                    .header("Hysteria-UDP", if enabled { "true" } else { "false" })
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        stream.finish().await.unwrap();
        (conn, h3)
    };

    let mut control = TcpStream::connect(proxy).await.unwrap();
    let udp = UdpSocket::bind(LOCAL).await.unwrap();
    let associate = async {
        control.write_all(&[5, 1, 0]).await.unwrap();
        assert_eq!(control.read_u16().await.unwrap(), 0x0500);
        // UDP ASSOCIATE with an unspecified client endpoint (RFC 1928).
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0; 10];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 5);
        assert_eq!(&reply[2..4], &[0, 1]);
        if reply[1] != 0 {
            assert!(!enabled, "UDP ASSOCIATE failed: {reply:?}");
            assert!((1..=8).contains(&reply[1]));
            return false;
        }
        let relay = SocketAddr::from((
            [reply[4], reply[5], reply[6], reply[7]],
            u16::from_be_bytes([reply[8], reply[9]]),
        ));
        assert!(relay.ip().is_loopback());
        assert_ne!(relay.port(), 0);
        udp.connect(relay).await.unwrap();
        let request = b"\x00\x00\x00\x03\x09unit.test\x01\xbbping\x00\xff";
        assert_eq!(udp.send(request).await.unwrap(), request.len());
        true
    };

    // Keep both the H3 driver and the SOCKS control stream alive during UDP I/O.
    let ((conn, _h3), sent) = tokio::join!(authenticate, associate);
    let mut buf = [0; 2048];
    if enabled {
        let packet = conn.read_datagram().await.unwrap();
        // HY2: session ID, packet ID, fragment index/count, varint-prefixed address, data.
        assert_eq!(
            &packet[4..],
            b"\x00\x00\x00\x01\x0dunit.test:443ping\x00\xff"
        );
        // Use a different source so echoing the original SOCKS header cannot pass.
        let mut response = packet[..4].to_vec();
        response.extend_from_slice(b"\x00\x00\x00\x01\x0c127.0.0.1:53pong\xff\x00");
        conn.send_datagram(response.into()).unwrap();
        let n = udp.recv(&mut buf).await.unwrap();
        assert_eq!(
            &buf[..n],
            b"\x00\x00\x00\x01\x7f\x00\x00\x01\x00\x35pong\xff\x00"
        );
    } else if sent {
        // A lazy relay may bind before auth. Neither side may receive data then.
        let quiet = Duration::from_millis(500);
        let (up, down) = tokio::join!(
            timeout(quiet, conn.read_datagram()),
            timeout(quiet, udp.recv(&mut buf)),
        );
        assert!(!matches!(up, Ok(Ok(_))), "disabled HY2 received UDP");
        assert!(!matches!(down, Ok(Ok(_))), "disabled relay returned UDP");
    }
    drop(control);
    child.kill().await.unwrap();
}

#[cfg_attr(
    not(all(feature = "static-hy2", feature = "static-vless")),
    ignore = "run via tools/check_native.py with signed fixtures"
)]
#[tokio::test]
async fn hy2_udp_associate_round_trip() {
    timeout(LIMIT, exercise(true)).await.unwrap();
}

#[cfg_attr(
    not(all(feature = "static-hy2", feature = "static-vless")),
    ignore = "run via tools/check_native.py with signed fixtures"
)]
#[tokio::test]
async fn hy2_udp_disabled_does_not_forward() {
    timeout(LIMIT, exercise(false)).await.unwrap();
}
