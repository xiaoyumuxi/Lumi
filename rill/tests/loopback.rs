use std::{io::Write, net::SocketAddr, process::Stdio, sync::Arc, time::Duration};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, pki_types::PrivatePkcs8KeyDer},
};

const LOCAL: &str = "127.0.0.1:0";
const LIMIT: Duration = Duration::from_secs(10);
const DOMAIN: &[u8] = b"\x05\x01\x00\x03\x09unit.test\x01\xbb";

fn command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rill"));
    cmd.kill_on_drop(true)
        .env("RILL_VLESS_UUID", "11111111-1111-1111-1111-111111111111")
        .env("RILL_HY2_AUTH", "synthetic-auth");
    cmd
}

async fn start(args: &[&str]) -> (Child, SocketAddr) {
    start_with_label("SOCKS5", args).await
}

async fn start_with_label(label: &str, args: &[&str]) -> (Child, SocketAddr) {
    start_command(command(), label, args).await
}

#[path = "loopback/vless_ws.rs"]
mod vless_ws;

async fn start_command(mut cmd: Command, label: &str, args: &[&str]) -> (Child, SocketAddr) {
    cmd.args(["--listen", LOCAL]).args(args);
    if let Some(dir) = std::env::var_os("RILL_TEST_MODULES") {
        cmd.arg("--module-dir").arg(dir);
    }
    let mut child = cmd.stderr(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .await
        .unwrap();
    let addr = line
        .trim()
        .strip_prefix(&format!("{label} listening on "))
        .unwrap()
        .parse()
        .unwrap();
    (child, addr)
}

async fn socks(addr: SocketAddr, request: &[u8], code: u8) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&[5, 2, 2, 0]).await.unwrap();
    s.write_all(request).await.unwrap();
    let mut reply = [0; 12];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..5], &[5, 0, 5, code, 0]);
    s
}

#[tokio::test]
async fn rejects_unsafe_options_and_redacts_credentials() {
    timeout(LIMIT, async {
        for args in [
            vec!["--listen", "0.0.0.0:8888", "direct"],
            vec!["vless", "--server", "192.0.2.1:1234", "--plain"],
            vec!["hy2", "--server", "127.0.0.1:443", "--plain"],
            vec!["hy2", "--server", "127.0.0.1:443"],
        ] {
            let output = command()
                .args(args)
                .env("RILL_HY2_AUTH", "synthetic-auth\ninvalid")
                .output()
                .await
                .unwrap();
            assert_eq!(output.status.code(), Some(2));
            assert!(!String::from_utf8_lossy(&output.stderr).contains("synthetic-auth"));
        }
    })
    .await
    .unwrap();
}

#[cfg_attr(
    not(all(feature = "static-hy2", feature = "static-vless")),
    ignore = "run via tools/check_native.py with signed fixtures"
)]
#[tokio::test]
async fn common_args_alias_and_protocol_specific_flags() {
    timeout(LIMIT, async {
        let (_child, _) = start(&[
            "--name",
            "test",
            "--timeout-ms",
            "5000",
            "hysteria2",
            "--server",
            "127.0.0.1:443",
            "--up-mbps",
            "8",
            "--down-mbps",
            "16",
        ])
        .await;
        for args in [
            vec!["direct", "--timeout-ms", "0"],
            vec!["vless", "--server", "127.0.0.1:443", "--up-mbps", "1"],
            vec!["hy2", "--server", "127.0.0.1:443", "--down-mbps", "0"],
            vec!["direct", "--server", "127.0.0.1:443"],
        ] {
            assert_eq!(
                command().args(args).output().await.unwrap().status.code(),
                Some(2)
            );
        }
    })
    .await
    .unwrap();
}

#[cfg(feature = "static-direct")]
#[tokio::test]
async fn direct_half_close_and_socks_errors() {
    timeout(LIMIT, async {
        let (_child, addr) = start(&["direct"]).await;
        let mut bad = TcpStream::connect(addr).await.unwrap();
        bad.write_all(&[5, 1, 2]).await.unwrap();
        assert_eq!(bad.read_u16().await.unwrap(), 0x05ff);
        socks(addr, &[5, 2, 0, 1], 7).await; // BIND remains unsupported.
        socks(addr, &[5, 1, 0, 2], 8).await;
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
        req.extend_from_slice(&listener.local_addr().unwrap().port().to_be_bytes());
        let mut s = socks(addr, &req, 0).await;
        let (mut peer, _) = listener.accept().await.unwrap();
        let payload = vec![42; 65536];
        s.write_all(&payload).await.unwrap();
        s.shutdown().await.unwrap();
        let mut data = vec![];
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, payload);
        peer.write_all(b"done").await.unwrap();
        peer.shutdown().await.unwrap();
        data.clear();
        s.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"done");
    })
    .await
    .unwrap();
}

async fn associate(addr: SocketAddr) -> (TcpStream, tokio::net::UdpSocket) {
    let udp = tokio::net::UdpSocket::bind(LOCAL).await.unwrap();
    let mut req = vec![5, 3, 0, 1, 127, 0, 0, 1];
    req.extend(udp.local_addr().unwrap().port().to_be_bytes());
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    s.write_all(&req).await.unwrap();
    let mut reply = [0; 12];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..10], &[5, 0, 5, 0, 0, 1, 127, 0, 0, 1]);
    udp.connect(SocketAddr::from((
        [127, 0, 0, 1],
        u16::from_be_bytes([reply[10], reply[11]]),
    )))
    .await
    .unwrap();
    (s, udp)
}

#[cfg(feature = "static-direct")]
#[tokio::test]
async fn direct_udp_scoped_to_control_and_sender() {
    use tokio::net::UdpSocket;
    timeout(LIMIT, async {
        let (_child, addr) = start(&["direct"]).await;
        let peer = UdpSocket::bind(LOCAL).await.unwrap();
        let (control, udp) = associate(addr).await;
        let mut frame = vec![0, 0, 0, 1, 127, 0, 0, 1];
        frame.extend(peer.local_addr().unwrap().port().to_be_bytes());
        frame.extend(b"datagram");
        let other = UdpSocket::bind(LOCAL).await.unwrap();
        other
            .send_to(&frame, udp.peer_addr().unwrap())
            .await
            .unwrap();
        frame[2] = 1;
        udp.send(&frame).await.unwrap();
        udp.send(&[0, 0]).await.unwrap();
        let mut bytes = [0; 128];
        let wait = Duration::from_millis(120);
        assert!(timeout(wait, peer.recv_from(&mut bytes)).await.is_err());
        frame[2] = 0;
        udp.send(&frame).await.unwrap();
        let (n, src) = peer.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..n], b"datagram");
        peer.send_to(&bytes[..n], src).await.unwrap();
        let n = udp.recv(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..n], &frame);
        drop(control);
        tokio::time::sleep(wait).await;
        let _ = udp.send(&frame).await;
        assert!(timeout(wait, peer.recv_from(&mut bytes)).await.is_err());
    })
    .await
    .unwrap();
}

#[cfg_attr(
    not(all(feature = "static-hy2", feature = "static-vless")),
    ignore = "run via tools/check_native.py with signed fixtures"
)]
#[tokio::test]
async fn vless_udp_fixed_destination_and_packet_boundaries() {
    timeout(LIMIT, async {
        let server = TcpListener::bind(LOCAL).await.unwrap();
        let (_child, addr) = start(&[
            "vless",
            "--plain",
            "--server",
            &server.local_addr().unwrap().to_string(),
        ])
        .await;
        let (_control, udp) = associate(addr).await;
        let head = b"\x00\x00\x00\x03\x09unit.test\x00\x35";
        let first = [head.as_slice(), b"first"].concat();
        udp.send(&first).await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        let mut hdr = [0; 32];
        peer.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0);
        assert_eq!(&hdr[1..17], &[0x11; 16]);
        assert_eq!(&hdr[17..], b"\x00\x02\x00\x35\x02\x09unit.test");
        let mut b = [0; 128];
        peer.read_exact(&mut b[..7]).await.unwrap();
        assert_eq!(&b[..7], b"\x00\x05first");
        peer.write_all(b"\x00\x01\xff\x00").await.unwrap();
        peer.write_all(b"\x05first\x00\x03two").await.unwrap();
        for data in [b"first".as_slice(), b"two"] {
            let n = udp.recv(&mut b).await.unwrap();
            assert_eq!(&b[..n], [head.as_slice(), data].concat());
        }
        udp.send(&first).await.unwrap();
        peer.read_exact(&mut b[..7]).await.unwrap();
        assert_eq!(&b[..7], b"\x00\x05first");
    })
    .await
    .unwrap();
}

fn certificate() -> (rustls::ServerConfig, NamedTempFile) {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(key.cert.pem().as_bytes()).unwrap();
    #[allow(deprecated)] // Use the same ring backend as rsteria2.
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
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
    (cfg, file)
}

#[derive(Clone, Copy)]
enum Inbound<'a> {
    Socks,
    HttpPreset(&'a str),
}

impl Inbound<'_> {
    async fn launch(
        self,
        mode: &str,
        server: &str,
        name: &str,
        ca: &NamedTempFile,
    ) -> (Child, SocketAddr) {
        let mut args = Vec::new();
        let label = match self {
            Self::Socks => {
                args.push(mode);
                "SOCKS5"
            }
            Self::HttpPreset(path) => {
                args.extend(["--preset", path]);
                "HTTP CONNECT"
            }
        };
        args.extend([
            "--server",
            server,
            "--sni",
            name,
            "--ca",
            ca.path().to_str().unwrap(),
        ]);
        start_with_label(label, &args).await
    }

    async fn connect(self, addr: SocketAddr, success: bool) -> TcpStream {
        if matches!(self, Self::Socks) {
            return socks(addr, DOMAIN, u8::from(!success)).await;
        }
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"CONNECT unit.test:443 HTTP/1.1\r\nHost: unit.test:443\r\n\r\n")
            .await
            .unwrap();
        let expected: &[u8] = if success {
            b"HTTP/1.1 200 Connection Established\r\n\r\n"
        } else {
            b"HTTP/1.1 502 Bad Gateway\r\n"
        };
        let mut reply = vec![0; expected.len()];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, expected);
        s
    }
}

async fn exchange(inbound: Inbound<'_>, addr: SocketAddr) {
    let mut s = inbound.connect(addr, true).await;
    s.write_all(b"ping").await.unwrap();
    let mut data = [0; 4];
    s.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"pong");
}

#[cfg_attr(
    not(all(feature = "static-hy2", feature = "static-vless")),
    ignore = "run via tools/check_native.py with signed fixtures"
)]
#[tokio::test]
async fn vless_tls_checks_name_and_strips_response_after_payload() {
    check_vless_tls(Inbound::Socks).await;
}

#[cfg_attr(
    not(all(feature = "static-hy2", feature = "static-vless")),
    ignore = "run via tools/check_native.py with signed fixtures"
)]
#[tokio::test]
async fn http_connect_vless_tls() {
    check_vless_tls(Inbound::HttpPreset("presets/http-vless.json")).await;
}

async fn check_vless_tls(inbound: Inbound<'_>) {
    timeout(LIMIT, async {
        let (cfg, ca) = certificate();
        let tls = TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let server = listener.local_addr().unwrap().to_string();
        for name in ["wrong.test", "localhost"] {
            let (mut child, addr) = inbound.launch("vless", &server, name, &ca).await;
            let peer = async {
                let conn = tls.accept(listener.accept().await.unwrap().0).await;
                if name != "localhost" {
                    assert!(conn.is_err());
                    return;
                }
                let mut conn = conn.unwrap();
                let mut expected = vec![0];
                expected.extend_from_slice(&[0x11; 16]);
                expected.extend_from_slice(b"\x00\x01\x01\xbb\x02\x09unit.testping");
                let mut received = vec![0; expected.len()];
                conn.read_exact(&mut received).await.unwrap();
                assert_eq!(received, expected);
                conn.write_all(&[0, 2]).await.unwrap();
                conn.write_all(b"XXpong").await.unwrap();
                conn.shutdown().await.unwrap();
            };
            tokio::join!(peer, async {
                if name == "localhost" {
                    exchange(inbound, addr).await;
                } else {
                    inbound.connect(addr, false).await;
                }
            });
            child.kill().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[cfg_attr(
    not(all(feature = "static-hy2", feature = "static-vless")),
    ignore = "run via tools/check_native.py with signed fixtures"
)]
#[tokio::test]
async fn vless_loopback_plain_ipv6_and_server_first() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let server = listener.local_addr().unwrap().to_string();
        let (_child, addr) = start(&["vless", "--server", &server, "--plain"]).await;
        let mut request = vec![5, 1, 0, 4];
        request.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        request.extend_from_slice(&443u16.to_be_bytes());
        let mut s = socks(addr, &request, 0).await;
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut header = [0; 38];
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[19..22], &[1, 187, 3]);
        assert_eq!(&header[22..], &request[4..20]);
        peer.write_all(b"\x00\x00hi").await.unwrap();
        assert_eq!(s.read_u16().await.unwrap(), u16::from_be_bytes(*b"hi"));
    })
    .await
    .unwrap();
}

#[cfg_attr(
    not(all(feature = "static-hy2", feature = "static-vless")),
    ignore = "run via tools/check_native.py with signed fixtures"
)]
#[tokio::test]
async fn hy2_http3_auth_and_tcp_over_quic() {
    check_hy2(Inbound::Socks).await;
}

#[cfg_attr(
    not(all(feature = "static-hy2", feature = "static-vless")),
    ignore = "run via tools/check_native.py with signed fixtures"
)]
#[tokio::test]
async fn http_connect_hy2_http3_auth_and_tcp_over_quic() {
    let mut preset = NamedTempFile::new().unwrap();
    preset
        .write_all(br#"{"name":"HTTP HY2","modules":["inbound.http","outbound.hy2"]}"#)
        .unwrap();
    check_hy2(Inbound::HttpPreset(preset.path().to_str().unwrap())).await;
}

async fn check_hy2(inbound: Inbound<'_>) {
    timeout(LIMIT, async {
        let (mut cfg, ca) = certificate();
        cfg.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(cfg).unwrap();
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            LOCAL.parse().unwrap(),
        )
        .unwrap();
        let server = endpoint.local_addr().unwrap().to_string();
        let (mut child, addr) = inbound.launch("hy2", &server, "localhost", &ca).await;
        let peer = async {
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
            assert_eq!(req.headers()["Hysteria-Auth"], "synthetic-auth");
            stream
                .send_response(
                    http::Response::builder()
                        .status(233)
                        .header("Hysteria-CC-RX", "auto")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.finish().await.unwrap();
            // Reject the first stream. Neither inbound may report success early,
            // and the second stream must reuse this authenticated connection.
            let (mut reject, _request) = conn.accept_bi().await.unwrap();
            reject.write_all(&[1, 0, 0]).await.unwrap();
            reject.finish().unwrap();
            let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
            let mut header = [0; 16];
            rx.read_exact(&mut header).await.unwrap();
            assert_eq!(&header, b"\x44\x01\x0dunit.test:443");
            let first = rx.read_u8().await.unwrap();
            let padding = if first < 64 {
                first as usize
            } else {
                ((first as usize & 63) << 8) | rx.read_u8().await.unwrap() as usize
            };
            rx.read_exact(&mut vec![0; padding]).await.unwrap();
            tx.write_all(&[0, 0, 0]).await.unwrap();
            let mut data = [0; 4];
            rx.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            tx.write_all(b"pong").await.unwrap();
            tx.finish().unwrap();
            tx.stopped().await.unwrap();
        };
        tokio::join!(peer, async {
            inbound.connect(addr, false).await;
            exchange(inbound, addr).await;
        });
        child.kill().await.unwrap();
    })
    .await
    .unwrap();
}
