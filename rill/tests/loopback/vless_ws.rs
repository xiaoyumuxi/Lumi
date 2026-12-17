use super::*;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        Message,
        handshake::server::{Request, Response},
    },
};

const PATH: &str = "/private%20path?token=synthetic";
const HOST: &str = "edge.test:8443";

#[tokio::test]
async fn rejects_invalid_options_without_echoing_path() {
    timeout(LIMIT, async {
        for args in [
            vec!["--ws-host", HOST],
            vec!["--ws-path", PATH],
            vec!["--ws-host", HOST, "--ws-path-env"],
            vec!["--ws-host", HOST, "--ws-path-env", "--ws-path", PATH],
            vec!["--ws-host", HOST, "--ws-path", PATH, "--plain"],
            vec!["--ws-host", "edge.test\r\nX: bad", "--ws-path", PATH],
            vec!["--ws-host", "user@edge.test", "--ws-path", PATH],
            vec!["--ws-host", "edge.test/path", "--ws-path", PATH],
            vec!["--ws-host", HOST, "--ws-path", "relative"],
            vec!["--ws-host", HOST, "--ws-path", "/bad fragment"],
            vec!["--ws-host", HOST, "--ws-path", "/bad#fragment"],
            vec!["--ws-host", HOST, "--ws-path", "/bad\r\nX: bad"],
        ] {
            let out = command()
                .env_remove("RILL_WS_PATH")
                .args(["vless", "--server", "127.0.0.1:443"])
                .args(args)
                .output()
                .await
                .unwrap();
            assert_eq!(out.status.code(), Some(2));
            assert!(!String::from_utf8_lossy(&out.stderr).contains(PATH));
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
async fn verified_upgrade_binary_relay_and_close() {
    timeout(LIMIT, async {
        let (cfg, ca) = certificate();
        let tls = TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let server = listener.local_addr().unwrap().to_string();
        for (name, from_env) in [
            ("wrong.test", false),
            ("localhost", false),
            ("localhost", true),
        ] {
            let mut cmd = command();
            let mut args = vec![
                "vless",
                "--server",
                &server,
                "--sni",
                name,
                "--ca",
                ca.path().to_str().unwrap(),
                "--ws-host",
                HOST,
            ];
            if from_env {
                cmd.env("RILL_WS_PATH", PATH);
                args.push("--ws-path-env");
            } else {
                cmd.env_remove("RILL_WS_PATH");
                args.extend(["--ws-path", PATH]);
            }
            let (mut child, addr) = start_command(cmd, "SOCKS5", &args).await;
            drop(socks(addr, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0], 7).await);
            let payload: Vec<_> = (0..100_000).map(|i| (i % 251) as u8).collect();
            let peer = async {
                let conn = tls.accept(listener.accept().await.unwrap().0).await;
                if name != "localhost" {
                    assert!(conn.is_err());
                    return;
                }
                let conn = conn.unwrap();
                assert_eq!(conn.get_ref().1.server_name(), Some(name));
                let mut ws = accept_hdr_async(conn, |req: &Request, res: Response| {
                    assert_eq!(req.headers()["host"], HOST);
                    assert_eq!(req.uri().path_and_query().unwrap().as_str(), PATH);
                    Ok(res)
                })
                .await
                .unwrap();
                let mut expected = vec![0];
                expected.extend_from_slice(&[0x11; 16]);
                expected.extend_from_slice(b"\x00\x01\x01\xbb\x02\x09unit.test");
                assert_eq!(ws.next().await.unwrap().unwrap(), Message::binary(expected));
                assert_eq!(
                    ws.next().await.unwrap().unwrap(),
                    Message::binary(b"ping".to_vec())
                );
                ws.send(Message::binary(vec![0])).await.unwrap();
                ws.send(Message::binary(vec![])).await.unwrap();
                ws.send(Message::Ping(vec![42].into())).await.unwrap();
                assert_eq!(
                    ws.next().await.unwrap().unwrap(),
                    Message::Pong(vec![42].into())
                );
                ws.send(Message::Pong(vec![17].into())).await.unwrap();
                ws.send(Message::binary(b"\x02XXpong".to_vec()))
                    .await
                    .unwrap();
                let mut upload = Vec::new();
                while upload.len() < payload.len() {
                    let Message::Binary(bytes) = ws.next().await.unwrap().unwrap() else {
                        panic!("expected binary upload")
                    };
                    upload.extend_from_slice(&bytes);
                }
                assert_eq!(upload, payload);
                ws.send(Message::binary(upload)).await.unwrap();
                if !from_env {
                    ws.close(None).await.unwrap();
                }
                assert!(matches!(
                    ws.next().await.unwrap().unwrap(),
                    Message::Close(_)
                ));
                if from_env {
                    ws.flush().await.unwrap();
                }
            };
            tokio::join!(peer, async {
                let mut client = socks(addr, DOMAIN, u8::from(name != "localhost")).await;
                if name != "localhost" {
                    return;
                }
                client.write_all(b"ping").await.unwrap();
                let mut reply = [0; 4];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"pong");
                client.write_all(&payload).await.unwrap();
                let mut echo = vec![0; payload.len()];
                client.read_exact(&mut echo).await.unwrap();
                assert_eq!(echo, payload);
                if from_env {
                    client.shutdown().await.unwrap();
                }
                assert_eq!(client.read(&mut reply).await.unwrap(), 0);
            });
            child.kill().await.unwrap();
        }
    })
    .await
    .unwrap();
}
