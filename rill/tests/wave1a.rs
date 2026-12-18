use rill::Target;
use serde_json::{Value, json};
use std::{net::SocketAddr, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{sleep, timeout},
};

const UUID: &str = "11111111-1111-1111-1111-111111111111";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn spawn_vless_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut head = [0u8; 17];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut addons_len = [0u8; 1];
                if stream.read_exact(&mut addons_len).await.is_err() {
                    return;
                }
                if addons_len[0] > 0 {
                    let mut skip = vec![0u8; addons_len[0] as usize];
                    if stream.read_exact(&mut skip).await.is_err() {
                        return;
                    }
                }
                let mut fixed = [0u8; 4];
                if stream.read_exact(&mut fixed).await.is_err() {
                    return;
                }
                match fixed[3] {
                    1 => {
                        let mut b = [0u8; 4];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                    }
                    2 => {
                        let mut len = [0u8; 1];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut domain = vec![0u8; len[0] as usize];
                        if stream.read_exact(&mut domain).await.is_err() {
                            return;
                        }
                    }
                    3 => {
                        let mut b = [0u8; 16];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
                if stream.write_all(&[0, 0]).await.is_err() {
                    return;
                }
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}

struct Running {
    child: Child,
    ipc: SocketAddr,
    api: SocketAddr,
    proxy: SocketAddr,
    drain: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn shutdown(&mut self) -> std::process::ExitStatus {
        let _ = http(self.ipc, "POST", "/internal/shutdown", None).await;
        let status = timeout(Duration::from_secs(3), self.child.wait())
            .await
            .expect("rill did not exit after shutdown")
            .unwrap();
        self.drain.abort();
        status
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        self.drain.abort();
    }
}

async fn spawn_lumi(
    node_args: Vec<String>,
    extra: Vec<String>,
    pool_json: Option<String>,
) -> Running {
    let ipc: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let api: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rill"));
    cmd.kill_on_drop(true);
    cmd.env("RILL_VLESS_UUID", UUID).env("RILL_LUMI_NODE", "A");
    cmd.arg("--listen")
        .arg("127.0.0.1:0")
        .arg("--inbound")
        .arg("mixed")
        .arg("--lumi-ipc")
        .arg(ipc.to_string())
        .arg("--lumi-api")
        .arg(api.to_string());
    for arg in extra {
        cmd.arg(arg);
    }
    if pool_json.is_some() {
        cmd.arg("--lumi-pool-stdin");
        cmd.stdin(Stdio::piped());
    } else {
        for arg in node_args {
            cmd.arg(arg);
        }
    }
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(raw) = pool_json {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(raw.as_bytes()).await.unwrap();
        drop(stdin);
    }
    let mut reader = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    let n = timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("startup timed out")
        .unwrap();
    assert!(n > 0, "rill exited before listening");
    let proxy: SocketAddr = line
        .trim()
        .strip_prefix("Mixed listening on ")
        .unwrap_or_else(|| panic!("unexpected startup line: {line:?}"))
        .parse()
        .unwrap();
    let drain = tokio::spawn(async move {
        let mut sink = String::new();
        loop {
            sink.clear();
            match reader.read_line(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
    // Control listeners bind asynchronously just after the mixed listener.
    timeout(Duration::from_secs(3), async {
        loop {
            if TcpStream::connect(ipc).await.is_ok() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("control port did not open");
    Running {
        child,
        ipc,
        api,
        proxy,
        drain,
    }
}

async fn http(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    if let Some(body) = body {
        raw.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
    } else {
        raw.push_str("\r\n");
    }
    stream.write_all(raw.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8(response).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap())
}

async fn socks_connect(proxy: SocketAddr, target: &str) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    let target: Target = Target::from_address(target).unwrap();
    let request = target.packet([5, 1, 0], &[]);
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..2], &[5, 0]);
    stream
}

async fn echo_roundtrip(stream: &mut TcpStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    let mut reply = vec![0u8; payload.len()];
    timeout(Duration::from_secs(3), stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, payload);
}

async fn wait_active(addr: SocketAddr, expected: usize) {
    timeout(Duration::from_secs(3), async {
        loop {
            let (_, snapshot) = http(addr, "GET", "/internal/connections", None).await;
            if snapshot["activeCount"] == expected {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shards_track_exact_tcp_bytes_and_graceful_shutdown() {
    timeout(Duration::from_secs(15), async {
        let (vless_addr, vless_server) = spawn_vless_echo().await;
        let mut running = spawn_lumi(
            vec![
                "vless".into(),
                "--server".into(),
                vless_addr.to_string(),
                "--plain".into(),
            ],
            vec!["--shards".into(), "4".into()],
            None,
        )
        .await;
        let (status, health) = http(running.ipc, "GET", "/internal/health", None).await;
        assert_eq!(status, 200);
        assert_eq!(health["shards"], 4);
        assert_eq!(health["poolSize"], 1);
        assert_eq!(health["selectedNode"], "A");
        assert_eq!(health["uploadTotal"], 0);
        assert_eq!(health["downloadTotal"], 0);
        assert_eq!(health["activeConnections"], 0);

        let mut connections = Vec::new();
        for i in 0..4 {
            let mut stream = socks_connect(running.proxy, "127.0.0.1:80").await;
            let payload = format!("ping-{i}");
            echo_roundtrip(&mut stream, payload.as_bytes()).await;
            connections.push(stream);
        }
        let (_, snapshot) = http(running.ipc, "GET", "/internal/connections", None).await;
        assert_eq!(snapshot["activeCount"], 4);
        assert_eq!(snapshot["shards"], 4);
        assert_eq!(snapshot["uploadTotal"], 24);
        assert_eq!(snapshot["downloadTotal"], 24);
        let entries = snapshot["connections"].as_array().unwrap();
        assert_eq!(entries.len(), 4);
        for entry in entries {
            assert_eq!(entry["network"], "tcp");
            assert_eq!(entry["outbound"], "A");
            assert_eq!(entry["rule"], "default");
            assert_eq!(entry["upload"], 6);
            assert_eq!(entry["download"], 6);
            assert_eq!(entry["target"], "127.0.0.1:80");
            assert!(entry["startedAtMs"].is_u64());
        }
        let (_, health) = http(running.ipc, "GET", "/internal/health", None).await;
        assert_eq!(health["uploadTotal"], 24);
        assert_eq!(health["downloadTotal"], 24);
        assert_eq!(health["activeConnections"], 4);
        drop(connections);
        wait_active(running.ipc, 0).await;
        let exit = running.shutdown().await;
        assert!(exit.success());
        vless_server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pool_stdin_hot_switch_preserves_existing_connections() {
    timeout(Duration::from_secs(15), async {
        let (vless_addr, vless_server) = spawn_vless_echo().await;
        let node_args = json!(["vless", "--server", vless_addr.to_string(), "--plain"]);
        let pool_json = json!({
            "primary": "A",
            "nodes": [
                {"name": "A", "args": node_args, "env": [["RILL_VLESS_UUID", UUID]]},
                {"name": "B", "args": node_args, "env": [["RILL_VLESS_UUID", UUID]]}
            ]
        })
        .to_string();
        let mut running =
            spawn_lumi(vec![], vec!["--shards".into(), "2".into()], Some(pool_json)).await;
        let (_, health) = http(running.ipc, "GET", "/internal/health", None).await;
        assert_eq!(health["poolSize"], 2);
        assert_eq!(health["selectedNode"], "A");
        assert_eq!(health["shards"], 2);
        let (_, proxies) = http(running.api, "GET", "/proxies", None).await;
        assert_eq!(proxies["proxies"]["GLOBAL"]["all"], json!(["A", "B"]));
        assert_eq!(proxies["proxies"]["A"]["type"], "VLESS");
        assert_eq!(proxies["proxies"]["B"]["udp"], true);
        assert_eq!(proxies["proxies"]["A"]["history"], json!([]));

        let mut conn1 = socks_connect(running.proxy, "127.0.0.1:80").await;
        echo_roundtrip(&mut conn1, b"one").await;
        let (_, snapshot) = http(running.ipc, "GET", "/internal/connections", None).await;
        let entries = snapshot["connections"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["outbound"], "A");
        let id1 = entries[0]["id"].as_u64().unwrap();

        let (status, selected) = http(
            running.ipc,
            "POST",
            "/internal/select",
            Some(r#"{"group":"GLOBAL","name":"B"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(selected["ok"], true);
        assert_eq!(selected["group"], "GLOBAL");
        assert_eq!(selected["now"], "B");
        let (_, health) = http(running.ipc, "GET", "/internal/health", None).await;
        assert_eq!(health["selectedNode"], "B");

        let mut conn2 = socks_connect(running.proxy, "127.0.0.1:80").await;
        echo_roundtrip(&mut conn2, b"two").await;
        let (_, snapshot) = http(running.ipc, "GET", "/internal/connections", None).await;
        let entries = snapshot["connections"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        let first = entries
            .iter()
            .find(|entry| entry["id"].as_u64() == Some(id1))
            .unwrap();
        assert_eq!(first["outbound"], "A");
        let second = entries
            .iter()
            .find(|entry| entry["id"].as_u64() != Some(id1))
            .unwrap();
        assert_eq!(second["outbound"], "B");
        let id2 = second["id"].as_u64().unwrap();

        // The established connection stays on node A and keeps flowing.
        echo_roundtrip(&mut conn1, b"still-A").await;
        echo_roundtrip(&mut conn2, b"still-B").await;

        let (status, switched) = http(
            running.api,
            "PUT",
            "/proxies/GLOBAL",
            Some(r#"{"name":"A"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(switched["now"], "A");
        let (_, health) = http(running.ipc, "GET", "/internal/health", None).await;
        assert_eq!(health["selectedNode"], "A");

        let (status, closed) = http(
            running.ipc,
            "DELETE",
            &format!("/internal/connections/{id1}"),
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(closed["closed"], true);
        let mut byte = [0u8; 1];
        let n = timeout(Duration::from_secs(2), conn1.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        // Closing one connection never interrupts the other.
        echo_roundtrip(&mut conn2, b"ok-B").await;
        let (_, snapshot) = http(running.ipc, "GET", "/internal/connections", None).await;
        let entries = snapshot["connections"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["id"], id2);
        assert_eq!(entries[0]["outbound"], "B");
        assert_eq!(entries[0]["upload"], 14);
        assert_eq!(entries[0]["download"], 14);

        let (status, closed) = http(running.api, "DELETE", "/connections", None).await;
        assert_eq!(status, 200);
        assert_eq!(closed["closed"], 1);
        wait_active(running.ipc, 0).await;
        let (_, health) = http(running.ipc, "GET", "/internal/health", None).await;
        assert_eq!(health["uploadTotal"], 24);
        assert_eq!(health["downloadTotal"], 24);
        let exit = running.shutdown().await;
        assert!(exit.success());
        vless_server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ipc_security_validation_api_parity_and_cli_guards() {
    timeout(Duration::from_secs(15), async {
        let (vless_addr, vless_server) = spawn_vless_echo().await;
        let mut running = spawn_lumi(
            vec![
                "vless".into(),
                "--server".into(),
                vless_addr.to_string(),
                "--plain".into(),
            ],
            vec!["--shards".into(), "auto".into()],
            None,
        )
        .await;
        let (_, health) = http(running.ipc, "GET", "/internal/health", None).await;
        let shards = health["shards"].as_u64().unwrap();
        assert!((1..=4).contains(&shards));
        assert_eq!(health["poolSize"], 1);

        for body in [
            r#"{"name":"A","url":"http://example.com/"}"#,
            r#"{"name":"A","url":"https://127.0.0.1/"}"#,
            r#"{"name":"A","url":"https://localhost/"}"#,
            r#"{"name":"A","url":"https://user@example.com/"}"#,
            r#"{"name":"missing","url":"https://example.com/"}"#,
            r#"{"name":"A","timeoutMs":0}"#,
        ] {
            let (status, _) = http(running.ipc, "POST", "/internal/delay", Some(body)).await;
            assert_eq!(status, 400, "{body}");
        }
        let (status, delays) = http(
            running.ipc,
            "POST",
            "/internal/delays",
            Some(r#"{"names":["A"],"url":"http://example.com/"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(delays["results"][0]["node"], "A");
        assert_eq!(delays["results"][0]["ok"], false);
        assert_eq!(delays["results"][0]["error"], "invalid url");

        for body in [
            r#"{"name":"missing"}"#,
            r#"{"group":"missing","name":"A"}"#,
            "{}",
            "not json",
        ] {
            let (status, _) = http(running.ipc, "POST", "/internal/select", Some(body)).await;
            assert_eq!(status, 400, "{body}");
        }
        let (status, selected) = http(
            running.ipc,
            "POST",
            "/internal/select",
            Some(r#"{"name":"A"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(selected["group"], "GLOBAL");
        assert_eq!(selected["now"], "A");

        let (status, _) = http(running.ipc, "DELETE", "/internal/connections/nope", None).await;
        assert_eq!(status, 400);
        let (status, closed) = http(running.ipc, "DELETE", "/internal/connections/42", None).await;
        assert_eq!(status, 200);
        assert_eq!(closed["closed"], false);

        let (status, proxies) = http(running.api, "GET", "/proxies", None).await;
        assert_eq!(status, 200);
        assert_eq!(proxies["proxies"]["GLOBAL"]["now"], "A");
        assert_eq!(proxies["proxies"]["A"]["name"], "A");
        assert_eq!(proxies["proxies"]["A"]["history"], json!([]));
        let (status, proxy) = http(running.api, "GET", "/proxies/GLOBAL", None).await;
        assert_eq!(status, 200);
        assert_eq!(proxy["now"], "A");
        let (status, _) = http(running.api, "GET", "/proxies/missing", None).await;
        assert_eq!(status, 404);
        let (status, switched) = http(
            running.api,
            "PUT",
            "/proxies/GLOBAL",
            Some(r#"{"name":"A"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(switched["ok"], true);
        let (status, _) = http(
            running.api,
            "PUT",
            "/proxies/GLOBAL",
            Some(r#"{"name":"missing"}"#),
        )
        .await;
        assert_eq!(status, 400);
        let (status, connections) = http(running.api, "GET", "/connections", None).await;
        assert_eq!(status, 200);
        assert_eq!(connections["activeCount"], 0);
        let (status, _) = http(running.api, "GET", "/internal/health", None).await;
        assert_eq!(status, 501);
        let (status, _) = http(running.api, "POST", "/internal/select", Some("{}")).await;
        assert_eq!(status, 501);
        let exit = running.shutdown().await;
        assert!(exit.success());
        vless_server.abort();

        // CLI guards: shard bounds, duplicates, and malformed pool input.
        for args in [
            vec!["--shards", "0", "direct"],
            vec!["--shards", "65", "direct"],
            vec!["--shards", "nope", "direct"],
            vec!["--shards", "2", "--shards", "2", "direct"],
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_rill"))
                .args(&args)
                .output()
                .await
                .unwrap();
            assert_eq!(out.status.code(), Some(2), "{args:?}");
        }
        let mut bad_pool = Command::new(env!("CARGO_BIN_EXE_rill"))
            .args([
                "--listen",
                "127.0.0.1:0",
                "--inbound",
                "mixed",
                "--lumi-pool-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = bad_pool.stdin.take().unwrap();
            stdin.write_all(b"not json").await.unwrap();
        }
        let out = timeout(Duration::from_secs(3), bad_pool.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
    })
    .await
    .unwrap();
}
