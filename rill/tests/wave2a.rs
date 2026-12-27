use rill::{
    Target,
    router::{RrsBuilder, encode_base64},
};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, Command},
    time::{sleep, timeout},
};

// Preserve live TCP flows across rule updates even without static Direct.
const TCP_ROUTE: &str = if cfg!(feature = "static-direct") {
    "DIRECT"
} else {
    "A"
};

#[path = "support/echo.rs"]
mod echo;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn spawn_tcp_echo() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = accepts.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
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
    (addr, accepts, handle)
}

async fn spawn_udp_echo(exclude: &[u16]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    loop {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        if exclude.contains(&addr.port()) {
            continue;
        }
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let _ = socket.send_to(&buf[..n], from).await;
            }
        });
        return (addr, handle);
    }
}

async fn spawn_udp_sink(
    exclude: &[u16],
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    loop {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        if exclude.contains(&addr.port()) {
            continue;
        }
        let count = Arc::new(AtomicUsize::new(0));
        let counter = count.clone();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while socket.recv_from(&mut buf).await.is_ok() {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        return (addr, count, handle);
    }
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

async fn spawn_lumi(pool_json: String, extra: Vec<String>) -> Running {
    let ipc: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let api: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rill"));
    cmd.kill_on_drop(true);
    cmd.env("RILL_VLESS_UUID", echo::UUID)
        .env("RILL_LUMI_NODE", "A");
    cmd.arg("--listen")
        .arg("127.0.0.1:0")
        .arg("--inbound")
        .arg("mixed")
        .arg("--lumi-ipc")
        .arg(ipc.to_string())
        .arg("--lumi-api")
        .arg(api.to_string())
        .arg("--lumi-pool-stdin");
    for arg in extra {
        cmd.arg(arg);
    }
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(pool_json.as_bytes()).await.unwrap();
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
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body).unwrap()
    };
    (status, value)
}

async fn socks_connect_code(proxy: SocketAddr, target: &str) -> (TcpStream, u8) {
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
    assert_eq!(reply[0], 5);
    (stream, reply[1])
}

async fn socks_connect(proxy: SocketAddr, target: &str) -> TcpStream {
    let (stream, code) = socks_connect_code(proxy, target).await;
    assert_eq!(code, 0, "SOCKS connect to {target} failed with {code}");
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

async fn socks_udp_associate(proxy: SocketAddr) -> (TcpStream, SocketAddr, UdpSocket) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    stream
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 5);
    assert_eq!(head[1], 0);
    assert_eq!(head[3], 1);
    let mut addr = [0u8; 6];
    stream.read_exact(&mut addr).await.unwrap();
    let ip = std::net::Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
    let port = u16::from_be_bytes([addr[4], addr[5]]);
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    (stream, SocketAddr::new(ip.into(), port), udp)
}

fn udp_packet(target: &str, payload: &[u8]) -> Vec<u8> {
    Target::from_address(target)
        .unwrap()
        .packet([0, 0, 0], payload)
}

async fn connections(ipc: SocketAddr) -> Vec<Value> {
    let (status, snapshot) = http(ipc, "GET", "/internal/connections", None).await;
    assert_eq!(status, 200);
    snapshot["connections"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

async fn wait_for_new_connection(ipc: SocketAddr, known: &[u64]) -> Value {
    timeout(Duration::from_secs(3), async {
        loop {
            let entries = connections(ipc).await;
            if let Some(entry) = entries
                .iter()
                .find(|entry| !known.contains(&entry["id"].as_u64().unwrap_or(0)))
            {
                return entry.clone();
            }
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap()
}

async fn known_ids(ipc: SocketAddr) -> Vec<u64> {
    connections(ipc)
        .await
        .iter()
        .filter_map(|entry| entry["id"].as_u64())
        .collect()
}

async fn http_connect_status(proxy: SocketAddr, target: &str) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = [0u8; 128];
    let n = timeout(Duration::from_secs(3), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .unwrap()
        .to_string()
}

fn pool_document(echo_addr: SocketAddr, rules: Value, rule_sets: Option<Value>) -> String {
    let mut routing = json!({
        "mode": "rule",
        "rules": rules,
    });
    if let Some(sets) = rule_sets {
        routing["ruleSets"] = sets;
    }
    json!({
        "primary": "A",
        "nodes": [
            echo::node("A", echo_addr),
            echo::node("B", echo_addr),
        ],
        "groups": [
            {"name": "Auto", "kind": "UrlTest", "all": ["A", "B"]},
        ],
        "routing": routing,
    })
    .to_string()
}

#[tokio::test]
async fn rule_mode_tcp_udp_match_rule_set_and_hot_mode_switch() {
    timeout(Duration::from_secs(25), async {
        let (echo_addr, echo_server) = echo::spawn().await;
        let (tcp_addr, tcp_accepts, tcp_server) = spawn_tcp_echo().await;
        let (udp_echo_addr, udp_echo_server) = spawn_udp_echo(&[tcp_addr.port()]).await;
        let (udp_reject_addr, reject_hits, reject_server) =
            spawn_udp_sink(&[tcp_addr.port(), udp_echo_addr.port()]).await;
        let endpoint = loop {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            if socket.local_addr().unwrap().port() != tcp_addr.port() {
                break socket;
            }
        };
        let udp_node_addr = endpoint.local_addr().unwrap();
        let udp_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();

        // RRS rule set: exact domain set.test + IPv4 127.0.0.1/32.
        let mut builder = RrsBuilder::new();
        builder.add_domain("set.test").unwrap();
        builder.add_ip_cidr("127.0.0.1/32").unwrap();
        let rrs = builder.compile().unwrap();
        let rule_set = encode_base64(&rrs);

        let rules = json!([
            {"type": "DOMAIN", "payload": "blocked.test", "target": "REJECT"},
            {"type": "DOMAIN", "payload": "localhost", "target": TCP_ROUTE},
            {"type": "DOMAIN-SUFFIX", "payload": "node.test", "target": "Auto"},
            {"type": "DST-PORT", "payload": udp_echo_addr.port().to_string(), "target": "DIRECT"},
            {"type": "DST-PORT", "payload": udp_reject_addr.port().to_string(), "target": "REJECT"},
            {"type": "DST-PORT", "payload": udp_node_addr.port().to_string(), "target": "B"},
            {"type": "RULE-SET", "payload": "cn", "target": TCP_ROUTE}
        ]);
        let pool = pool_document(echo_addr, rules, Some(json!({"cn": rule_set})));
        let mut pool: Value = serde_json::from_str(&pool).unwrap();
        pool["nodes"][1] = echo::node("B", udp_proxy.local_addr().unwrap());
        let mut running = spawn_lumi(pool.to_string(), vec!["--shards".into(), "2".into()]).await;

        let (status, health) = http(running.ipc, "GET", "/internal/health", None).await;
        assert_eq!(status, 200);
        assert_eq!(health["mode"], "rule");
        assert_eq!(health["ruleCount"], 7);
        let (status, configs) = http(running.api, "GET", "/configs", None).await;
        assert_eq!(status, 200);
        assert_eq!(configs["mode"], "rule");
        let (status, rules_json) = http(running.api, "GET", "/rules", None).await;
        assert_eq!(status, 200);
        assert_eq!(rules_json["mode"], "rule");
        let described = rules_json["rules"].as_array().unwrap();
        assert_eq!(described.len(), 7);
        assert_eq!(described[0]["type"], "DOMAIN");
        assert_eq!(described[0]["target"], "REJECT");
        assert_eq!(described[6]["type"], "RULE-SET");
        assert_eq!(described[6]["payload"], "cn");

        // /internal/rules/match exercises the compiled plan.
        let (status, matched) = http(
            running.ipc,
            "POST",
            "/internal/rules/match",
            Some(r#"{"target":"node.test:443"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(matched["mode"], "rule");
        assert_eq!(matched["matched"], true);
        assert_eq!(matched["ruleIndex"], 2);
        assert_eq!(matched["rule"], "DOMAIN-SUFFIX,node.test");
        assert_eq!(matched["action"], "Auto");
        assert_eq!(matched["resolvedOutbound"], "A");
        assert_eq!(matched["target"], "node.test:443");

        let (_, matched) = http(
            running.ipc,
            "POST",
            "/internal/rules/match",
            Some(r#"{"target":"blocked.test:80"}"#),
        )
        .await;
        assert_eq!(matched["matched"], true);
        assert_eq!(matched["action"], "REJECT");
        assert_eq!(matched["resolvedOutbound"], Value::Null);

        let (_, matched) = http(
            running.ipc,
            "POST",
            "/internal/rules/match",
            Some(r#"{"target":"set.test:443"}"#),
        )
        .await;
        assert_eq!(matched["ruleIndex"], 6);
        assert_eq!(matched["rule"], "RULE-SET,cn");
        assert_eq!(matched["action"], TCP_ROUTE);
        assert_eq!(matched["resolvedOutbound"], TCP_ROUTE);

        let (_, matched) = http(
            running.ipc,
            "POST",
            "/internal/rules/match",
            Some(r#"{"target":"unknown.test:443","network":"tcp"}"#),
        )
        .await;
        assert_eq!(matched["matched"], false);
        assert_eq!(matched["ruleIndex"], Value::Null);
        assert_eq!(matched["rule"], "MATCH");
        assert_eq!(matched["action"], "GLOBAL");
        assert_eq!(matched["resolvedOutbound"], "A");

        let udp_target = format!("x.test:{}", udp_echo_addr.port());
        let (_, matched) = http(
            running.ipc,
            "POST",
            "/internal/rules/match",
            Some(&json!({"target": udp_target, "network": "udp"}).to_string()),
        )
        .await;
        assert_eq!(matched["ruleIndex"], 3);
        assert_eq!(matched["action"], "DIRECT");

        for bad in [
            r#"{"target":"bad target"}"#,
            r#"{"target":"example.com:443","network":"icmp"}"#,
            r#"{}"#,
        ] {
            let (status, _) = http(running.ipc, "POST", "/internal/rules/match", Some(bad)).await;
            assert_eq!(status, 400, "{bad}");
        }

        // TCP: domain rule.
        let known = known_ids(running.ipc).await;
        let mut live_before =
            socks_connect(running.proxy, &format!("localhost:{}", tcp_addr.port())).await;
        echo_roundtrip(&mut live_before, b"via-domain-direct").await;
        let entry = wait_for_new_connection(running.ipc, &known).await;
        assert_eq!(entry["network"], "tcp");
        assert_eq!(entry["outbound"], TCP_ROUTE);
        assert_eq!(entry["rule"], "DOMAIN,localhost");
        assert_eq!(entry["target"], format!("localhost:{}", tcp_addr.port()));

        // TCP: IP via RULE-SET.
        let known = known_ids(running.ipc).await;
        let mut via_set =
            socks_connect(running.proxy, &format!("127.0.0.1:{}", tcp_addr.port())).await;
        echo_roundtrip(&mut via_set, b"via-rule-set").await;
        let entry = wait_for_new_connection(running.ipc, &known).await;
        assert_eq!(entry["outbound"], TCP_ROUTE);
        assert_eq!(entry["rule"], "RULE-SET,cn");

        // TCP: REJECT -> SOCKS code 2 and HTTP 403.
        let (_, code) = socks_connect_code(running.proxy, "blocked.test:80").await;
        assert_eq!(code, 2);
        let line = http_connect_status(running.proxy, "blocked.test:443").await;
        assert!(line.starts_with("HTTP/1.1 403"), "{line}");

        // TCP: policy group resolves to node A.
        let known = known_ids(running.ipc).await;
        let mut via_node = socks_connect(running.proxy, "node.test:80").await;
        echo_roundtrip(&mut via_node, b"via-node").await;
        let entry = wait_for_new_connection(running.ipc, &known).await;
        assert_eq!(entry["outbound"], "A");
        assert_eq!(entry["rule"], "DOMAIN-SUFFIX,node.test");

        // HTTP CONNECT to node outbound works too.
        let known = known_ids(running.ipc).await;
        let mut http_stream = TcpStream::connect(running.proxy).await.unwrap();
        http_stream
            .write_all(b"CONNECT node.test:80 HTTP/1.1\r\nHost: node.test:80\r\n\r\n")
            .await
            .unwrap();
        let mut head = [0u8; 39];
        timeout(Duration::from_secs(3), http_stream.read_exact(&mut head))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
        echo_roundtrip(&mut http_stream, b"http-via-node").await;
        let entry = wait_for_new_connection(running.ipc, &known).await;
        assert_eq!(entry["outbound"], "A");

        // One association splits DIRECT, REJECT and a non-primary node.
        let (control, relay, udp) = socks_udp_associate(running.proxy).await;
        let known = known_ids(running.ipc).await;
        let echo_target = format!("127.0.0.1:{}", udp_echo_addr.port());
        udp.send_to(&udp_packet(&echo_target, b"hello-udp"), relay)
            .await
            .unwrap();
        let mut buf = [0u8; 2048];
        if cfg!(feature = "static-direct") {
            let (n, _) = timeout(Duration::from_secs(3), udp.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let (_, payload) = rill::socks::datagram(&buf[..n]).unwrap();
            assert_eq!(payload, b"hello-udp");
            let entry = wait_for_new_connection(running.ipc, &known).await;
            assert_eq!(entry["network"], "udp");
            assert_eq!(entry["outbound"], "DIRECT");
            assert_eq!(entry["rule"], format!("DST-PORT,{}", udp_echo_addr.port()));
            assert_eq!(entry["upload"], 9);
            assert_eq!(entry["download"], 9);
        } else {
            assert!(
                timeout(Duration::from_millis(400), udp.recv_from(&mut buf))
                    .await
                    .is_err(),
                "unavailable Direct must drop UDP"
            );
        }

        let reject_target = format!("127.0.0.1:{}", udp_reject_addr.port());
        udp.send_to(&udp_packet(&reject_target, b"drop-me"), relay)
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(400), udp.recv_from(&mut buf))
                .await
                .is_err(),
            "rejected UDP target responded"
        );
        assert_eq!(reject_hits.load(Ordering::SeqCst), 0);

        let node_target = format!("127.0.0.1:{}", udp_node_addr.port());
        let known = known_ids(running.ipc).await;
        let request = udp_packet(&node_target, b"node-udp");
        udp.send_to(&request, relay).await.unwrap();
        if cfg!(feature = "static-vless") {
            // Terminate the real VLESS stream at B, then relay to a separate
            // UDP endpoint. An echo at A or a direct send must not pass.
            let (mut stream, _) = udp_proxy.accept().await.unwrap();
            let mut header = [0; 26];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[1..17], &[0x11; 16]);
            assert_eq!(&header[17..19], &[0, 2]);
            assert_eq!(&header[19..21], &udp_node_addr.port().to_be_bytes());
            assert_eq!(&header[21..], &[1, 127, 0, 0, 1]);
            let egress = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let n = stream.read_u16().await.unwrap() as usize;
            assert_eq!(n, 8);
            stream.read_exact(&mut buf[..n]).await.unwrap();
            egress.send_to(&buf[..n], udp_node_addr).await.unwrap();
            let (n, peer) = endpoint.recv_from(&mut buf).await.unwrap();
            assert_eq!(peer, egress.local_addr().unwrap());
            assert_eq!(&buf[..n], b"node-udp");
            stream.write_all(&[0, 0]).await.unwrap();
            for reply in [b"one", b"two"] {
                endpoint.send_to(reply, peer).await.unwrap();
                let (n, from) = egress.recv_from(&mut buf).await.unwrap();
                assert_eq!(from, udp_node_addr);
                stream.write_u16(n as u16).await.unwrap();
                stream.write_all(&buf[..n]).await.unwrap();
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                assert_eq!(from, relay);
                assert_eq!(&buf[..n], udp_packet(&node_target, reply));
            }
            let entry = wait_for_new_connection(running.ipc, &known).await;
            assert_eq!(entry["outbound"], "B");
            assert_eq!(entry["upload"], 8);
            assert_eq!(entry["download"], 6);
        } else {
            // The module-only fixture uses a TCP-only SOCKS5 outbound.
            assert!(
                timeout(Duration::from_millis(400), udp.recv_from(&mut buf))
                    .await
                    .is_err()
            );
        }
        assert!(
            timeout(Duration::from_millis(150), endpoint.recv_from(&mut buf))
                .await
                .is_err(),
            "unexpected direct UDP delivery"
        );

        // Hot switch mode: rule -> direct -> global -> rule, preserving rules
        // and never interrupting the established connection.
        let known_before_direct = known_ids(running.ipc).await;
        let (status, body) = http(
            running.ipc,
            "POST",
            "/internal/mode",
            Some(r#"{"mode":"direct"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body, json!({"ok": true, "mode": "direct"}));
        let (_, health) = http(running.ipc, "GET", "/internal/health", None).await;
        assert_eq!(health["mode"], "direct");
        assert_eq!(health["ruleCount"], 7);
        echo_roundtrip(&mut live_before, b"still-alive-direct").await;

        let target = format!("localhost:{}", tcp_addr.port());
        let direct_mode = if cfg!(feature = "static-direct") {
            let known = known_ids(running.ipc).await;
            let mut stream = socks_connect(running.proxy, &target).await;
            echo_roundtrip(&mut stream, b"mode-direct").await;
            let entry = wait_for_new_connection(running.ipc, &known).await;
            assert_eq!(entry["outbound"], "DIRECT");
            assert_eq!(entry["rule"], "DIRECT");
            Some(stream)
        } else {
            let (_, code) = socks_connect_code(running.proxy, &target).await;
            assert_eq!(code, 7, "unavailable Direct must fail closed");
            None
        };
        let (_, matched) = http(
            running.ipc,
            "POST",
            "/internal/rules/match",
            Some(r#"{"target":"blocked.test:443"}"#),
        )
        .await;
        assert_eq!(matched["mode"], "direct");
        assert_eq!(matched["matched"], false);
        assert_eq!(matched["rule"], "DIRECT");
        assert_eq!(matched["action"], "DIRECT");

        let (status, body) = http(
            running.ipc,
            "POST",
            "/internal/mode",
            Some(r#"{"mode":"global"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["mode"], "global");
        echo_roundtrip(&mut live_before, b"still-alive-global").await;
        let (_, health) = http(running.ipc, "GET", "/internal/health", None).await;
        assert_eq!(health["mode"], "global");
        assert_eq!(health["ruleCount"], 7);

        let known = known_ids(running.ipc).await;
        let mut global_conn =
            socks_connect(running.proxy, &format!("localhost:{}", tcp_addr.port())).await;
        echo_roundtrip(&mut global_conn, b"mode-global").await;
        let entry = wait_for_new_connection(running.ipc, &known).await;
        assert_eq!(entry["outbound"], "A");
        assert_eq!(entry["rule"], "default");

        let (status, _) = http(
            running.ipc,
            "POST",
            "/internal/mode",
            Some(r#"{"mode":"bogus"}"#),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(
            http(running.ipc, "GET", "/internal/health", None).await.1["mode"],
            "global"
        );

        let (status, _) = http(
            running.ipc,
            "POST",
            "/internal/mode",
            Some(r#"{"mode":"rule"}"#),
        )
        .await;
        assert_eq!(status, 200);
        echo_roundtrip(&mut live_before, b"still-alive-rule").await;
        let known = known_ids(running.ipc).await;
        let mut rule_again =
            socks_connect(running.proxy, &format!("localhost:{}", tcp_addr.port())).await;
        echo_roundtrip(&mut rule_again, b"mode-rule-again").await;
        let entry = wait_for_new_connection(running.ipc, &known).await;
        assert_eq!(entry["outbound"], TCP_ROUTE);
        assert_eq!(entry["rule"], "DOMAIN,localhost");

        drop(control);
        drop((
            via_set,
            via_node,
            http_stream,
            direct_mode,
            global_conn,
            rule_again,
        ));
        let exit = running.shutdown().await;
        assert!(exit.success());
        echo_server.abort();
        tcp_server.abort();
        udp_echo_server.abort();
        reject_server.abort();
        let accepts = tcp_accepts.load(Ordering::SeqCst);
        if cfg!(feature = "static-direct") {
            assert!(accepts >= 1, "direct TCP path never reached echo");
        } else {
            assert_eq!(accepts, 0, "unexpected direct TCP fallback");
        }
        let _ = known_before_direct;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hot_rule_updates_rule_sets_api_configs_and_fail_closed() {
    timeout(Duration::from_secs(25), async {
        let (echo_addr, echo_server) = echo::spawn().await;
        let (tcp_addr, tcp_accepts, tcp_server) = spawn_tcp_echo().await;
        let rules = json!([
            {"type": "DOMAIN", "payload": "localhost", "target": TCP_ROUTE}
        ]);
        // Routing comes from /internal/rules, but an initial plan is required.
        let pool = pool_document(echo_addr, rules, None);
        let mut running = spawn_lumi(pool, Vec::new()).await;

        let known = known_ids(running.ipc).await;
        let mut live =
            socks_connect(running.proxy, &format!("localhost:{}", tcp_addr.port())).await;
        echo_roundtrip(&mut live, b"live-before-update").await;
        let live_entry = wait_for_new_connection(running.ipc, &known).await;
        assert_eq!(live_entry["rule"], "DOMAIN,localhost");
        let live_id = live_entry["id"].as_u64().unwrap();

        // Hot update: nonexistent outbound must fail closed (SOCKS code 4), and
        // the old connection keeps working.
        let update = json!({
            "mode": "rule",
            "rules": [
                {"type": "DOMAIN", "payload": "localhost", "target": "Missing"}
            ]
        });
        let (status, body) = http(
            running.ipc,
            "POST",
            "/internal/rules",
            Some(&update.to_string()),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body, json!({"ok": true, "mode": "rule", "ruleCount": 1}));
        let (_, health) = http(running.ipc, "GET", "/internal/health", None).await;
        assert_eq!(health["ruleCount"], 1);
        echo_roundtrip(&mut live, b"live-after-update").await;

        let accepts_before = tcp_accepts.load(Ordering::SeqCst);
        let (_, code) =
            socks_connect_code(running.proxy, &format!("localhost:{}", tcp_addr.port())).await;
        assert_eq!(code, 4, "missing outbound must be HostUnreachable");
        sleep(Duration::from_millis(50)).await;
        assert_eq!(
            tcp_accepts.load(Ordering::SeqCst),
            accepts_before,
            "missing outbound leaked a direct connection"
        );

        // Invalid updates are rejected atomically without changing the plan.
        for bad in [
            json!({
                "mode": "rule",
                "rules": [{"type": "IP-CIDR", "payload": "not-a-cidr", "target": "DIRECT"}]
            }),
            json!({
                "mode": "rule",
                "rules": [{"type": "RULE-SET", "payload": "absent", "target": "DIRECT"}]
            }),
            json!({
                "mode": "rule",
                "rules": [{"type": "DOMAIN", "payload": "a.test", "target": "DIRECT"}],
                "ruleSets": {"bad": "%%%%"}
            }),
            json!({"mode": "nope", "rules": []}),
            json!({"mode": "rule"}),
            json!({"mode": "rule", "rules": "bad"}),
            json!({"mode": "rule", "rules": [], "unknown": true}),
        ] {
            let (status, _) = http(
                running.ipc,
                "POST",
                "/internal/rules",
                Some(&bad.to_string()),
            )
            .await;
            assert_eq!(status, 400, "{bad}");
        }
        let (_, matched) = http(
            running.ipc,
            "POST",
            "/internal/rules/match",
            Some(r#"{"target":"localhost:80"}"#),
        )
        .await;
        assert_eq!(matched["action"], "Missing");
        assert_eq!(matched["resolvedOutbound"], Value::Null);

        // Hot update with a base64 .rrs rule set.
        let mut builder = RrsBuilder::new();
        builder.add_domain("localhost").unwrap();
        let fresh = encode_base64(&builder.compile().unwrap());
        let update = json!({
            "mode": "rule",
            "rules": [{"type": "RULE-SET", "payload": "fresh", "target": TCP_ROUTE}],
            "ruleSets": {"fresh": fresh}
        });
        let (status, body) = http(
            running.ipc,
            "POST",
            "/internal/rules",
            Some(&update.to_string()),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["ruleCount"], 1);
        let (_, matched) = http(
            running.ipc,
            "POST",
            "/internal/rules/match",
            Some(r#"{"target":"localhost:443"}"#),
        )
        .await;
        assert_eq!(matched["matched"], true);
        assert_eq!(matched["ruleIndex"], 0);
        assert_eq!(matched["rule"], "RULE-SET,fresh");
        assert_eq!(matched["action"], TCP_ROUTE);
        assert_eq!(matched["resolvedOutbound"], TCP_ROUTE);

        let known = known_ids(running.ipc).await;
        let mut fresh_conn =
            socks_connect(running.proxy, &format!("localhost:{}", tcp_addr.port())).await;
        echo_roundtrip(&mut fresh_conn, b"fresh-set").await;
        let entry = wait_for_new_connection(running.ipc, &known).await;
        assert_eq!(entry["outbound"], TCP_ROUTE);
        assert_eq!(entry["rule"], "RULE-SET,fresh");
        // The pre-existing connection is still on the old plan.
        echo_roundtrip(&mut live, b"live-still-ok").await;

        // PATCH /configs hot-switches the mode.
        let (status, body) = http(
            running.api,
            "PATCH",
            "/configs",
            Some(r#"{"mode":"direct"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body, json!({"ok": true, "mode": "direct"}));
        let (_, configs) = http(running.api, "GET", "/configs", None).await;
        assert_eq!(configs["mode"], "direct");
        let (_, rules_json) = http(running.api, "GET", "/rules", None).await;
        assert_eq!(rules_json["mode"], "direct");
        assert_eq!(rules_json["rules"][0]["type"], "RULE-SET");
        for bad in [r#"{"mode":"invalid"}"#, "{}", "not json"] {
            let (status, _) = http(running.api, "PATCH", "/configs", Some(bad)).await;
            assert_eq!(status, 400, "{bad}");
        }
        echo_roundtrip(&mut live, b"live-during-direct").await;
        let (status, _) = http(running.api, "PATCH", "/configs", Some(r#"{"mode":"rule"}"#)).await;
        assert_eq!(status, 200);

        // Tracker cancellation works for routed connections too.
        let (status, closed) = http(
            running.api,
            "DELETE",
            &format!("/connections/{live_id}"),
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(closed["closed"], true);
        let mut byte = [0u8; 1];
        let n = timeout(Duration::from_secs(2), live.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        echo_roundtrip(&mut fresh_conn, b"fresh-survives-cancel").await;

        drop(fresh_conn);
        let exit = running.shutdown().await;
        assert!(exit.success());
        echo_server.abort();
        tcp_server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ordinary_http_routes_per_request_across_direct_proxy_and_reject() {
    timeout(Duration::from_secs(20), async {
        // Local HTTP server reached via DIRECT (when static-direct is enabled).
        let local_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_http.local_addr().unwrap();
        let (local_release_tx, local_release_rx) = tokio::sync::oneshot::channel::<()>();
        let local_task = tokio::spawn(async move {
            let mut stream = BufReader::new(local_http.accept().await.unwrap().0);
            let mut req = String::new();
            while !req.ends_with("\r\n\r\n") {
                assert!(stream.read_line(&mut req).await.unwrap() > 0);
            }
            assert!(req.starts_with("GET /local HTTP/1.1\r\n"), "{req}");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ndir")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            let _ = local_release_rx.await;
            stream.write_all(b"ect").await.unwrap();
        });

        // Mock proxy node speaking VLESS (or loopback SOCKS5 without static-vless)
        // that serves a real HTTP response inside the framed tunnel.
        let proxy_node = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_node_addr = proxy_node.local_addr().unwrap();
        let (proxy_release_tx, proxy_release_rx) = tokio::sync::oneshot::channel::<()>();
        let proxy_release_rx = Arc::new(tokio::sync::Mutex::new(Some(proxy_release_rx)));
        let proxy_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = proxy_node.accept().await else {
                    break;
                };
                let release_rx = proxy_release_rx.clone();
                tokio::spawn(async move {
                    if !cfg!(feature = "static-vless") {
                        let Ok(rill::socks::Request::Connect(_)) =
                            rill::socks::handshake(&mut stream).await
                        else {
                            return;
                        };
                        rill::socks::reply(&mut stream, 0).await.unwrap();
                    } else {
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
                    }
                    let mut reader = BufReader::new(stream);
                    let mut req = String::new();
                    while !req.ends_with("\r\n\r\n") {
                        if reader.read_line(&mut req).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    assert!(req.starts_with("GET /proxied HTTP/1.1\r\n"), "{req}");
                    let _ = reader
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\npro")
                        .await;
                    let _ = reader.flush().await;
                    if let Some(rx) = release_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                    let _ = reader.write_all(b"xy").await;
                });
            }
        });

        let rules = json!([
            {"type": "DOMAIN", "payload": "blocked.test", "target": "REJECT"},
            {"type": "IP-CIDR", "payload": "127.0.0.0/8", "target": TCP_ROUTE},
            {"type": "DOMAIN", "payload": "remote.test", "target": "A"},
        ]);
        let pool = pool_document(proxy_node_addr, rules, None);
        let mut running = spawn_lumi(pool, vec![]).await;

        let mut client = BufReader::new(TcpStream::connect(running.proxy).await.unwrap());

        // 1. Loopback target hits IP-CIDR 127.0.0.0/8 -> DIRECT (when static-direct is enabled).
        let known = known_ids(running.ipc).await;
        if cfg!(feature = "static-direct") {
            client
                .write_all(
                    format!("GET http://{local_addr}/local HTTP/1.1\r\nHost: {local_addr}\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let mut resp = String::new();
            while !resp.ends_with("\r\n\r\n") {
                assert!(client.read_line(&mut resp).await.unwrap() > 0);
            }
            assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
            let mut first = [0; 3];
            client.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"dir");
            let entry = wait_for_new_connection(running.ipc, &known).await;
            assert_eq!(entry["outbound"], "DIRECT");
            assert_eq!(entry["rule"], "IP-CIDR,127.0.0.0/8");
            assert!(entry["upload"].as_u64().unwrap() > 0);
            assert!(entry["download"].as_u64().unwrap() > 0);
            let _ = local_release_tx.send(());
            let mut rest = [0; 3];
            client.read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest, b"ect");
            local_task.await.unwrap();
        } else {
            drop(local_release_tx);
            local_task.abort();
        }

        // 2. Second request on the SAME keep-alive connection routes through framed node A.
        let known = known_ids(running.ipc).await;
        client
            .write_all(b"GET http://remote.test/proxied HTTP/1.1\r\nHost: remote.test\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        while !resp.ends_with("\r\n\r\n") {
            assert!(client.read_line(&mut resp).await.unwrap() > 0);
        }
        assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
        let mut first = [0; 3];
        client.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"pro");
        let entry = wait_for_new_connection(running.ipc, &known).await;
        assert_eq!(entry["outbound"], "A");
        assert_eq!(entry["rule"], "DOMAIN,remote.test");
        assert!(entry["upload"].as_u64().unwrap() > 0);
        assert!(entry["download"].as_u64().unwrap() > 0);
        let _ = proxy_release_tx.send(());
        let mut rest = [0; 2];
        client.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"xy");

        // 3. Third request on the SAME connection hits REJECT -> 403 Forbidden.
        client
            .write_all(b"GET http://blocked.test/secret HTTP/1.1\r\nHost: blocked.test\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        while !resp.ends_with("\r\n\r\n") {
            assert!(client.read_line(&mut resp).await.unwrap() > 0);
        }
        assert!(resp.starts_with("HTTP/1.1 403 "), "{resp}");

        drop(client);
        let exit = running.shutdown().await;
        assert!(exit.success());
        proxy_task.abort();
    })
    .await
    .unwrap();
}
