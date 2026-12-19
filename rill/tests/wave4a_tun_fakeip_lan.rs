//! Stage 4 Wave 4A integration coverage: built-in DNS + FakeIP, shared TUN
//! engine, and safe allow-lan behavior.

use rill::{
    Target,
    builtin::Outbound,
    dispatch::Driver,
    dns::{
        DnsConfig, DnsResolver, FakeIpPool,
        wire::{self, RCODE_NXDOMAIN, TYPE_A, TYPE_AAAA, TYPE_HTTPS},
    },
    is_allowed_client, is_private_lan_ip,
    pool::OutboundPool,
    router::{RoutingMode, RulePlan, RuleSpec},
    tracker::Tracker,
    tun::TunEngine,
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream},
    net::{TcpStream, UdpSocket},
    process::Command,
    time::timeout,
};

const UUID: &str = "11111111-1111-1111-1111-111111111111";

fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut packet = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet
}

fn answer_ipv4(packet: &[u8]) -> Ipv4Addr {
    let n = packet.len();
    Ipv4Addr::new(packet[n - 4], packet[n - 3], packet[n - 2], packet[n - 1])
}

fn answer_ipv6(packet: &[u8]) -> Ipv6Addr {
    let bytes: [u8; 16] = packet[packet.len() - 16..].try_into().unwrap();
    Ipv6Addr::from(bytes)
}

#[test]
fn fakeip_pool_allocation_lru_and_boundaries() {
    let pool = FakeIpPool::with_capacity(2);
    let a = pool.allocate_v4("a.invalid");
    assert_eq!(a, Ipv4Addr::new(198, 18, 0, 3));
    assert_eq!(pool.allocate_v4("A.INVALID."), a);
    let b = pool.allocate_v4("b.invalid");
    assert!(pool.lookup(IpAddr::V4(a)).is_some());
    assert!(pool.lookup(IpAddr::V4(b)).is_some());
    // Refresh a so b is the LRU entry and its address gets recycled.
    assert_eq!(pool.allocate_v4("a.invalid"), a);
    let c = pool.allocate_v4("c.invalid");
    assert_eq!(c, b);
    assert_eq!(pool.lookup(IpAddr::V4(b)).unwrap(), "c.invalid");
    assert_eq!(pool.lookup(IpAddr::V4(a)).unwrap(), "a.invalid");
    assert!(pool.is_fake_ip(IpAddr::V4("198.18.0.0".parse().unwrap())));
    assert!(pool.is_fake_ip(IpAddr::V4("198.19.255.255".parse().unwrap())));
    assert!(!pool.is_fake_ip(IpAddr::V4("198.20.0.0".parse().unwrap())));
    assert!(!pool.is_fake_ip(IpAddr::V4("198.17.255.255".parse().unwrap())));

    let first6 = pool.allocate_v6("v6.invalid");
    assert_eq!(pool.allocate_v6("v6.invalid"), first6);
    assert!(pool.is_fake_ip(IpAddr::V6(first6)));
    assert_eq!(pool.lookup(IpAddr::V6(first6)).unwrap(), "v6.invalid");
    assert!(pool.is_fake_ip(IpAddr::V6("fc00:198:18::".parse().unwrap())));
    assert!(!pool.is_fake_ip(IpAddr::V6("fc00:199::1".parse().unwrap())));
    assert!(FakeIpPool::from_cidrs("bad", "fc00:198:18::/48", 1).is_err());
    let custom = FakeIpPool::from_cidrs("10.77.0.0/29", "fd00:77::/64", 4).unwrap();
    assert_eq!(custom.allocate_v4("x.test"), Ipv4Addr::new(10, 77, 0, 3));
}

#[test]
fn dns_wire_builders_and_pointer_loop_defense() {
    let raw = dns_query("demo.invalid", TYPE_A);
    let query = wire::parse_query(&raw).unwrap();
    assert_eq!(query.qname, "demo.invalid");
    let a = wire::build_a_response(&query, Ipv4Addr::new(198, 18, 0, 3), 1);
    assert!(a.ends_with(&[198, 18, 0, 3]));
    let aaaa = wire::build_aaaa_response(&query, "fc00:198:18::9".parse::<Ipv6Addr>().unwrap(), 1);
    assert_eq!(u16::from_be_bytes([aaaa[6], aaaa[7]]), 1);
    let nx = wire::build_rcode(&query, RCODE_NXDOMAIN);
    assert_eq!(nx[3] & 0x0F, RCODE_NXDOMAIN);
    let empty = wire::build_empty_noerror(&query);
    assert_eq!(u16::from_be_bytes([empty[6], empty[7]]), 0);

    for bad in [
        vec![0u8; 11],
        vec![0u8; wire::MAX_MESSAGE + 1],
        {
            let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            p.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
            p
        },
        {
            let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            p.extend_from_slice(&[0xC0, 0xFF, 0, 1, 0, 1]);
            p
        },
    ] {
        assert!(wire::parse_query(&bad).is_err());
    }
}

#[test]
fn allow_lan_client_policy_is_loopback_and_private_only() {
    let loopbacks: [IpAddr; 3] = [
        "127.0.0.1".parse().unwrap(),
        "::1".parse().unwrap(),
        "::ffff:127.0.0.1".parse().unwrap(),
    ];
    for ip in loopbacks {
        assert!(is_allowed_client(ip, false));
        assert!(is_allowed_client(ip, true));
    }
    let private: [IpAddr; 9] = [
        "10.0.0.1".parse().unwrap(),
        "10.255.255.254".parse().unwrap(),
        "172.16.0.1".parse().unwrap(),
        "172.31.255.254".parse().unwrap(),
        "192.168.1.20".parse().unwrap(),
        "169.254.10.10".parse().unwrap(),
        "100.64.0.1".parse().unwrap(),
        "100.127.255.254".parse().unwrap(),
        "::ffff:192.168.1.20".parse().unwrap(),
    ];
    for ip in private {
        assert!(!is_allowed_client(ip, false), "{ip}");
        assert!(is_allowed_client(ip, true), "{ip}");
        assert!(is_private_lan_ip(ip), "{ip}");
    }
    for ip in [
        "fd00::1".parse::<IpAddr>().unwrap(),
        "fe80::1".parse().unwrap(),
    ] {
        assert!(!is_allowed_client(ip, false));
        assert!(is_allowed_client(ip, true));
    }
    for ip in [
        "8.8.8.8".parse::<IpAddr>().unwrap(),
        "172.32.0.1".parse().unwrap(),
        "172.15.255.255".parse().unwrap(),
        "100.128.0.1".parse().unwrap(),
        "192.169.0.1".parse().unwrap(),
        "2001:4860:4860::8888".parse().unwrap(),
        "::ffff:8.8.8.8".parse().unwrap(),
    ] {
        assert!(!is_allowed_client(ip, false), "{ip}");
        assert!(!is_allowed_client(ip, true), "{ip}");
        assert!(!is_private_lan_ip(ip), "{ip}");
    }
}

struct EchoDriver {
    opens: Arc<Mutex<Vec<String>>>,
    bytes: Arc<AtomicUsize>,
}

impl Driver for EchoDriver {
    type Connection = DuplexStream;

    async fn open(&self, target: &Target) -> std::io::Result<Self::Connection> {
        self.opens.lock().unwrap().push(target.address());
        let (local, mut remote) = tokio::io::duplex(4096);
        let bytes = self.bytes.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                match remote.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        bytes.fetch_add(n, Ordering::SeqCst);
                        if remote.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(local)
    }
}

#[allow(clippy::type_complexity)]
fn build_engine(
    rules: Vec<RuleSpec>,
    direct_available: bool,
) -> (
    Arc<TunEngine>,
    Arc<Mutex<Vec<String>>>,
    Arc<Mutex<Vec<String>>>,
    Arc<Tracker>,
) {
    let pool_opens = Arc::new(Mutex::new(Vec::new()));
    let pool_driver = Arc::new(Outbound::new(EchoDriver {
        opens: pool_opens.clone(),
        bytes: Arc::new(AtomicUsize::new(0)),
    }));
    let pool = OutboundPool::new("node".into(), "Other", true, pool_driver);
    let router = pool.router();
    let plan = RulePlan::compile(RoutingMode::Rule, &rules, &HashMap::new()).unwrap();
    router.replace_plan(plan);
    let direct_opens = Arc::new(Mutex::new(Vec::new()));
    let direct = Arc::new(Outbound::new(EchoDriver {
        opens: direct_opens.clone(),
        bytes: Arc::new(AtomicUsize::new(0)),
    }));
    let dns = Arc::new(
        DnsResolver::new(
            DnsConfig::default(),
            router.clone(),
            pool.clone(),
            direct_available,
        )
        .unwrap(),
    );
    let tracker = Tracker::new(1);
    let engine = Arc::new(TunEngine::new(
        router,
        pool,
        direct,
        direct_available,
        tracker.clone(),
        dns,
        Duration::from_secs(2),
    ));
    (engine, pool_opens, direct_opens, tracker)
}

#[tokio::test]
async fn fakeip_restores_domain_and_rules_route_direct_reject_node() {
    let engine_and_drivers = build_engine(
        vec![
            RuleSpec::new("DOMAIN-SUFFIX", "demo.invalid", "node"),
            RuleSpec::new("DOMAIN-SUFFIX", "direct.invalid", "DIRECT"),
            RuleSpec::new("DOMAIN-SUFFIX", "blocked.invalid", "REJECT"),
            RuleSpec::new("MATCH", "", "node"),
        ],
        true,
    );
    let (engine, pool_opens, direct_opens, tracker) = engine_and_drivers;

    // 1) DNS A/AAAA queries for demo.invalid allocate a FakeIP locally.
    let src: SocketAddr = "127.0.0.1:53000".parse().unwrap();
    let dns_dst: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let (from, a_answer) = engine
        .handle_udp_packet(src, dns_dst, &dns_query("demo.invalid", TYPE_A))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, dns_dst);
    let fake = answer_ipv4(&a_answer);
    assert_eq!(&fake.octets()[..2], &[198, 18]);
    assert_eq!(
        engine.dns().fake_ip().lookup(IpAddr::V4(fake)).unwrap(),
        "demo.invalid"
    );
    let (_, again) = engine
        .handle_udp_packet(src, dns_dst, &dns_query("demo.invalid", TYPE_A))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer_ipv4(&again), fake);
    let (_, aaaa_answer) = engine
        .handle_udp_packet(src, dns_dst, &dns_query("demo.invalid", TYPE_AAAA))
        .await
        .unwrap()
        .unwrap();
    let fake6 = answer_ipv6(&aaaa_answer);
    assert!(fake6.to_string().starts_with("fc00:198:18:"));
    let (_, https_answer) = engine
        .handle_udp_packet(src, dns_dst, &dns_query("demo.invalid", TYPE_HTTPS))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u16::from_be_bytes([https_answer[6], https_answer[7]]), 0);

    // 2) TCP to FakeIP:443 restores the domain, matches the node rule, relays
    //    exactly and records the real domain + byte counters in the tracker.
    let (mut stream, server) = tokio::io::duplex(4096);
    let handle = tokio::spawn({
        let engine = engine.clone();
        async move {
            engine
                .handle_tcp(server, src, SocketAddr::new(IpAddr::V4(fake), 443), 0)
                .await
        }
    });
    stream.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"hello");
    for _ in 0..200 {
        let snapshot = tracker.snapshot();
        if snapshot["connections"][0]["upload"] == 5 && snapshot["connections"][0]["download"] == 5
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let snapshot = tracker.snapshot();
    let conn = &snapshot["connections"][0];
    assert_eq!(conn["target"], "demo.invalid:443");
    assert_eq!(conn["outbound"], "node");
    assert_eq!(conn["rule"], "DOMAIN-SUFFIX,demo.invalid");
    assert_eq!(conn["upload"], 5);
    assert_eq!(conn["download"], 5);
    assert_eq!(*pool_opens.lock().unwrap(), vec!["demo.invalid:443"]);
    stream.shutdown().await.unwrap();
    timeout(Duration::from_secs(2), handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // 3) DIRECT rule restores the domain and uses the direct driver.
    let direct_fake = engine.dns().fake_ip().allocate_v4("direct.invalid");
    let (mut direct_stream, server) = tokio::io::duplex(1024);
    let handle = tokio::spawn({
        let engine = engine.clone();
        async move {
            engine
                .handle_tcp(server, src, SocketAddr::new(IpAddr::V4(direct_fake), 80), 0)
                .await
        }
    });
    direct_stream.write_all(b"yo").await.unwrap();
    let mut reply = [0u8; 2];
    timeout(Duration::from_secs(2), direct_stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"yo");
    assert_eq!(*direct_opens.lock().unwrap(), vec!["direct.invalid:80"]);
    assert_eq!(*pool_opens.lock().unwrap(), vec!["demo.invalid:443"]);
    direct_stream.shutdown().await.unwrap();
    timeout(Duration::from_secs(2), handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // 4) REJECT blocks DNS with NXDOMAIN and TCP with PermissionDenied.
    let (_, nx) = engine
        .handle_udp_packet(src, dns_dst, &dns_query("blocked.invalid", TYPE_A))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(nx[3] & 0x0F, RCODE_NXDOMAIN);
    let blocked_fake = engine.dns().fake_ip().allocate_v4("blocked.invalid");
    let (_, server) = tokio::io::duplex(64);
    let err = engine
        .handle_tcp(
            server,
            src,
            SocketAddr::new(IpAddr::V4(blocked_fake), 443),
            0,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
}

async fn read_line(reader: &mut BufReader<tokio::process::ChildStderr>) -> String {
    let mut line = String::new();
    let n = timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("startup timed out")
        .unwrap();
    assert!(n > 0, "rill exited before listening");
    line
}

async fn dns_exchange(socket: &UdpSocket, addr: SocketAddr, query: &[u8]) -> Vec<u8> {
    socket.send_to(query, addr).await.unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
        .await
        .expect("DNS response timed out")
        .unwrap();
    buf[..n].to_vec()
}

#[tokio::test]
async fn dns_listen_udp_serves_hosts_fakeip_and_reject() {
    let args = if cfg!(feature = "static-direct") {
        json!(["direct"])
    } else {
        json!(["socks5", "--server", "127.0.0.1:1"])
    };
    let pool = json!({
        "primary": "A",
        "nodes": [{"name": "A", "args": args, "env": []}],
        "groups": [],
        "dns": {
            "fakeIp": true,
            "fakeIpRange": "198.18.0.0/15",
            "hosts": {"host.test": "127.0.0.42"}
        },
        "routing": {
            "mode": "rule",
            "rules": [
                {"type": "DOMAIN-SUFFIX", "payload": "blocked.invalid", "target": "REJECT"},
                {"type": "MATCH", "payload": "", "target": "A"}
            ]
        }
    })
    .to_string();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rill"));
    cmd.kill_on_drop(true);
    cmd.arg("--listen")
        .arg("127.0.0.1:0")
        .arg("--inbound")
        .arg("mixed")
        .arg("--dns-listen")
        .arg("127.0.0.1:0")
        .arg("--lumi-pool-stdin");
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(pool.as_bytes()).await.unwrap();
    }
    let mut reader = BufReader::new(child.stderr.take().unwrap());
    let mixed_line = read_line(&mut reader).await;
    assert!(
        mixed_line.starts_with("Mixed listening on "),
        "{mixed_line}"
    );
    let dns_line = read_line(&mut reader).await;
    let dns_addr: SocketAddr = dns_line
        .strip_prefix("DNS listening on ")
        .expect(&dns_line)
        .trim()
        .parse()
        .unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let host = dns_exchange(&client, dns_addr, &dns_query("host.test", TYPE_A)).await;
    assert_eq!(u16::from_be_bytes([host[6], host[7]]), 1);
    assert_eq!(answer_ipv4(&host), Ipv4Addr::new(127, 0, 0, 42));

    let blocked = dns_exchange(&client, dns_addr, &dns_query("blocked.invalid", TYPE_A)).await;
    assert_eq!(blocked[3] & 0x0F, RCODE_NXDOMAIN);
    assert_eq!(u16::from_be_bytes([blocked[6], blocked[7]]), 0);

    let first = dns_exchange(&client, dns_addr, &dns_query("demo.invalid", TYPE_A)).await;
    let fake = answer_ipv4(&first);
    assert_eq!(&fake.octets()[..2], &[198, 18]);
    let second = dns_exchange(&client, dns_addr, &dns_query("demo.invalid", TYPE_A)).await;
    assert_eq!(answer_ipv4(&second), fake);
    let v6 = dns_exchange(&client, dns_addr, &dns_query("demo.invalid", TYPE_AAAA)).await;
    assert!(answer_ipv6(&v6).to_string().starts_with("fc00:198:18:"));

    let _ = child.start_kill();
    let status = timeout(Duration::from_secs(3), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!status.success());
}

async fn http_request(addr: SocketAddr, method: &str, path: &str) -> (u16, Value) {
    let mut last_err = None;
    for _ in 0..100 {
        match TcpStream::connect(addr).await {
            Ok(mut stream) => {
                let request = format!(
                    "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n"
                );
                stream.write_all(request.as_bytes()).await.unwrap();
                let mut raw = Vec::new();
                stream.read_to_end(&mut raw).await.unwrap();
                let text = String::from_utf8(raw).unwrap();
                let (head, body) = text.split_once("\r\n\r\n").unwrap();
                let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
                let value: Value = serde_json::from_str(body).unwrap();
                return (status, value);
            }
            Err(error) => {
                last_err = Some(error);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    panic!("could not connect to Lumi control: {last_err:?}");
}

#[tokio::test]
async fn allow_lan_configs_health_and_loopback_only_control() {
    // Default (allow-lan off) rejects non-loopback bind addresses.
    let rejected = timeout(
        Duration::from_secs(5),
        Command::new(env!("CARGO_BIN_EXE_rill"))
            .args(["--listen", "0.0.0.0:0", "direct"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(rejected.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("loopback"));

    // Public bind addresses stay refused even with --allow-lan.
    let public = Command::new(env!("CARGO_BIN_EXE_rill"))
        .args(["--allow-lan", "--listen", "8.8.8.8:0", "direct"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert_eq!(public.status.code(), Some(2));

    // --lumi-ipc / --lumi-api must remain 127.0.0.1 loopback even with --allow-lan.
    for ipc_args in [
        [
            "--allow-lan",
            "--listen",
            "127.0.0.1:0",
            "--inbound",
            "mixed",
            "--lumi-ipc",
            "0.0.0.0:18080",
            "--lumi-api",
            "127.0.0.1:18081",
            "direct",
        ],
        [
            "--allow-lan",
            "--listen",
            "127.0.0.1:0",
            "--inbound",
            "mixed",
            "--lumi-ipc",
            "127.0.0.1:18080",
            "--lumi-api",
            "0.0.0.0:18081",
            "direct",
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_rill"))
            .args(ipc_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
    }

    // --dns-listen needs allow-lan to bind a non-loopback address.
    let dns_bind = Command::new(env!("CARGO_BIN_EXE_rill"))
        .args([
            "--listen",
            "127.0.0.1:0",
            "--dns-listen",
            "0.0.0.0:0",
            "direct",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert_eq!(dns_bind.status.code(), Some(2));

    // Start Lumi with --allow-lan on 0.0.0.0 and verify configs/health.
    let free = |kind: &str| -> SocketAddr {
        if kind == "tcp" {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        } else {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.local_addr().unwrap()
        }
    };
    let ipc = free("tcp");
    let api = free("tcp");
    let node = if cfg!(feature = "static-vless") {
        json!({
            "name": "A",
            "args": ["vless", "--server", "127.0.0.1:1", "--plain"],
            "env": [["RILL_VLESS_UUID", UUID]]
        })
    } else {
        json!({"name": "A", "args": ["socks5", "--server", "127.0.0.1:1"]})
    };
    let pool = json!({
        "primary": "A",
        "nodes": [node],
        "groups": [],
        "dns": {"fakeIp": true}
    })
    .to_string();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rill"));
    cmd.kill_on_drop(true);
    cmd.env("RILL_VLESS_UUID", UUID).env("RILL_LUMI_NODE", "A");
    cmd.arg("--listen")
        .arg("0.0.0.0:0")
        .arg("--inbound")
        .arg("mixed")
        .arg("--lumi-ipc")
        .arg(ipc.to_string())
        .arg("--lumi-api")
        .arg(api.to_string())
        .arg("--lumi-pool-stdin")
        .arg("--allow-lan")
        .arg("--dns-listen")
        .arg("127.0.0.1:0");
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(pool.as_bytes()).await.unwrap();
    }
    let mut reader = BufReader::new(child.stderr.take().unwrap());
    let mixed_line = read_line(&mut reader).await;
    let mixed: SocketAddr = mixed_line
        .strip_prefix("Mixed listening on ")
        .unwrap_or_else(|| panic!("{mixed_line}"))
        .trim()
        .parse()
        .unwrap();
    assert_eq!(mixed.ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let dns_line = read_line(&mut reader).await;
    let dns_addr = dns_line
        .strip_prefix("DNS listening on ")
        .unwrap_or_else(|| panic!("{dns_line}"))
        .trim()
        .to_string();

    let (status, configs) = http_request(api, "GET", "/configs").await;
    assert_eq!(status, 200);
    assert_eq!(configs["allow-lan"], true);
    assert_eq!(configs["mixed-port"], mixed.port());
    let (status, health) = http_request(ipc, "GET", "/internal/health").await;
    assert_eq!(status, 200);
    assert_eq!(health["allowLan"], true);
    assert_eq!(health["fakeIp"], true);
    assert_eq!(health["dnsListen"], dns_addr);

    let (status, _) = http_request(ipc, "POST", "/internal/shutdown").await;
    assert_eq!(status, 200);
    let exit = timeout(Duration::from_secs(3), child.wait())
        .await
        .expect("rill did not exit after shutdown")
        .unwrap();
    assert!(exit.success());
}
