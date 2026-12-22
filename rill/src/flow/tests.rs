use super::*;
use crate::{
    dns::DnsConfig,
    outbound::{Registry, vless},
    router::{RoutingMode, RuleSpec},
    tun::TunEngine,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const WAIT: Duration = Duration::from_secs(3);
const LOCAL: &str = "127.0.0.1:0";
const CLIENT: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
    45000,
);

// The test registry also exposes the real in-process drivers when the
// module-only binary deliberately does not link them into its CLI registry.
fn driver(protocol: &str, proxy: Option<SocketAddr>) -> Arc<Outbound> {
    let mut args = vec![];
    let mut credentials = HashMap::new();
    if let Some(addr) = proxy {
        args.extend(["--plain".into(), "--server".into(), addr.to_string().into()]);
        credentials.insert(
            "RILL_VLESS_UUID".into(),
            "11111111-1111-1111-1111-111111111111".into(),
        );
    }
    Arc::new(
        Registry::for_pool_tests()
            .build_with_credentials(
                protocol,
                WAIT,
                pico_args::Arguments::from_vec(args),
                credentials,
            )
            .unwrap(),
    )
}

fn engine(proxy: Option<SocketAddr>) -> TunEngine {
    let direct = driver("direct", None);
    let pool = if proxy.is_some() {
        OutboundPool::new("A".into(), "VLESS", true, driver("vless", proxy))
    } else {
        OutboundPool::new("local".into(), "Other", true, direct.clone())
    };
    let router = pool.router();
    if proxy.is_none() {
        router.set_mode(RoutingMode::Direct);
    }
    let dns = DnsResolver::new(DnsConfig::default(), router.clone(), pool.clone(), true).unwrap();
    TunEngine::new(
        router,
        pool,
        direct,
        true,
        Tracker::new(1),
        Arc::new(dns),
        WAIT,
    )
}

async fn received(socket: &UdpSocket, expected: &[u8]) -> SocketAddr {
    let mut buf = [0; 128];
    let (n, peer) = timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], expected);
    peer
}

async fn wait_closed(engine: &TunEngine) {
    timeout(WAIT, async {
        while engine.tracker().active_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_reuse_is_scoped_to_ingress_client_and_target() -> io::Result<()> {
    let engine = engine(None);
    let (tx, mut rx) = mpsc::channel(8);
    let mut flows = engine.udp_flows(tx);
    let a = UdpSocket::bind(LOCAL).await?;
    let b = UdpSocket::bind(LOCAL).await?;
    let dst = a.local_addr()?;
    let other = SocketAddr::new(CLIENT.ip(), CLIENT.port() + 1);
    flows.send(CLIENT, dst, b"first")?;
    let peer = received(&a, b"first").await;
    for data in [b"one", b"two"] {
        a.send_to(data, peer).await?;
        assert_eq!(
            timeout(WAIT, rx.recv()).await?.unwrap(),
            (data.to_vec(), dst, CLIENT)
        );
    }
    flows.send(CLIENT, dst, b"next")?;
    assert_eq!(received(&a, b"next").await, peer);
    assert_eq!(engine.tracker().upload_total(), 9);
    assert_eq!(engine.tracker().download_total(), 6);
    flows.send(other, dst, b"client")?;
    let second = received(&a, b"client").await;
    assert_ne!(second, peer);
    flows.send(CLIENT, b.local_addr()?, b"target")?;
    let third = received(&b, b"target").await;
    assert_ne!(third, peer);
    for (socket, to, client) in [(&a, second, other), (&b, third, CLIENT)] {
        socket.send_to(b"ok", to).await?;
        assert_eq!(
            timeout(WAIT, rx.recv()).await?.unwrap(),
            (b"ok".to_vec(), socket.local_addr()?, client)
        );
    }
    let (tx, mut own) = mpsc::channel(1);
    let mut separate = engine.udp_flows(tx);
    separate.send(CLIENT, dst, b"another")?;
    let fourth = received(&a, b"another").await;
    assert_ne!(fourth, peer);
    a.send_to(b"new", fourth).await?;
    assert_eq!(
        timeout(WAIT, own.recv()).await?.unwrap(),
        (b"new".to_vec(), dst, CLIENT)
    );
    assert_eq!(engine.tracker().active_count(), 4);
    assert_eq!(engine.tracker().close_all(), 4);
    wait_closed(&engine).await;
    assert!(rx.try_recv().is_err());
    // No worker retains the connected UDP socket after tracker cancellation.
    let _released = UdpSocket::bind(peer).await?;
    Ok(())
}

#[tokio::test]
async fn queue_limit_idle_release_and_retry() -> io::Result<()> {
    let engine = engine(None);
    let socket = UdpSocket::bind(LOCAL).await?;
    let dst = socket.local_addr()?;
    let (tx, mut rx) = mpsc::channel(2);
    let mut flows = engine.udp_flows(tx);
    flows.idle = Duration::from_millis(100);
    // No yield until the bounded queue is full.
    for i in 0..udp::QUEUE {
        flows.send(CLIENT, dst, &[i as u8])?;
    }
    assert_eq!(
        flows.send(CLIENT, dst, b"full").unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let peer = received(&socket, &[0]).await;
    for i in 1..udp::QUEUE {
        assert_eq!(received(&socket, &[i as u8]).await, peer);
    }
    wait_closed(&engine).await;
    let _released = UdpSocket::bind(peer).await?;
    flows.send(CLIENT, dst, b"after")?;
    let fresh = received(&socket, b"after").await;
    socket.send_to(b"fresh", fresh).await?;
    assert_eq!(
        timeout(WAIT, rx.recv()).await?.unwrap(),
        (b"fresh".to_vec(), dst, CLIENT)
    );
    assert_eq!(engine.tracker().upload_total(), udp::QUEUE as u64 + 5);
    drop(flows);
    wait_closed(&engine).await;
    Ok(())
}

// Verify the production driver's VLESS header and forward the decoded frame
// to a real UDP service; reply bytes can originate only at that service.
async fn accept_domain(listener: &TcpListener, port: u16) -> io::Result<TcpStream> {
    let (mut stream, _) = listener.accept().await?;
    let mut header = [0; 35];
    stream.read_exact(&mut header).await?;
    assert_eq!(header[0], 0);
    assert_eq!(&header[1..17], &[0x11; 16]);
    assert_eq!(&header[17..19], &[0, 2]);
    assert_eq!(&header[19..21], &port.to_be_bytes());
    assert_eq!(&header[21..], b"\x02\x0cdemo.invalid");
    stream.write_all(&[0, 0]).await?;
    Ok(stream)
}

async fn exchange(
    stream: &mut TcpStream,
    endpoint: &UdpSocket,
    request: &[u8],
    reply: &[u8],
) -> io::Result<()> {
    let egress = UdpSocket::bind(LOCAL).await?;
    let frame = vless::read_packet(stream).await?;
    egress.send_to(&frame, endpoint.local_addr()?).await?;
    let peer = received(endpoint, request).await;
    assert_eq!(peer, egress.local_addr()?);
    endpoint.send_to(reply, peer).await?;
    let mut buf = [0; 128];
    let (n, from) = egress.recv_from(&mut buf).await?;
    assert_eq!(from, endpoint.local_addr()?);
    vless::write_packet(stream, &buf[..n]).await
}

#[tokio::test]
async fn tun_proxy_fakeip_reuse_switch_and_reject() -> io::Result<()> {
    let a = TcpListener::bind(LOCAL).await?;
    let b = TcpListener::bind(LOCAL).await?;
    let endpoint = UdpSocket::bind(LOCAL).await?;
    let port = endpoint.local_addr()?.port();
    let engine = engine(Some(a.local_addr()?));
    engine
        .pool()
        .add_node(
            "B".into(),
            driver("vless", Some(b.local_addr()?)),
            "VLESS",
            true,
        )
        .unwrap();
    let fake = SocketAddr::new(
        engine.dns().fake_ip().allocate_v4("demo.invalid").into(),
        port,
    );
    let (tx, mut rx) = mpsc::channel(8);
    let mut flows = engine.udp_flows(tx);
    timeout(WAIT, async {
        flows.send(CLIENT, fake, b"first")?;
        let mut first = accept_domain(&a, port).await?;
        exchange(&mut first, &endpoint, b"first", b"reply").await?;
        assert_eq!(rx.recv().await.unwrap(), (b"reply".to_vec(), fake, CLIENT));
        flows.send(CLIENT, fake, b"again")?;
        exchange(&mut first, &endpoint, b"again", b"two").await?;
        assert_eq!(rx.recv().await.unwrap(), (b"two".to_vec(), fake, CLIENT));
        let snap = engine.tracker().snapshot();
        let flow = &snap["connections"][0];
        assert_eq!(flow["target"], format!("demo.invalid:{port}"));
        assert_eq!(flow["outbound"], "A");
        assert_eq!(flow["upload"], 10);
        assert_eq!(flow["download"], 8);
        // A queued upload must not drain into A once the group changes.
        flows.send(CLIENT, fake, b"stale")?;
        engine.pool().select("GLOBAL", "B").unwrap();
        flows.send(CLIENT, fake, b"changed")?;
        assert_eq!(first.read(&mut [0]).await?, 0);
        let mut second = accept_domain(&b, port).await?;
        exchange(&mut second, &endpoint, b"changed", b"new").await?;
        assert_eq!(rx.recv().await.unwrap(), (b"new".to_vec(), fake, CLIENT));
        assert_eq!(
            engine.tracker().snapshot()["connections"][0]["outbound"],
            "B"
        );
        let deny = RuleSpec::new("DOMAIN", "demo.invalid", "REJECT");
        engine
            .router()
            .replace_plan(RulePlan::compile(RoutingMode::Rule, &[deny], &HashMap::new()).unwrap());
        assert_eq!(
            flows.send(CLIENT, fake, b"blocked").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(second.read(&mut [0]).await?, 0);
        wait_closed(&engine).await;
        Ok::<_, io::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn fakeip_reassignment_discards_old_replies_and_queued_data() -> io::Result<()> {
    let listener = TcpListener::bind(LOCAL).await?;
    let engine = engine(Some(listener.local_addr()?));
    let pool = engine.dns().fake_ip();
    let ip = pool.allocate_v4("demo.invalid");
    let fake = SocketAddr::new(ip.into(), 8000);
    let (tx, mut rx) = mpsc::channel(2);
    let mut flows = engine.udp_flows(tx);
    timeout(WAIT, async {
        flows.send(CLIENT, fake, b"old")?;
        let mut stream = accept_domain(&listener, fake.port()).await?;
        assert_eq!(vless::read_packet(&mut stream).await?, b"old");
        pool.clear();
        assert_eq!(pool.allocate_v4("other.invalid"), ip);
        vless::write_packet(&mut stream, b"late").await?;
        assert!(
            timeout(Duration::from_millis(100), rx.recv())
                .await
                .is_err()
        );
        pool.clear();
        assert_eq!(
            flows.send(CLIENT, fake, b"unmapped").unwrap_err().kind(),
            io::ErrorKind::HostUnreachable
        );
        assert_eq!(stream.read(&mut [0]).await?, 0);
        wait_closed(&engine).await;
        Ok::<_, io::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn legacy_udp_returns_real_proxy_reply_and_fails_closed() -> io::Result<()> {
    let listener = TcpListener::bind(LOCAL).await?;
    let endpoint = UdpSocket::bind(LOCAL).await?;
    let dst = endpoint.local_addr()?;
    let engine = engine(Some(listener.local_addr()?));
    let fake = SocketAddr::new(
        engine.dns().fake_ip().allocate_v4("demo.invalid").into(),
        dst.port(),
    );
    let service = async {
        let mut stream = accept_domain(&listener, dst.port()).await?;
        exchange(&mut stream, &endpoint, b"old", b"real").await
    };
    let (result, ()) = timeout(WAIT, async {
        tokio::try_join!(engine.handle_udp_packet(CLIENT, fake, b"old"), service)
    })
    .await??;
    assert_eq!(result.unwrap(), (fake, b"real".to_vec()));
    let tcp_only = crate::pool::build_node(
        &[
            "socks5".into(),
            "--server".into(),
            listener.local_addr()?.to_string(),
        ],
        &[],
    )
    .unwrap();
    engine
        .pool()
        .add_node("tcp-only".into(), Arc::new(tcp_only), "Tailscale", false)
        .unwrap();
    for (name, kind) in [
        ("tcp-only", io::ErrorKind::Unsupported),
        ("missing", io::ErrorKind::HostUnreachable),
        ("REJECT", io::ErrorKind::PermissionDenied),
    ] {
        let rule = RuleSpec::new("NETWORK", "udp", name);
        engine
            .router()
            .replace_plan(RulePlan::compile(RoutingMode::Rule, &[rule], &HashMap::new()).unwrap());
        assert_eq!(
            engine
                .handle_udp_packet(CLIENT, dst, b"never")
                .await
                .unwrap_err()
                .kind(),
            kind
        );
    }
    // A failed VLESS dial must be reported, never retried via Direct.
    drop(listener);
    engine.router().set_mode(RoutingMode::Global);
    let error = engine
        .handle_udp_packet(CLIENT, dst, b"no fallback")
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    assert!(
        timeout(Duration::from_millis(150), endpoint.recv_from(&mut [0; 64]))
            .await
            .is_err()
    );
    wait_closed(&engine).await;
    Ok(())
}

#[tokio::test]
async fn tcp_keeps_selected_driver_until_tracker_cancel() -> io::Result<()> {
    let engine = engine(None);
    let listener = TcpListener::bind(LOCAL).await?;
    let dst = listener.local_addr()?;
    let (mut client, local) = tokio::io::duplex(64);
    let check = async {
        let (mut remote, _) = listener.accept().await?;
        engine.router().set_mode(RoutingMode::Rule);
        client.write_all(b"up").await?;
        let mut buf = [0; 2];
        remote.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"up");
        remote.write_all(b"ok").await?;
        client.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ok");
        assert_eq!(engine.tracker().upload_total(), 2);
        assert_eq!(engine.tracker().download_total(), 2);
        let flow = &engine.tracker().snapshot()["connections"][0];
        assert_eq!(flow["outbound"], "DIRECT");
        assert!(engine.tracker().close(flow["id"].as_u64().unwrap()));
        assert_eq!(remote.read(&mut buf).await?, 0);
        Ok::<_, io::Error>(())
    };
    timeout(WAIT, async {
        tokio::try_join!(engine.handle_tcp(local, CLIENT, dst, 0), check)
    })
    .await??;
    assert_eq!(engine.tracker().active_count(), 0);
    Ok(())
}

/// Both networks of every ingress route through `begin`, so the per-protocol
/// switch must be honoured here and not only by the rule-match preview.
#[test]
fn protocol_switch_bypasses_rules_for_new_flows() {
    let engine = engine(Some("127.0.0.1:9".parse().unwrap()));
    let flows = FlowManager::new(
        engine.router().clone(),
        engine.pool().clone(),
        None,
        engine.tracker().clone(),
    );
    let target = Target::from_address("blocked.test:443").unwrap();
    for (switches, bypass) in [
        (serde_json::json!({}), false),
        (serde_json::json!({"Trojan": false}), false),
        (serde_json::json!({"VLESS": false}), true),
    ] {
        let document = serde_json::json!({
            "mode": "rule", "rules": [{"type": "MATCH", "target": "REJECT"}], "protocolRouting": switches,
        });
        let plan =
            crate::router::compile_routing_value(&document, RoutingMode::Rule, true).unwrap();
        engine.router().replace_plan(plan);
        for net in [NetProto::Tcp, NetProto::Udp] {
            let session = flows.begin(net, 0, "test".into(), &target);
            assert_eq!(session.is_ok(), bypass, "{document} {net:?}");
            if let Err(error) = session {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            }
        }
    }
}
