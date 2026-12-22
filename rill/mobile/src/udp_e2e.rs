//! Exercise the Android packet path at the VPN file descriptor, not at the router.
use crate::{control::Live, tun};
use netstack_smoltcp::smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};
use rill::{dns::DnsConfig, pool::OutboundPool};
use rill_loader::StreamProtocolModule;
use rill_sdk::ADDR_IPV4;
use serde_json::{Value, json};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::mpsc,
    time::Duration,
};
use tokio::{
    net::{UdpSocket, UnixDatagram},
    time::timeout,
};

const LOCAL: &str = "127.0.0.1:0";
const APP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const APP_PORT: u16 = 41000;
const CIPHER: &str = "aes-256-gcm";
const PASSWORD: &str = "local-udp-integration";
const WAIT: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(500);

async fn with_tun(
    routing: Value,
    check: impl AsyncFnOnce(UnixDatagram, UdpSocket) -> io::Result<()>,
) -> io::Result<()> {
    let proxy = UdpSocket::bind(LOCAL).await?;
    let pool = OutboundPool::from_json(
        &json!({
            "primary": "loopback-ss",
            "nodes": [{
                "name": "loopback-ss",
                "config": {"type": "shadowsocks", "server": proxy.local_addr()?.to_string(),
                    "cipher": CIPHER, "password": PASSWORD}
            }],
            "routing": routing
        })
        .to_string(),
    )
    .unwrap();
    let (fd, peer) = std::os::unix::net::UnixDatagram::pair()?;
    peer.set_nonblocking(true)?;
    let peer = UnixDatagram::from_std(peer)?;
    let (ready, status) = mpsc::sync_channel(1);
    // Keep run in this scope: an early exit fails even a negative assertion,
    // and dropping the future tears down the pumps and all their flow tasks.
    tokio::select! {
        result = tun::run(fd.into(), Live::new(pool), DnsConfig::default(), ready) => {
            panic!("TUN stopped during UDP exercise: {result:?}");
        }
        result = timeout(Duration::from_secs(12), async {
            tokio::task::spawn_blocking(move || status.recv_timeout(WAIT)).await?.unwrap();
            check(peer, proxy).await
        }) => result.expect("UDP exercise timed out"),
    }
}

async fn inject(peer: &UnixDatagram, dst: SocketAddr, data: &[u8]) -> io::Result<()> {
    assert_eq!(dst.ip(), Ipv4Addr::LOCALHOST);
    let udp = UdpRepr {
        src_port: APP_PORT,
        dst_port: dst.port(),
    };
    let ip = Ipv4Repr {
        src_addr: APP,
        dst_addr: Ipv4Addr::LOCALHOST,
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + data.len(),
        hop_limit: 64,
    };
    let mut bytes = vec![0; ip.buffer_len() + ip.payload_len];
    let mut packet = Ipv4Packet::new_unchecked(&mut bytes[..]);
    let caps = Default::default();
    ip.emit(&mut packet, &caps);
    udp.emit(
        &mut UdpPacket::new_unchecked(packet.payload_mut()),
        &ip.src_addr.into(),
        &ip.dst_addr.into(),
        data.len(),
        |buf| buf.copy_from_slice(data),
        &caps,
    );
    assert_eq!(peer.send(&bytes).await?, bytes.len());
    Ok(())
}

async fn expect_reply(peer: &UnixDatagram, from: SocketAddr, data: &[u8]) -> io::Result<()> {
    let mut buf = [0; 1500];
    let n = timeout(WAIT, peer.recv(&mut buf))
        .await
        .unwrap_or_else(|_| panic!("missing TUN UDP reply from {from}: {data:?}"))?;
    let ip = Ipv4Packet::new_checked(&buf[..n]).unwrap();
    assert_eq!(ip.version(), 4);
    assert_eq!(ip.total_len() as usize, n);
    assert!(ip.verify_checksum());
    assert_eq!(ip.next_header(), IpProtocol::Udp);
    assert_eq!(from.ip(), ip.src_addr());
    assert_eq!(ip.dst_addr(), APP);
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(udp.len() as usize, ip.payload().len());
    assert_ne!(udp.checksum(), 0);
    assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
    assert_eq!((udp.src_port(), udp.dst_port()), (from.port(), APP_PORT));
    assert_eq!(udp.payload(), data);
    Ok(())
}

async fn receive(socket: &UdpSocket, expected: &[u8]) -> io::Result<SocketAddr> {
    let mut buf = [0; 1500];
    let (n, from) = timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .unwrap_or_else(|_| panic!("UDP endpoint did not receive {expected:?}"))?;
    assert_eq!(&buf[..n], expected);
    assert!(from.ip().is_loopback());
    Ok(from)
}

// Single-association Shadowsocks UDP server. Only the bound test endpoint is
// permitted. Both directions use the project's real AEAD protocol module;
// replies come exclusively from datagrams received on the egress socket.
async fn serve_ss(proxy: &UdpSocket, egress: UdpSocket, allowed: SocketAddr) -> io::Result<()> {
    // SAFETY: the statically linked module exports a process-lifetime descriptor.
    let descriptor = unsafe { &*ss::rill_module_v3() };
    let module = StreamProtocolModule::from_descriptor("ss", descriptor)?;
    let config = module.create_config(&serde_json::to_vec(&json!({
        "cipher": CIPHER, "password": PASSWORD
    }))?)?;
    let mut client = None;
    let mut wire = [0; 2048];
    let mut plain = [0; 1500];
    loop {
        tokio::select! {
            packet = proxy.recv_from(&mut wire) => {
                let (n, from) = packet?;
                assert!(from.ip().is_loopback());
                assert_eq!(*client.get_or_insert(from), from, "SS association was replaced");
                let request = config.open_udp(&wire[..n])?;
                // AES-256-GCM salt, IPv4 address header, payload and tag.
                assert_eq!(n, 32 + 7 + request.payload.len() + 16);
                assert_eq!(request.kind, ADDR_IPV4);
                let ip: [u8; 4] = request.address.try_into().unwrap();
                let dst = SocketAddr::from((ip, request.port));
                assert_eq!(dst, allowed);
                egress.send_to(&request.payload, dst).await?;
            }
            packet = egress.recv_from(&mut plain) => {
                let (n, src) = packet?;
                assert_eq!(src, allowed);
                let SocketAddr::V4(src) = src else { unreachable!() };
                let reply = config.seal_udp(ADDR_IPV4, &src.ip().octets(), src.port(), &plain[..n])?;
                proxy.send_to(&reply, client.unwrap()).await?;
            }
        }
    }
}

#[tokio::test]
async fn shadowsocks_udp_reuses_association_and_restores_replies() -> io::Result<()> {
    with_tun(json!({"mode": "global"}), async |peer, proxy| {
        let endpoint = UdpSocket::bind(LOCAL).await?;
        let dst = endpoint.local_addr()?;
        let egress = UdpSocket::bind(LOCAL).await?;
        let relay = egress.local_addr()?;
        tokio::select! {
            result = serve_ss(&proxy, egress, dst) => panic!("SS server stopped: {result:?}"),
            result = async {
                inject(&peer, dst, b"first\0\xff").await?;
                assert_eq!(receive(&endpoint, b"first\0\xff").await?, relay, "bypassed SS");
                endpoint.send_to(b"answer 1", relay).await?;
                expect_reply(&peer, dst, b"answer 1").await?;

                // After a completed exchange, queue two more before either is answered.
                inject(&peer, dst, b"second").await?;
                inject(&peer, dst, b"third").await?;
                for data in [b"second".as_slice(), b"third"] {
                    assert_eq!(receive(&endpoint, data).await?, relay, "bypassed SS");
                }
                for data in [b"answer 2".as_slice(), b"answer 3\xff"] {
                    endpoint.send_to(data, relay).await?;
                    expect_reply(&peer, dst, data).await?;
                }
                Ok::<_, io::Error>(())
            } => result?,
        }
        expect_quiet(&peer, &endpoint, &proxy).await
    })
    .await
}

async fn expect_quiet(
    peer: &UnixDatagram,
    endpoint: &UdpSocket,
    proxy: &UdpSocket,
) -> io::Result<()> {
    let mut at_endpoint = [0; 1500];
    let mut at_proxy = [0; 1500];
    let mut at_tun = [0; 1500];
    tokio::select! {
        biased;
        packet = endpoint.recv_from(&mut at_endpoint) => panic!("unexpected endpoint traffic: {packet:?}"),
        packet = proxy.recv_from(&mut at_proxy) => panic!("unexpected proxy traffic: {packet:?}"),
        packet = peer.recv(&mut at_tun) => panic!("unexpected TUN reply: {packet:?}"),
        _ = tokio::time::sleep(QUIET) => Ok(()),
    }
}

#[tokio::test]
async fn direct_udp_delivers_multiple_replies_and_reuses_socket() -> io::Result<()> {
    with_tun(json!({"mode": "direct"}), async |peer, proxy| {
        let endpoint = UdpSocket::bind(LOCAL).await?;
        let dst = endpoint.local_addr()?;
        inject(&peer, dst, b"request").await?;
        let client = receive(&endpoint, b"request").await?;
        for data in [b"reply 1", b"reply 2"] {
            endpoint.send_to(data, client).await?;
            expect_reply(&peer, dst, data).await?;
        }
        inject(&peer, dst, b"next").await?;
        assert_eq!(receive(&endpoint, b"next").await?, client);
        endpoint.send_to(b"reply 3", client).await?;
        expect_reply(&peer, dst, b"reply 3").await?;
        expect_quiet(&peer, &endpoint, &proxy).await
    })
    .await
}

#[tokio::test]
async fn rejected_udp_reaches_neither_proxy_nor_destination() -> io::Result<()> {
    let blocked = UdpSocket::bind(LOCAL).await?;
    let denied = blocked.local_addr()?;
    let routing = json!({"mode": "rule", "rules": [
        {"type": "DST-PORT", "payload": denied.port().to_string(), "target": "REJECT"},
        {"type": "NETWORK", "payload": "udp", "target": "DIRECT"}
    ]});
    with_tun(routing, async |peer, proxy| {
        inject(&peer, denied, b"must not escape").await?;
        // A subsequent permitted flow proves that the same FD and stack are live.
        let allowed = UdpSocket::bind(LOCAL).await?;
        let dst = allowed.local_addr()?;
        inject(&peer, dst, b"control").await?;
        let client = receive(&allowed, b"control").await?;
        allowed.send_to(b"ok", client).await?;
        expect_reply(&peer, dst, b"ok").await?;

        // A flow keyed only by the app socket could now send denied data to
        // the already-open DIRECT destination rather than the blocked one.
        inject(&peer, denied, b"still denied").await?;
        let mut buf = [0; 1500];
        tokio::select! {
            biased;
            packet = allowed.recv_from(&mut buf) => panic!("leaked to control flow: {packet:?}"),
            result = expect_quiet(&peer, &blocked, &proxy) => result,
        }
    })
    .await
}
