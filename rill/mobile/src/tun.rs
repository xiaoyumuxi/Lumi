use crate::control::{Live, log};
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, udp::UdpMsg};
use rill::{
    dns::{DnsConfig, DnsResolver},
    model::NodeConfig,
    tun::TunEngine,
};
use std::sync::atomic::Ordering::Relaxed;
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd, OwnedFd},
    sync::{Arc, mpsc::SyncSender},
    time::Duration,
};
use tokio::{
    io::{Interest, unix::AsyncFd},
    sync::mpsc,
    task::JoinSet,
};

const OPEN: Duration = Duration::from_secs(10);

pub async fn run(
    fd: OwnedFd,
    live: Arc<Live>,
    config: DnsConfig,
    ready: SyncSender<Arc<Live>>,
) -> io::Result<()> {
    // SAFETY: fd remains owned here; these commands take no pointer arguments.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: File owns this stable descriptor until AsyncFd deregisters it.
    let tun = unsafe { AsyncFd::register(File::from(fd)) }?;
    let (stack, Some(runner), Some(udp), Some(tcp)) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .tcp_recv_buffer_size(65536)
        .tcp_send_buffer_size(65536)
        .mtu(1500)
        .build()?
    else {
        return Err(io::Error::other("incomplete IP stack"));
    };
    let pool = live.pool.clone();
    let router = pool.router();
    let direct =
        Arc::new(NodeConfig::Direct { module_dir: None }.build().map_err(io::Error::other)?);
    // The process-wide direct resolver must not retain a stopped VPN's proxy
    // drivers, credentials or FakeIP history.
    let direct_pool = rill::pool::OutboundPool::new("local".into(), "Direct", true, direct.clone());
    let resolver = DnsResolver::new(config.clone(), direct_pool.router(), direct_pool, true)
        .map_err(io::Error::other)?;
    rill::dns::install_direct_resolver(Arc::new(resolver));
    let dns = Arc::new(
        DnsResolver::new(config, router.clone(), pool.clone(), true).map_err(io::Error::other)?,
    );
    let engine = Arc::new(TunEngine::new(
        router,
        pool,
        direct.clone(),
        true,
        live.tracker.clone(),
        dns,
        OPEN,
    ));
    let (mut sink, mut packets) = stack.split();
    let (rx, mut tx) = udp.split();
    let (replies, mut output) = mpsc::channel(64);
    ready
        .send(live.clone())
        .map_err(|_| io::ErrorKind::BrokenPipe)?;
    drop(ready);

    // Keep both pumps independently pollable even when a stack queue is full.
    // Dropping this select also drops the flow JoinSets, aborting all workers.
    tokio::select! {
        _ = live.tracker.monitor_network(&live.pool, Some(direct)) => Ok(()),
        result = runner => result,
        result = serve_tcp(tcp, engine.clone()) => result,
        result = serve_udp(rx, engine.clone(), replies) => result,
        result = async {
            while let Some(msg) = output.recv().await {
                tx.send(msg).await?;
            }
            Ok(())
        } => result,
        result = async {
            let mut buf = vec![0; 65536];
            loop {
                let n = tun.async_io(Interest::READABLE, |mut f| f.read(&mut buf)).await?;
                if n == 0 { return Ok(()); }
                live.up.fetch_add(n as u64,Relaxed);
                if let Err(e) = sink.send(buf[..n].to_vec()).await
                    && e.kind() != io::ErrorKind::InvalidInput
                {
                    return Err(e);
                }
            }
        } => result,
        result = async {
            while let Some(packet) = packets.next().await {
                let packet = packet?;
                let n = tun.async_io(Interest::WRITABLE, |mut f| f.write(&packet)).await?;
                live.down.fetch_add(n as u64,Relaxed);
                if n != packet.len() { return Err(io::ErrorKind::WriteZero.into()); }
            }
            Ok(())
        } => result,
    }
}

async fn serve_tcp(
    mut tcp: netstack_smoltcp::TcpListener,
    engine: Arc<TunEngine>,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
            flow = tcp.next() => {
                let Some((stream, src, dst)) = flow else { return Ok(()) };
                if tasks.len() >= 128 { continue; }
                let engine = engine.clone();
                tasks.spawn(async move {
                    if let Err(e)=engine.handle_tcp(stream, src, dst, 0).await {
                        log("warn",if e.kind()==io::ErrorKind::PermissionDenied {"TCP 被拒绝"}else{"TCP 转发失败"});
                    }else{log("info","TCP 连接结束");}
                    Ok::<_, io::Error>(())
                });
            }
        }
    }
}

// A real A answer for a DIRECT domain would lose the hostname before TCP
// routing and fall through to GLOBAL. Preserve the domain until dial time.
fn direct_fake_answer(engine: &TunEngine, packet: &[u8]) -> Option<Vec<u8>> {
    use rill::{
        Target,
        dns::wire,
        router::{NetProto, RoutingMode, RuleAction},
    };
    let plan = engine.router().snapshot();
    if plan.mode != RoutingMode::Rule || !engine.dns().config().fake_ip {
        return None;
    }
    let q = wire::parse_query(packet).ok()?;
    if q.qclass != wire::CLASS_IN || q.qtype != wire::TYPE_A {
        return None;
    }
    let target = Target::from_address(&format!("{}:53", q.qname))?;
    if plan
        .evaluate_for(engine.pool().primary_protocol(), NetProto::Udp, &target)
        .action
        != RuleAction::Direct
    {
        return None;
    }
    Some(wire::build_a_response(
        &q,
        engine.dns().fake_ip().allocate_v4(&q.qname),
        1,
    ))
}

async fn serve_udp(
    mut rx: netstack_smoltcp::udp::ReadHalf,
    engine: Arc<TunEngine>,
    replies: mpsc::Sender<UdpMsg>,
) -> io::Result<()> {
    let mut flows = engine.udp_flows(replies.clone());
    let mut dns_tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = dns_tasks.join_next(), if !dns_tasks.is_empty() => (),
            packet = rx.next() => {
                let Some((data, src, dst)) = packet else { return Ok(()) };
                if dst.port() != 53 {
                    // Preserve packet order. A full queue or rejected route is
                    // a datagram loss, never a reason to dial directly.
                    let _ = flows.send(src, dst, &data);
                    continue;
                }
                if dns_tasks.len() >= 64 { continue; }
                let engine = engine.clone();
                let replies = replies.clone();
                dns_tasks.spawn(async move {
                    let answer = match direct_fake_answer(&engine, &data) {
                        Some(answer) => answer,
                        None => match engine.dns().resolve_packet_async(&data).await {
                            Ok(answer) => answer,
                            Err(_) => return,
                        },
                    };
                    let _ = replies.try_send((answer, dst, src));
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rill::{Target, builtin::Outbound, dispatch::Driver, pool::OutboundPool};
    use std::os::unix::net::UnixDatagram;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Mock {
        opened: Arc<Mutex<Vec<String>>>,
    }

    impl Driver for Mock {
        type Connection = tokio::io::DuplexStream;

        async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
            self.opened.lock().unwrap().push(target.address());
            Ok(tokio::io::duplex(64).0)
        }

        async fn relay_stream<L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
            &self,
            mut local: L,
            _: Self::Connection,
        ) -> io::Result<()> {
            let mut buf = [0u8; 512];
            loop {
                let n = local.read(&mut buf).await?;
                if n == 0 {
                    return Ok(());
                }
                local.write_all(&buf[..n]).await?;
            }
        }
    }

    fn dns_query() -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["demo", "invalid"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        query
    }

    async fn udp_dns_fakeip(peer: &tokio::net::UnixDatagram) -> io::Result<[u8; 4]> {
        let query = dns_query();
        let mut packet = vec![
            0x45,
            0,
            0,
            (20 + 8 + query.len()) as u8,
            0,
            0,
            0,
            0,
            64,
            17,
            0,
            0,
            10,
            0,
            0,
            2,
            10,
            0,
            0,
            1,
            0x12,
            0x34,
            0,
            53,
            0,
            0,
            0,
            0,
        ];
        packet.extend_from_slice(&query);
        let udp_len = (8 + query.len()) as u16;
        packet[24..26].copy_from_slice(&udp_len.to_be_bytes());
        netstack_smoltcp::smoltcp::wire::Ipv4Packet::new_unchecked(&mut packet[..]).fill_checksum();
        peer.send(&packet).await?;
        let mut answer = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(3), peer.recv(&mut answer)).await??;
        assert_eq!(
            &answer[12..24],
            &[10, 0, 0, 1, 10, 0, 0, 2, 0, 53, 0x12, 0x34]
        );
        assert_eq!(&answer[28..30], &[0x12, 0x34]);
        assert!(answer[30] & 0x80 != 0);
        let ip: [u8; 4] = answer[n - 4..n].try_into().unwrap();
        assert_eq!(&ip[..2], &[198, 18]);
        Ok(ip)
    }

    async fn tcp_round_trip(peer: &tokio::net::UnixDatagram, fake_ip: [u8; 4]) -> io::Result<()> {
        use netstack_smoltcp::smoltcp::wire::{IpAddress, Ipv4Packet, TcpPacket};
        let mut packet = vec![
            0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, fake_ip[0], fake_ip[1],
            fake_ip[2], fake_ip[3], 0x12, 0x34, 0x01, 0xBB, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0x40,
            0, 0, 0, 0, 0,
        ];
        let dst = IpAddress::v4(fake_ip[0], fake_ip[1], fake_ip[2], fake_ip[3]);
        let checksum = |frame: &mut [u8], dst: IpAddress| {
            Ipv4Packet::new_unchecked(&mut frame[..]).fill_checksum();
            TcpPacket::new_unchecked(&mut frame[20..])
                .fill_checksum(&IpAddress::v4(10, 0, 0, 2), &dst);
        };
        checksum(&mut packet, dst);
        peer.send(&packet).await?;
        let mut buf = [0; 1500];
        let n = peer.recv(&mut buf).await?;
        let syn = TcpPacket::new_checked(&buf[20..n]).unwrap();
        assert!(syn.syn() && syn.ack());
        packet[28..32].copy_from_slice(&syn.seq_number().0.wrapping_add(1).to_be_bytes());
        packet[27] = 2;
        packet[33] = 0x18;
        packet.extend_from_slice(b"hello");
        packet[3] = packet.len() as u8;
        checksum(&mut packet, dst);
        peer.send(&packet).await?;
        let mut reply = Vec::new();
        while reply.len() < 5 {
            let n = peer.recv(&mut buf).await?;
            let segment = TcpPacket::new_checked(&buf[20..n]).unwrap();
            assert!(!segment.rst());
            reply.extend_from_slice(segment.payload());
        }
        assert_eq!(&reply[..5], b"hello");
        packet[44] |= 128;
        Ok(())
    }

    #[tokio::test]
    async fn simulated_fd_tcp_dns_and_udp() -> io::Result<()> {
        let (fd, peer) = UnixDatagram::pair()?;
        fd.set_nonblocking(true)?;
        peer.set_nonblocking(true)?;
        let peer = tokio::net::UnixDatagram::from_std(peer)?;
        let (ready, status) = std::sync::mpsc::sync_channel(1);
        let opened = Arc::new(Mutex::new(Vec::new()));
        let driver = Arc::new(Outbound::new(Mock {
            opened: opened.clone(),
        }));
        let live = Live::new(OutboundPool::new(
            "mock".into(),
            "Other",
            true,
            driver.clone(),
        ));
        let task = tokio::spawn(run(fd.into(), live.clone(), DnsConfig::default(), ready));
        tokio::task::spawn_blocking(move || status.recv_timeout(Duration::from_secs(3)))
            .await
            .unwrap()
            .unwrap();
        let rules = serde_json::json!({"mode":"rule","rules":[{"type":"DOMAIN","payload":"demo.invalid","target":"DIRECT"}]});
        let router = live.pool.router();
        router.replace_plan(
            rill::router::compile_routing_value(&rules, rill::router::RoutingMode::Global, true)
                .unwrap(),
        );
        let fake_ip = udp_dns_fakeip(&peer).await?;
        router.set_mode(rill::router::RoutingMode::Global);
        timeout_tcp(&peer, fake_ip).await?;
        let snapshot = live.tracker.snapshot();
        assert_eq!(snapshot["connections"][0]["target"], "demo.invalid:443");
        assert_eq!(snapshot["connections"][0]["upload"], 5);
        assert_eq!(
            *opened.lock().unwrap(),
            vec!["demo.invalid:443".to_string()]
        );
        assert!(live.up.load(Relaxed) > 0 && live.down.load(Relaxed) > 0);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(live);
        tokio::time::timeout(Duration::from_secs(1), async {
            while Arc::strong_count(&driver) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        Ok(())
    }

    async fn timeout_tcp(peer: &tokio::net::UnixDatagram, fake_ip: [u8; 4]) -> io::Result<()> {
        tokio::time::timeout(Duration::from_secs(3), tcp_round_trip(peer, fake_ip)).await??;
        Ok(())
    }
}
