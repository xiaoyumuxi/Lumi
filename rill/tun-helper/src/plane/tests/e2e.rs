//! Isolated Windows acceptance tests. Only the Wintun device is substituted;
//! Rill and the pair of ephemeral tsnet peers run in separate processes.
use super::*;
use crate::udp_test::{assert_packet, packet};
use lumi_tun_helper::StartParams;
use serde_json::json;
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
};
use tokio::{io::AsyncWriteExt, net::TcpListener};

const LOCAL: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const MAGIC: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08receiver\x07example\x02ts\x03net\x00\x00\x01\x00\x01";
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn worker(outbound: SocketAddr, direct: SocketAddr) -> io::Result<(Process, StartParams)> {
    let mixed = TcpListener::bind(LOCAL).await?.local_addr()?;
    let dns = UdpSocket::bind(LOCAL).await?.local_addr()?;
    let params = StartParams {
        mixed_port: mixed.port(),
        dns_port: dns.port(),
        mtu: 1500,
        fake_ip_range: "198.19.0.0/16".into(),
        tailnet: true,
    };
    let pool = json!({
        "primary":"TAILSCALE", "nodes":[{"name":"TAILSCALE","config":{"type":"socks5","server":outbound.to_string()}}],
        "routing":{"mode":"rule","rules":[
            {"type":"IP-CIDR","payload":"100.64.0.0/10","target":"TAILSCALE"},
            {"type":"DOMAIN-SUFFIX","payload":"ts.net","target":"TAILSCALE"},
            {"type":"DOMAIN","payload":"lumi.invalid","target":"TAILSCALE"},
            {"type":"DOMAIN","payload":"real.invalid","target":"DIRECT"},
            {"type":"MATCH","target":"REJECT"}]},
        "dns":{"fakeIp":true,"fakeIpRange":params.fake_ip_range,"hosts":{"host.invalid":"192.0.2.1"},
            "directServer":direct.to_string(),"remoteServer":direct.to_string()}
    });
    let mut child = Process(
        Command::new(std::env::var_os("LUMI_RILL_BIN").expect("set LUMI_RILL_BIN"))
            .args([
                "--listen",
                &mixed.to_string(),
                "--inbound",
                "mixed",
                "--dns-listen",
                &dns.to_string(),
                "--lumi-pool-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?,
    );
    child
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(pool.to_string().as_bytes())?;
    // Require both listeners to belong to the same direct child, exactly as in SCM.
    crate::windows::worker::wait(std::process::id(), &params)
        .await?
        .check_ports(&params)?;
    Ok((child, params))
}

struct Device {
    plan: Plan,
    system_dns: crate::windows::worker::SystemDns,
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    task: tokio::task::JoinHandle<io::Result<()>>,
}
impl Device {
    fn start(p: &StartParams, owned: Option<Ipv4Addr>) -> io::Result<Self> {
        let plan = Plan::new(p).map_err(io::Error::other)?;
        let plane = Plane::for_fakeip(
            DataPlaneConfig {
                mixed_port: p.mixed_port,
                dns_port: p.dns_port,
                mtu: p.mtu,
            },
            plan,
        )?;
        if let Some(ip) = owned {
            plane.peers.simulate_installed(ip);
        }
        let (tx, input) = mpsc::channel(8);
        let (output, rx) = mpsc::channel(8);
        let system_dns = plane.system_dns();
        let task = tokio::spawn(plane.run(Raw {
            input: tokio::sync::Mutex::new(input),
            output,
        }));
        Ok(Self {
            plan,
            system_dns,
            tx,
            rx,
            task,
        })
    }
    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        timeout(Duration::from_secs(5), self.rx.recv())
            .await?
            .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }
    async fn exchange(
        &mut self,
        to: (Ipv4Addr, u16),
        data: &[u8],
        expected: &[u8],
    ) -> io::Result<()> {
        let src = (self.plan.local, 53007);
        self.tx.send(packet(src, to, data)).await.unwrap();
        assert_packet(&self.receive().await?, to, src, expected);
        Ok(())
    }
    async fn stop(self) -> io::Result<()> {
        drop(self.tx);
        timeout(Duration::from_secs(2), self.task).await??
    }
    async fn tcp_exchange(
        &mut self,
        dst: Ipv4Addr,
        port: u16,
        query: &[u8],
        answer: &[u8],
    ) -> io::Result<()> {
        use netstack_smoltcp::smoltcp::wire::{Ipv4Packet, TcpPacket};
        let src = self.plan.local;
        let mut frame = vec![0u8; 40];
        frame[0] = 0x45;
        frame[8] = 64;
        frame[9] = 6;
        frame[12..16].copy_from_slice(&src.octets());
        frame[16..20].copy_from_slice(&dst.octets());
        frame[20..22].copy_from_slice(&52012u16.to_be_bytes());
        frame[22..24].copy_from_slice(&port.to_be_bytes());
        frame[27] = 1;
        frame[32] = 0x50;
        frame[33] = 2;
        frame[34] = 0x40;
        let checksum = |p: &mut [u8]| {
            let n = p.len() as u16;
            p[2..4].copy_from_slice(&n.to_be_bytes());
            Ipv4Packet::new_unchecked(&mut p[..]).fill_checksum();
            TcpPacket::new_unchecked(&mut p[20..]).fill_checksum(&src.into(), &dst.into());
        };
        checksum(&mut frame);
        self.tx.send(frame.clone()).await.unwrap();
        let syn = self.receive().await?;
        let syn = TcpPacket::new_checked(&syn[20..]).unwrap();
        assert!(syn.syn() && syn.ack() && !syn.rst());
        frame[28..32].copy_from_slice(&syn.seq_number().0.wrapping_add(1).to_be_bytes());
        frame[27] = 2;
        frame[33] = 0x18;
        frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
        frame.extend_from_slice(query);
        checksum(&mut frame);
        self.tx.send(frame).await.unwrap();
        let mut data = Vec::new();
        for _ in 0..6 {
            let reply = self.receive().await?;
            let segment = TcpPacket::new_checked(&reply[20..]).unwrap();
            assert!(segment.verify_checksum(&dst.into(), &src.into()) && !segment.rst());
            data.extend_from_slice(segment.payload());
            if data.len() >= answer.len() + 2 {
                break;
            }
        }
        assert_eq!(data[..2], (answer.len() as u16).to_be_bytes());
        assert_eq!(&data[2..], answer);
        Ok(())
    }
}

#[tokio::test]
async fn system_dns_requires_an_observed_current_challenge() -> io::Result<()> {
    // No worker listens here. Both UDP and TCP challenges must terminate locally.
    let upstream = UdpSocket::bind(LOCAL).await?;
    let mut device = Device::start(
        &StartParams {
            mixed_port: 7890,
            dns_port: upstream.local_addr()?.port(),
            mtu: 1500,
            fake_ip_range: "198.19.0.0/24".into(),
            tailnet: false,
        },
        None,
    )?;
    let dns = (device.plan.dns, 53);
    let probe = device.system_dns.clone();
    let answer = SocketAddr::from((dns.0, 0));
    let query = || -> io::Result<Vec<u8>> {
        let name = probe.begin(dns.0)?;
        let mut q = A[..12].to_vec();
        for label in name.trim_end_matches('.').split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        Ok(q)
    };
    let stale = query()?;
    assert!(!probe.finish([answer].into_iter())); // cached or unrelated response
    let udp = query()?;
    assert!(probe.answer(&stale).is_none());
    assert!(probe.answer(A).is_none());
    let expected = wire::build_a_response(&wire::parse_query(&udp)?, dns.0, 0);
    device.exchange(dns, &udp, &expected).await?;
    assert!(!probe.finish([answer, SocketAddr::from(LOCAL)].into_iter()));
    let tcp = query()?;
    let expected = wire::build_a_response(&wire::parse_query(&tcp)?, dns.0, 0);
    device.tcp_exchange(dns.0, dns.1, &tcp, &expected).await?;
    assert!(probe.finish([answer].into_iter()));
    assert!(probe.answer(&tcp).is_none());
    assert_eq!(
        upstream.try_recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    device.stop().await
}

#[tokio::test]
#[ignore = "requires LUMI_RILL_BIN"]
async fn real_worker_dns_paths() -> io::Result<()> {
    let upstream = UdpSocket::bind(LOCAL).await?;
    let addr = upstream.local_addr()?;
    let tcp = TcpListener::bind(addr).await?;
    let (_child, params) = worker(addr, addr).await?;
    let mut device = Device::start(&params, None)?;
    let dns = (device.plan.dns, 53);
    let question = |label: &[u8]| {
        let mut q = A.to_vec();
        q[13..17].copy_from_slice(label);
        q
    };
    let host = question(b"host");
    device
        .exchange(
            dns,
            &host,
            &wire::build_a_response(&wire::parse_query(&host)?, Ipv4Addr::new(192, 0, 2, 1), 300),
        )
        .await?;
    let reject = question(b"deny");
    device
        .exchange(
            dns,
            &reject,
            &wire::build_rcode(&wire::parse_query(&reject)?, wire::RCODE_NXDOMAIN),
        )
        .await?;
    let real = question(b"real");
    let q = wire::parse_query(&real)?;
    let expected = wire::build_a_response(&q, Ipv4Addr::new(192, 0, 2, 42), 60);
    let direct = async {
        let mut buf = [0u8; 512];
        let (n, peer) = upstream.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], real);
        upstream.send_to(&wire::build_truncated(&q), peer).await?;
        let (mut stream, _) = tcp.accept().await?;
        let n = stream.read_u16().await? as usize;
        stream.read_exact(&mut buf[..n]).await?;
        assert_eq!(&buf[..n], real);
        stream.write_u16(expected.len() as u16).await?;
        stream.write_all(&expected).await?;
        Ok::<_, io::Error>(())
    };
    timeout(Duration::from_secs(6), async {
        tokio::try_join!(direct, device.exchange(dns, &real, &expected))
    })
    .await??;
    // An answer with the right ID but a different question must not be forwarded.
    let mismatch = async {
        let mut buf = [0u8; 512];
        let (_, peer) = upstream.recv_from(&mut buf).await?;
        upstream
            .send_to(&wire::build_empty_noerror(&wire::parse_query(&host)?), peer)
            .await?;
        Ok::<_, io::Error>(())
    };
    let fail = wire::build_rcode(&q, wire::RCODE_SERVFAIL);
    timeout(Duration::from_secs(6), async {
        tokio::try_join!(mismatch, device.exchange(dns, &real, &fail))
    })
    .await??;
    let fake = wire::build_a_response(&wire::parse_query(A)?, Ipv4Addr::new(198, 19, 0, 3), 1);
    device.exchange(dns, A, &fake).await?;
    device.tcp_exchange(dns.0, dns.1, A, &fake).await?;
    device.stop().await
}

// Separate opt-in: bind only a dedicated loopback TCP/53 endpoint. No adapter,
// system resolver preferences or production DNS listeners are touched.
#[tokio::test]
#[ignore = "requires LUMI_RILL_BIN, a free TCP 127.0.0.2:53 and Resolve-DnsName"]
async fn windows_dns_client_tcp() -> io::Result<()> {
    let server = TcpListener::bind("127.0.0.2:53").await?;
    let upstream = UdpSocket::bind(LOCAL).await?.local_addr()?;
    let (_child, p) = worker(upstream, upstream).await?;
    let listener = tokio::spawn(lumi_tun_helper::serve_dns_tcp(
        server,
        (Ipv4Addr::LOCALHOST, p.dns_port).into(),
    ));
    let result = tokio::task::spawn_blocking(|| {
        Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command",
            "$ErrorActionPreference='Stop'; (Resolve-DnsName -Server 127.0.0.2 -TcpOnly -QuickTimeout -DnsOnly -NoHostsFile -Type A -Name lumi.invalid.).IPAddress"])
            .output()
    }).await??;
    listener.abort();
    assert!(
        result.status.success(),
        "Resolve-DnsName: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "198.19.0.3");
    Ok(())
}

#[tokio::test]
#[ignore = "requires LUMI_RILL_BIN and LUMI_UDP_FIXTURE_BIN"]
async fn real_worker_go_udp() -> io::Result<()> {
    let mut fixture = Process(
        Command::new(std::env::var_os("LUMI_UDP_FIXTURE_BIN").expect("set LUMI_UDP_FIXTURE_BIN"))
            .args(["-test.run=^TestLocalTailnetUDP$", "-test.timeout=45s"])
            .env("LUMI_UDP_FIXTURE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut line = String::new();
    let mut output = BufReader::new(fixture.0.stdout.take().unwrap());
    output.read_line(&mut line)?;
    let (proxy, peer) = line
        .trim()
        .strip_prefix("READY ")
        .expect("tsnet pair not ready")
        .split_once(' ')
        .unwrap();
    let proxy: SocketAddr = proxy.parse().unwrap();
    let peer: Ipv4Addr = peer.parse().unwrap();
    assert!(proxy.ip().is_loopback());
    let upstream = UdpSocket::bind(LOCAL).await?;
    let (_child, params) = worker(proxy, upstream.local_addr()?).await?;
    let mut device = Device::start(&params, Some(peer))?;
    let fake = Ipv4Addr::new(198, 19, 0, 3);
    let answer = wire::build_a_response(&wire::parse_query(MAGIC)?, fake, 1);
    device
        .exchange((device.plan.dns, 53), MAGIC, &answer)
        .await?;
    for dst in [fake, peer] {
        for payload in [&b"udp"[..], &[42; 1200], b"again"] {
            device.exchange((dst, 8081), payload, payload).await?;
        }
    }
    // Domain restoration for TCP goes through Rill's own FakeIP table.
    device.tcp_exchange(fake, 8081, b"hello", b"hello").await?;
    assert!(upstream.try_recv_from(&mut [0; 512]).is_err());
    device.stop().await?;
    let mut unowned = Device::start(&params, None)?;
    unowned
        .tx
        .send(packet((unowned.plan.local, 53007), (peer, 8081), b"ignore"))
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(250), unowned.rx.recv())
            .await
            .is_err()
    );
    unowned.stop().await?;
    drop(fixture.0.stdin.take());
    assert!(fixture.0.wait()?.success());
    Ok(())
}
