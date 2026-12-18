use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, udp::UdpMsg};
use rill::{Target, builtin::Outbound, dispatch::Driver, socks};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr},
    os::fd::{AsRawFd, OwnedFd},
    sync::{Arc, mpsc::SyncSender},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest, unix::AsyncFd},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

const OPEN: Duration = Duration::from_secs(10);
const LOCAL: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);

pub async fn run(
    fd: OwnedFd,
    driver: Arc<Outbound>,
    ready: SyncSender<Result<(), String>>,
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
    let (mut sink, mut packets) = stack.split();
    let (rx, mut tx) = udp.split();
    let (replies, mut output) = mpsc::channel(64);
    ready.send(Ok(())).map_err(|_| io::ErrorKind::BrokenPipe)?;
    drop(ready);

    // Keep both pumps independently pollable even when a stack queue is full.
    // Dropping this select also drops the flow JoinSets, aborting all workers.
    tokio::select! {
        result = runner => result,
        result = serve_tcp(tcp, driver.clone()) => result,
        result = serve_udp(rx, driver.clone(), replies) => result,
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
                if n != packet.len() { return Err(io::ErrorKind::WriteZero.into()); }
            }
            Ok(())
        } => result,
    }
}

// Driver::relay requires a real TcpStream, including for framed transports.
async fn pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind(LOCAL).await?;
    let client = TcpStream::connect(listener.local_addr()?).await?;
    let (server, peer) = listener.accept().await?;
    if peer != client.local_addr()? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    Ok((client, server))
}

async fn serve_tcp(
    mut tcp: netstack_smoltcp::TcpListener,
    driver: Arc<Outbound>,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
            flow = tcp.next() => {
                let Some((mut stream, _, dst)) = flow else { return Ok(()) };
                if tasks.len() >= 128 { continue; }
                let driver = driver.clone();
                tasks.spawn(async move {
                    let target = Target::from(dst);
                    let (remote, (mut client, server)) = timeout(OPEN, async {
                        tokio::try_join!(driver.open(&target), pair())
                    }).await??;
                    tokio::try_join!(driver.relay(server, remote), tokio::io::copy_bidirectional(&mut stream, &mut client))?;
                    Ok::<_, io::Error>(())
                });
            }
        }
    }
}

async fn dns(driver: &Outbound, query: &[u8]) -> io::Result<Vec<u8>> {
    if !(12..=65535).contains(&query.len()) || query[2] & 128 != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let target = Target::from(SocketAddr::from(([1, 1, 1, 1], 53)));
    let remote = driver.open(&target).await?;
    let (mut client, server) = pair().await?;
    let exchange = async {
        client.write_u16(query.len() as u16).await?;
        client.write_all(query).await?;
        let len = client.read_u16().await? as usize;
        if !(12..=65507).contains(&len) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut answer = vec![0; len];
        client.read_exact(&mut answer).await?;
        if answer[..2] != query[..2] || answer[2] & 128 == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(answer)
    };
    tokio::pin!(exchange);
    tokio::select! {
        result = &mut exchange => result,
        result = driver.relay(server, remote) => {
            result?;
            exchange.await
        }
    }
}

async fn serve_udp(
    mut rx: netstack_smoltcp::udp::ReadHalf,
    driver: Arc<Outbound>,
    replies: mpsc::Sender<UdpMsg>,
) -> io::Result<()> {
    let mut flows = HashMap::<_, mpsc::Sender<Vec<u8>>>::new();
    let mut tasks = JoinSet::new();
    let mut queries = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = queries.join_next(), if !queries.is_empty() => (),
            Some(_) = tasks.join_next(), if !tasks.is_empty() => flows.retain(|_, tx| !tx.is_closed()),
            packet = rx.next() => {
                let Some((data, src, dst)) = packet else { continue };
                let driver = driver.clone();
                let replies = replies.clone();
                if dst.port() == 53 {
                    if queries.len() >= 32 { continue; }
                    queries.spawn(async move {
                        if let Ok(Ok(answer)) = timeout(OPEN, dns(&driver, &data)).await {
                            let _ = replies.try_send((answer, dst, src));
                        }
                    });
                } else if let Some(tx) = flows.get(&(src, dst)).filter(|tx| !tx.is_closed()) {
                    let _ = tx.try_send(data);
                } else if tasks.len() < 64 {
                    let (tx, queue) = mpsc::channel(8);
                    let _ = tx.try_send(data);
                    flows.insert((src, dst), tx);
                    tasks.spawn(async move { associate(&driver, src, dst, queue, replies).await });
                }
            }
        }
    }
}

async fn associate(
    driver: &Outbound,
    src: SocketAddr,
    dst: SocketAddr,
    mut queue: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<UdpMsg>,
) -> io::Result<()> {
    let (mut control, server) = timeout(OPEN, pair()).await??;
    let socket = UdpSocket::bind(LOCAL).await?;
    let hint = Target::from(socket.local_addr()?);
    let target = Target::from(dst);
    let pump = async {
        // Rill binds its relay on the control socket's local IPv4 address.
        let mut reply = [0; 10];
        timeout(OPEN, control.read_exact(&mut reply)).await??;
        if reply[..8] != [5, 0, 0, 1, 127, 0, 0, 1] {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        socket
            .connect((
                Ipv4Addr::LOCALHOST,
                u16::from_be_bytes([reply[8], reply[9]]),
            ))
            .await?;
        let mut buf = vec![0; 65536];
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(60)) => return Ok(()),
                data = queue.recv() => {
                    let Some(data) = data else { return Ok(()) };
                    timeout(OPEN, socket.send(&target.packet([0; 3], &data))).await??;
                }
                n = socket.recv(&mut buf) => {
                    if let Some((from, data)) = socks::datagram(&buf[..n?])
                        && from == target
                    {
                        let _ = replies.try_send((data.to_vec(), dst, src));
                    }
                }
            }
        }
    };
    tokio::select! {
        result = driver.associate(server, hint, OPEN) => result,
        result = pump => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    struct Mock;

    impl Driver for Mock {
        type Connection = tokio::io::DuplexStream;

        async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
            assert_eq!(target.address(), "1.1.1.1:53");
            // No usable byte stream: DNS must go through the custom relay.
            Ok(tokio::io::duplex(64).0)
        }

        async fn relay(&self, mut local: TcpStream, _: Self::Connection) -> io::Result<()> {
            assert_eq!(local.read_u16().await?, 12);
            let mut query = [0; 12];
            local.read_exact(&mut query).await?;
            query[2] |= 128;
            local.write_u16(12).await?;
            local.write_all(&query).await
        }

        async fn associate(
            &self,
            mut control: TcpStream,
            hint: Target,
            _: Duration,
        ) -> io::Result<()> {
            let udp = UdpSocket::bind(LOCAL).await?;
            let bound = Target::from(udp.local_addr()?);
            control.write_all(&bound.packet([5, 0, 0], &[])).await?;
            let mut buf = [0; 128];
            loop {
                let (n, peer) = udp.recv_from(&mut buf).await?;
                assert_eq!(Target::from(peer), hint);
                let (dst, _) = socks::datagram(&buf[..n]).unwrap();
                assert_eq!(dst.address(), "10.0.0.1:123");
                udp.send_to(&buf[..n], peer).await?;
            }
        }
    }

    // Send a SYN followed by an ACK carrying a length-prefixed query. Unlike
    // UDP/53 this exercises the generic TCP bridge, not the DNS translator.
    async fn tcp_round_trip(peer: &tokio::net::UnixDatagram) -> io::Result<()> {
        use netstack_smoltcp::smoltcp::wire::{IpAddress, Ipv4Packet, TcpPacket};
        let mut packet = vec![
            0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1, 0x12, 0x34, 0, 53, 0,
            0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0x40, 0, 0, 0, 0, 0,
        ];
        let checksum = |frame: &mut [u8]| {
            Ipv4Packet::new_unchecked(&mut frame[..]).fill_checksum();
            TcpPacket::new_unchecked(&mut frame[20..])
                .fill_checksum(&IpAddress::v4(10, 0, 0, 2), &IpAddress::v4(1, 1, 1, 1));
        };
        checksum(&mut packet);
        peer.send(&packet).await?;
        let mut buf = [0; 1500];
        let n = peer.recv(&mut buf).await?;
        let syn = TcpPacket::new_checked(&buf[20..n]).unwrap();
        assert!(syn.syn() && syn.ack());
        packet[28..32].copy_from_slice(&syn.seq_number().0.wrapping_add(1).to_be_bytes());
        packet[27] = 2;
        packet[33] = 0x18;
        packet.extend([0, 12, 0xab, 0xcd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        packet[3] = packet.len() as u8;
        checksum(&mut packet);
        peer.send(&packet).await?;
        let mut reply = Vec::new();
        while reply.len() < 14 {
            let n = peer.recv(&mut buf).await?;
            let segment = TcpPacket::new_checked(&buf[20..n]).unwrap();
            assert!(!segment.rst());
            reply.extend_from_slice(segment.payload());
        }
        packet[44] |= 128;
        assert_eq!(reply, &packet[40..]);
        Ok(())
    }

    #[tokio::test]
    async fn simulated_fd_tcp_dns_and_udp() -> io::Result<()> {
        let (fd, peer) = UnixDatagram::pair()?;
        fd.set_nonblocking(true)?;
        peer.set_nonblocking(true)?;
        let peer = tokio::net::UnixDatagram::from_std(peer)?;
        let (ready, status) = std::sync::mpsc::sync_channel(1);
        let driver = Arc::new(Outbound::new(Mock));
        let task = tokio::spawn(run(fd.into(), driver.clone(), ready));
        tokio::task::spawn_blocking(move || status.recv_timeout(Duration::from_secs(3)))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        for port in [53, 123, 123] {
            let mut packet = [
                0x45, 0, 0, 40, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1, 0x12, 0x34, 0,
                port, 0, 20, 0, 0, 0xab, 0xcd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ];
            netstack_smoltcp::smoltcp::wire::Ipv4Packet::new_unchecked(&mut packet[..])
                .fill_checksum();
            peer.send(&packet).await?;
            let mut answer = [0; 128];
            let n = timeout(Duration::from_secs(3), peer.recv(&mut answer)).await??;
            assert_eq!(
                &answer[12..24],
                &[10, 0, 0, 1, 10, 0, 0, 2, 0, port, 0x12, 0x34]
            );
            if port == 53 {
                packet[30] |= 128;
            }
            assert_eq!(&answer[28..n], &packet[28..]);
        }
        timeout(Duration::from_secs(3), tcp_round_trip(&peer)).await??;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(1), async {
            while Arc::strong_count(&driver) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        Ok(())
    }
}
