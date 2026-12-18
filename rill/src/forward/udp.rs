use crate::socks::{self, Host, Target};
use crate::tracker::ConnCounters;
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};

tokio::task_local! {
    pub(crate) static UDP_COUNTERS: Arc<ConnCounters>;
    static INBOUND_ALLOW_LAN: bool;
}

pub(crate) fn allow_lan_enabled() -> bool {
    INBOUND_ALLOW_LAN.try_with(|value| *value).unwrap_or(false)
}

pub(crate) async fn scope_allow_lan<F: Future>(allow_lan: bool, future: F) -> F::Output {
    INBOUND_ALLOW_LAN.scope(allow_lan, future).await
}

pub(crate) async fn scope_udp<F: Future>(
    counters: Arc<ConnCounters>,
    future: F,
) -> F::Output {
    UDP_COUNTERS.scope(counters, future).await
}

static ASSOCIATIONS: Semaphore = Semaphore::const_new(128);
static FLOWS: Semaphore = Semaphore::const_new(512);
const MAX_TARGETS: usize = 64;
const QUEUE: usize = 8;
pub(crate) const IDLE: Duration = Duration::from_secs(60);
pub(crate) const BUFFER: usize = 65536;

// The hint describes the sender, never a destination. Do not resolve it.
fn source(peer: SocketAddr, hint: Target) -> Option<SocketAddr> {
    let Host::Ip(ip) = hint.host else { return None };
    let allow_lan = allow_lan_enabled();
    if !crate::is_allowed_client(peer.ip(), allow_lan)
        || (!ip.is_unspecified() && ip != peer.ip())
    {
        return None;
    }
    Some(SocketAddr::new(peer.ip(), hint.port))
}

pub(crate) fn accept<'a>(
    client: &mut SocketAddr,
    from: SocketAddr,
    packet: &'a [u8],
) -> Option<(Target, &'a [u8])> {
    if from.port() == 0
        || from.ip() != client.ip()
        || (client.port() != 0 && from.port() != client.port())
    {
        return None;
    }
    let parsed = socks::datagram(packet)?;
    // A malformed or fragmented datagram cannot claim an unspecified port.
    client.set_port(from.port());
    let _ = UDP_COUNTERS.try_with(|counters| counters.add_upload(parsed.1.len() as u64));
    Some(parsed)
}

pub async fn serve<F: Future<Output = io::Result<()>> + Send>(
    mut socket: TcpStream,
    hint: Target,
    run: impl FnOnce(UdpSocket, SocketAddr) -> F,
    deadline: Duration,
) -> io::Result<()> {
    let local = socket.local_addr()?;
    let local_ok = local.ip().is_loopback()
        || (allow_lan_enabled() && crate::bind_ip_allowed(local.ip(), true));
    let Some(client) = source(socket.peer_addr()?, hint).filter(|_| local_ok) else {
        return socks::reply(&mut socket, 2).await;
    };
    let Ok(_permit) = ASSOCIATIONS.try_acquire() else {
        return socks::reply(&mut socket, 1).await;
    };
    let Ok(relay) = UdpSocket::bind((local.ip(), 0)).await else {
        return socks::reply(&mut socket, 1).await;
    };
    let reply = Target::from(relay.local_addr()?).packet([5, 0, 0], &[]);
    timeout(deadline, socket.write_all(&reply)).await??;

    // Dropping the relay future also drops its JoinSet (aborting dials and
    // workers), or the upstream session, even during upstream setup.
    let mut control = [0];
    let result = tokio::select! {
        biased;
        result = socket.read(&mut control) => result.map(|_| ()),
        result = run(relay, client) => result,
    };
    // Let aborted workers drop their relay socket before the control socket
    // closes, so the association's UDP port is released immediately.
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    result
}

pub(crate) async fn respond(relay: &UdpSocket, client: SocketAddr, src: &Target, data: &[u8]) {
    // Oversized packets and local send errors are datagram losses, not
    // reasons to tear down a stream or the SOCKS association.
    let _ = UDP_COUNTERS.try_with(|counters| counters.add_download(data.len() as u64));
    let packet = src.packet([0; 3], data);
    let _ = timeout(Duration::from_secs(1), relay.send_to(&packet, client)).await;
}

pub(crate) struct Flow {
    pub relay: Arc<UdpSocket>,
    pub client: SocketAddr,
    pub dst: Target,
    pub queue: mpsc::Receiver<Vec<u8>>,
}

pub(crate) async fn serve_fixed<F: Future<Output = io::Result<()>> + Send + 'static>(
    control: TcpStream,
    hint: Target,
    deadline: Duration,
    start: impl Fn(Flow) -> F + Send,
) -> io::Result<()> {
    serve(
        control,
        hint,
        |relay, client| fixed_targets(relay, client, start),
        deadline,
    )
    .await
}

async fn fixed_targets<F: Future<Output = io::Result<()>> + Send + 'static>(
    relay: UdpSocket,
    mut client: SocketAddr,
    start: impl Fn(Flow) -> F + Send,
) -> io::Result<()> {
    let relay = Arc::new(relay);
    let mut buf = vec![0; BUFFER];
    let mut flows = HashMap::<Target, mpsc::Sender<Vec<u8>>>::new();
    let mut workers = JoinSet::new();
    loop {
        let (n, from) = tokio::select! {
            biased;
            _ = workers.join_next(), if !workers.is_empty() => {
                flows.retain(|_, tx| !tx.is_closed());
                continue;
            }
            packet = relay.recv_from(&mut buf) => packet?,
        };
        let Some((dst, data)) = accept(&mut client, from, &buf[..n]) else {
            continue;
        };
        if let Some(tx) = flows.get(&dst) {
            // A congested target must not backpressure unrelated flows.
            if let Ok(slot) = tx.try_reserve() {
                slot.send(data.to_vec());
            }
            continue;
        }
        if workers.len() >= MAX_TARGETS {
            continue;
        }
        let Ok(permit) = FLOWS.try_acquire() else {
            continue;
        };
        let (tx, rx) = mpsc::channel(QUEUE);
        let _ = tx.try_send(data.to_vec());
        flows.insert(dst.clone(), tx);
        let relay = relay.clone();
        let work = start(Flow {
            relay,
            client,
            dst,
            queue: rx,
        });
        let counters = UDP_COUNTERS.try_with(Clone::clone).ok();
        workers.spawn(async move {
            let _permit = permit;
            match counters {
                Some(counters) => UDP_COUNTERS.scope(counters, work).await,
                None => work.await,
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hint_restricts_control_peer_and_port() {
        let peer = "127.0.0.1:3333".parse().unwrap();
        let hint = |addr| Target::from_address(addr).unwrap();
        assert!(source(peer, hint("127.0.0.2:53")).is_none());
        assert!(source(peer, hint("localhost:53")).is_none());
        assert!(source("192.0.2.1:80".parse().unwrap(), hint("0.0.0.0:53")).is_none());
        let mut client = source(peer, hint("0.0.0.0:53")).unwrap();
        let packet = hint("dns.example:53").packet([0; 3], b"query");
        assert!(accept(&mut client, peer, &packet).is_none());
        assert!(accept(&mut client, "127.0.0.1:53".parse().unwrap(), &packet).is_some());
    }

    #[test]
    fn only_first_valid_packet_pins_port() {
        let peer = "[::1]:1234".parse().unwrap();
        let mut client =
            source(peer, Target::from("[::]:0".parse::<SocketAddr>().unwrap())).unwrap();
        let packet = Target::from(peer).packet([0; 3], b"x");
        assert!(accept(&mut client, "127.0.0.1:1234".parse().unwrap(), &packet).is_none());
        assert!(accept(&mut client, peer, &packet[..4]).is_none());
        assert_eq!(client.port(), 0);
        assert!(accept(&mut client, peer, &packet).is_some());
        assert_eq!(client, peer);
        assert!(accept(&mut client, "[::1]:4321".parse().unwrap(), &packet).is_none());
    }
}
