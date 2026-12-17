#[cfg(feature = "static-direct")]
use crate::dispatch::Driver;
use crate::{
    socks::Target,
    udp::{self, BUFFER, IDLE, respond},
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpStream, UdpSocket, lookup_host},
    sync::mpsc,
    time::{sleep, timeout},
};

#[cfg(feature = "static-direct")]
pub(super) struct Direct;
#[cfg(feature = "static-direct")]
impl Driver for Direct {
    type Connection = TcpStream;
    async fn open(&self, target: &Target) -> io::Result<TcpStream> {
        TcpStream::connect(target.address()).await
    }
    async fn associate(
        &self,
        control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        associate(control, hint, deadline, connect_direct).await
    }
}

pub(super) async fn associate<F>(
    control: TcpStream,
    hint: Target,
    deadline: Duration,
    connect: impl Fn(SocketAddr) -> F + Clone + Send + 'static,
) -> io::Result<()>
where
    F: Future<Output = io::Result<UdpSocket>> + Send + 'static,
{
    udp::serve_fixed(control, hint, deadline, move |flow| {
        let connect = connect.clone();
        async move {
            let socket = timeout(deadline, async move {
                let peer = lookup_host(flow.dst.address())
                    .await?
                    .next()
                    .ok_or(io::ErrorKind::AddrNotAvailable)?;
                connect(peer).await
            })
            .await??;
            direct(socket, flow.relay, flow.client, flow.queue).await
        }
    })
    .await
}

#[cfg(feature = "static-direct")]
async fn connect_direct(peer: SocketAddr) -> io::Result<UdpSocket> {
    let bind = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(peer).await?;
    Ok(socket)
}

async fn direct(
    socket: UdpSocket,
    relay: Arc<UdpSocket>,
    client: SocketAddr,
    mut queue: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let src = Target::from(socket.peer_addr()?);
    let mut buf = vec![0; BUFFER];
    loop {
        tokio::select! {
            _ = sleep(IDLE) => return Ok(()),
            data = queue.recv() => {
                let Some(data) = data else { return Ok(()) };
                timeout(IDLE, socket.send(&data)).await??;
            }
            n = socket.recv(&mut buf) => respond(&relay, client, &src, &buf[..n?]).await,
        }
    }
}
