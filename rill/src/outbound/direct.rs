use crate::{
    dispatch::Driver,
    socks::Target,
    udp::{self, BUFFER, IDLE, respond},
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpStream, UdpSocket, lookup_host},
    sync::mpsc,
    time::{sleep, timeout},
};

pub(super) struct Direct;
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
        udp::serve_fixed(control, hint, deadline, move |flow| async move {
            let socket = timeout(deadline, connect_direct(&flow.dst)).await??;
            direct(socket, flow.relay, flow.client, flow.queue).await
        })
        .await
    }
}
async fn connect_direct(dst: &Target) -> io::Result<UdpSocket> {
    let peer = lookup_host(dst.address())
        .await?
        .next()
        .ok_or(io::ErrorKind::AddrNotAvailable)?;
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
