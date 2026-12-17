use super::{Outbound, Parameters, trust};
use crate::{
    dispatch::Driver,
    model::{Proxy, Secret, Server, Tls},
    socks::Target,
    udp::{self, BUFFER, IDLE, accept, respond},
};
use rsteria2::DuplexStream;
use std::{env, io, net::SocketAddr, time::Duration};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::{sleep, timeout},
};

pub(super) fn factory(p: &mut Parameters) -> Result<Outbound, &'static str> {
    let server = p.server()?;
    let tls = Some(p.tls()?);
    let proxy = Proxy::Hy2 {
        auth: Secret::new(
            env::var("RILL_HY2_AUTH").map_err(|_| "missing or invalid RILL_HY2_AUTH")?,
        ),
        up_mbps: p
            .args
            .opt_value_from_str("--up-mbps")
            .map_err(|_| "invalid arguments")?,
        down_mbps: p
            .args
            .opt_value_from_str("--down-mbps")
            .map_err(|_| "invalid arguments")?,
    };
    p.remote(server, tls, proxy)
}
struct Hy2(rsteria2::ReconnectableClient);
pub(super) fn build(
    server: Server,
    tls: Tls,
    auth: String,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
) -> Result<Outbound, &'static str> {
    let Server { host, port } = server;
    let name = tls.sni.unwrap_or_else(|| host.clone());
    let (_, ca_pem) = trust(tls.ca)?;
    // rsteria2 expects bytes per second, with zero selecting auto.
    let rate = |mbps: Option<u32>| u64::from(mbps.unwrap_or_default()) * 125_000;
    Ok(Outbound::new(Hy2(rsteria2::ReconnectableClient::new(
        rsteria2::Config {
            // rsteria2 splits at the last colon and passes the host to
            // lookup_host((host, port)), which expects unbracketed IPv6.
            server_addr: format!("{host}:{port}"),
            server_name: name,
            auth,
            tx_bps: rate(up_mbps),
            rx_bps: rate(down_mbps),
            ca_pem,
            fast_open: false,
            ..Default::default()
        },
    ))))
}
impl Driver for Hy2 {
    type Connection = DuplexStream;
    async fn open(&self, target: &Target) -> io::Result<DuplexStream> {
        self.0
            .tcp_connect(&target.address())
            .await
            .map_err(io::Error::other)
    }
    async fn associate(
        &self,
        control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        udp::serve(
            control,
            hint,
            |relay, client| hy2(relay, client, &self.0, deadline),
            deadline,
        )
        .await
    }
}
async fn hy2(
    relay: UdpSocket,
    mut client: SocketAddr,
    proxy: &rsteria2::ReconnectableClient,
    deadline: Duration,
) -> io::Result<()> {
    let mut buf = vec![0; BUFFER];
    loop {
        let (n, from) = relay.recv_from(&mut buf).await?;
        let Some((dst, data)) = accept(&mut client, from, &buf[..n]) else {
            continue;
        };
        // One native multi-destination session per association. Recreate it
        // lazily after idle expiry or a connection failure.
        let Ok(Ok(mut session)) = timeout(deadline, proxy.udp()).await else {
            continue;
        };
        if session.send(data, &dst.address()).is_err() {
            continue;
        }
        let idle = sleep(IDLE);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                _ = &mut idle => break,
                packet = relay.recv_from(&mut buf) => {
                    let (n, from) = packet?;
                    let Some((dst, data)) = accept(&mut client, from, &buf[..n]) else { continue };
                    if session.send(data, &dst.address()).is_err() { break }
                }
                packet = session.recv() => {
                    let Ok((data, addr)) = packet else { break };
                    let Some(src) = Target::from_address(&addr) else { continue };
                    respond(&relay, client, &src, &data).await;
                }
            }
            idle.as_mut().reset(tokio::time::Instant::now() + IDLE);
        }
    }
}
