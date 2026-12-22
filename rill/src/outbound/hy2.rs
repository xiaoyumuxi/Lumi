use super::{Outbound, trust};
use crate::{
    dispatch::Driver,
    model::{Server, Tls},
    socks::Target,
    udp::{self, Association, BUFFER, IDLE},
};
use rsteria2::DuplexStream;
use std::{io, time::Duration};
use tokio::{
    net::TcpStream,
    time::{sleep, timeout},
};

struct Hy2(rsteria2::ReconnectableClient);
pub(super) fn build(
    server: Server,
    tls: Tls,
    auth: String,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
    obfs_password: Option<String>,
) -> Result<Outbound, &'static str> {
    let Server { host, port } = server;
    let name = tls.sni.clone().unwrap_or_else(|| host.clone());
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
            insecure: tls.insecure,
            tx_bps: rate(up_mbps),
            rx_bps: rate(down_mbps),
            ca_pem,
            obfs_password: obfs_password.unwrap_or_default(),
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
    async fn udp_flow(&self, flow: udp::Flow, deadline: Duration) -> io::Result<()> {
        hy2(Association::Routed(flow), &self.0, deadline).await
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
            |relay, client| hy2(Association::Socks(relay, client), &self.0, deadline),
            deadline,
        )
        .await
    }
}
async fn hy2(
    mut relay: Association,
    proxy: &rsteria2::ReconnectableClient,
    deadline: Duration,
) -> io::Result<()> {
    let mut buf = vec![0; BUFFER];
    loop {
        let (dst, n) = relay.recv(&mut buf).await?;
        let data = &buf[..n];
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
                packet = relay.recv(&mut buf) => {
                    let (dst, n) = packet?;
                    let data = &buf[..n];
                    if session.send(data, &dst.address()).is_err() { break }
                }
                packet = session.recv() => {
                    let Ok((data, addr)) = packet else { break };
                    let Some(src) = Target::from_address(&addr) else { continue };
                    relay.respond(&src, &data).await;
                }
            }
            idle.as_mut().reset(tokio::time::Instant::now() + IDLE);
        }
    }
}
