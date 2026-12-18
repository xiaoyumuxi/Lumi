use super::{Outbound, Parameters, trust};
use crate::{
    dispatch::Driver,
    model::{Proxy, Secret, Server, Tls},
    socks::Target,
    udp::{self, BUFFER, IDLE, accept, respond},
};
use rsteria2::DuplexStream;
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::{sleep, timeout},
};

pub(super) fn factory(p: &mut Parameters) -> Result<Outbound, &'static str> {
    let raw_args = p.args.clone().finish();
    for pair in raw_args.windows(2) {
        if matches!(
            pair[0].to_str(),
            Some("--server" | "--sni" | "--ca" | "--obfs" | "--up-mbps" | "--down-mbps")
        ) && pair[1].as_encoded_bytes().starts_with(b"--")
        {
            return Err("invalid arguments");
        }
    }
    let server = p.server()?;
    let tls = p.tls()?;
    if tls.insecure && tls.ca.is_some() {
        return Err("insecure conflicts with --ca");
    }
    let auth = super::credential("RILL_HY2_AUTH")
        .ok_or("missing or invalid RILL_HY2_AUTH")?;
    let up_mbps = p
        .args
        .opt_value_from_str("--up-mbps")
        .map_err(|_| "invalid arguments")?;
    let down_mbps = p
        .args
        .opt_value_from_str("--down-mbps")
        .map_err(|_| "invalid arguments")?;
    let obfs = match p
        .args
        .opt_value_from_str::<_, String>("--obfs")
        .map_err(|_| "invalid arguments")?
    {
        None => None,
        Some(mode) if mode == "salamander" => {
            let password = super::credential("RILL_HY2_OBFS_PASSWORD")
                .ok_or("missing or invalid RILL_HY2_OBFS_PASSWORD")?;
            if password.trim().is_empty()
                || password.chars().any(char::is_control)
                || password.len() < 4
            {
                return Err("invalid RILL_HY2_OBFS_PASSWORD");
            }
            Some(password)
        }
        Some(_) => return Err("unsupported HY2 obfuscation"),
    };
    let proxy = Proxy::Hy2 {
        auth: Secret::new(auth.clone()),
        up_mbps,
        down_mbps,
    };
    let node = p.remote_node(server.clone(), Some(tls.clone()), proxy);
    node.validate()?;
    build(server, tls, auth, up_mbps, down_mbps, obfs)
}
struct Hy2(rsteria2::ReconnectableClient);
pub(super) fn build(
    server: Server,
    tls: Tls,
    auth: String,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
    obfs_password: Option<String>,
) -> Result<Outbound, &'static str> {
    if tls.insecure && tls.ca.is_some() {
        return Err("insecure conflicts with --ca");
    }
    let Server { host, port } = server;
    let name = tls.sni.clone().unwrap_or_else(|| host.clone());
    let (_, ca_pem) = trust(tls.ca)?;
    // rsteria2 expects bytes per second, with zero selecting auto.
    let rate = |mbps: Option<u32>| u64::from(mbps.unwrap_or_default()) * 125_000;
    let obfs_password = match obfs_password {
        Some(password) => {
            if password.trim().is_empty()
                || password.chars().any(char::is_control)
                || password.len() < 4
            {
                return Err("invalid HY2 obfuscation password");
            }
            password
        }
        None => String::new(),
    };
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
            obfs_password,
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
