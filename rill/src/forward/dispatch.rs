//! Shared SOCKS entry point. The caller selects a driver once, not per packet.
use crate::{
    dns::DnsResolver,
    forward::udp::scope_allow_lan,
    socks::{self, Request, Target},
};
pub use crate::{forward::udp::Flow as UdpFlow, is_allowed_client};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};

/// A single routed byte stream. Dropping it cancels relay and accounting.
pub type Forward<'a> = std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

/// Runtime capability separate from a protocol's configuration and secrets.
/// Implement `open` for ordinary byte streams. Framed protocols can also
/// override `relay`. Datagram support is opt-in, never a direct fallback.
pub trait Driver: Sync {
    type Connection: AsyncRead + AsyncWrite + Unpin + Send;

    fn open(&self, target: &Target) -> impl Future<Output = io::Result<Self::Connection>> + Send;

    /// Unlike a tunnel, one HTTP client can route many independent requests.
    /// Stateful drivers must not reuse the accepted socket's handshake slot.
    fn open_forward<'a>(
        &'a self,
        target: &Target,
        local: tokio::io::DuplexStream,
    ) -> impl Future<Output = io::Result<Forward<'a>>> + Send {
        async move {
            let remote = self.open(target).await?;
            Ok(Box::pin(self.relay_stream(local, remote)) as Forward<'a>)
        }
    }

    fn relay(
        &self,
        local: TcpStream,
        remote: Self::Connection,
    ) -> impl Future<Output = io::Result<()>> + Send {
        rill_relay::relay(local, remote)
    }

    fn relay_stream<L: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        local: L,
        remote: Self::Connection,
    ) -> impl Future<Output = io::Result<()>> + Send {
        rill_relay::relay(local, remote)
    }

    /// Drive one already-routed destination without a second SOCKS handshake.
    /// Drivers must opt in; TCP-only protocols never fall back to DIRECT.
    fn udp_flow(
        &self,
        _flow: UdpFlow,
        _deadline: Duration,
    ) -> impl Future<Output = io::Result<()>> + Send {
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    fn associate(
        &self,
        mut control: TcpStream,
        _hint: Target,
        _deadline: Duration,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move { socks::reply(&mut control, 7).await }
    }
}

/// Wraps a per-connection driver so every inbound that uses [`Driver::open`]
/// or [`Driver::open_forward`] (SOCKS5, HTTP/CONNECT, mixed) resolves FakeIP
/// destinations back to their original domain before rule matching and dialing.
pub struct RestoreDriver<D> {
    inner: D,
    dns: Arc<DnsResolver>,
}

impl<D> RestoreDriver<D> {
    pub fn new(inner: D, dns: Arc<DnsResolver>) -> Self {
        Self { inner, dns }
    }
}

#[allow(clippy::manual_async_fn)]
impl<D: Driver> Driver for RestoreDriver<D> {
    type Connection = D::Connection;

    async fn open_forward<'a>(
        &'a self,
        target: &Target,
        local: tokio::io::DuplexStream,
    ) -> io::Result<Forward<'a>> {
        self.inner
            .open_forward(&self.dns.restore_target(target), local)
            .await
    }

    fn open(&self, target: &Target) -> impl Future<Output = io::Result<Self::Connection>> + Send {
        async move {
            let restored = self.dns.restore_target(target);
            self.inner.open(&restored).await
        }
    }

    fn relay(
        &self,
        local: TcpStream,
        remote: Self::Connection,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move { self.inner.relay(local, remote).await }
    }

    fn relay_stream<L: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        local: L,
        remote: Self::Connection,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move { self.inner.relay_stream(local, remote).await }
    }

    fn associate(
        &self,
        control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            // ASSOCIATE's hint is the sender, not a destination.
            crate::udp::scope_dns(
                self.dns.clone(),
                self.inner.associate(control, hint, deadline),
            )
            .await
        }
    }
}

/// Serve one accepted connection (loopback only).
pub async fn handle(socket: TcpStream, driver: &impl Driver, deadline: Duration) -> io::Result<()> {
    handle_with_lan(socket, driver, deadline, false).await
}

/// Serve one accepted connection with the configured LAN sharing policy.
/// `deadline` bounds negotiation and opening, not the lifetime of established,
/// possibly idle streams.
pub async fn handle_with_lan(
    mut socket: TcpStream,
    driver: &impl Driver,
    deadline: Duration,
    allow_lan: bool,
) -> io::Result<()> {
    crate::socks::check_inbound(&socket, allow_lan)?;
    let target = match timeout(deadline, socks::handshake(&mut socket)).await?? {
        Request::Connect(target) => target,
        Request::Associate(hint) => {
            return scope_allow_lan(allow_lan, driver.associate(socket, hint, deadline)).await;
        }
    };
    // FakeIP restoration for callers that bypass RestoreDriver (failover path).
    let target = match crate::dns::direct_resolver() {
        Some(dns) => dns.restore_target(&target),
        None => target,
    };
    let remote = match timeout(deadline, driver.open(&target)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            let code = match err.kind() {
                io::ErrorKind::PermissionDenied => 2,
                io::ErrorKind::NetworkUnreachable => 3,
                io::ErrorKind::HostUnreachable => 4,
                io::ErrorKind::ConnectionRefused => 5,
                io::ErrorKind::TimedOut => 6,
                io::ErrorKind::Unsupported => 7,
                _ => 1,
            };
            return socks::reply(&mut socket, code).await;
        }
        Err(_) => return socks::reply(&mut socket, 6).await,
    };
    socks::reply(&mut socket, 0).await?;
    driver.relay(socket, remote).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dns::{DnsConfig, DnsResolver},
        outbound::Outbound,
        pool::OutboundPool,
        router::{NetProto, Router, RoutingMode, RuleAction, RulePlan, RuleSpec},
        socks::Host,
    };
    use std::{collections::HashMap, sync::Mutex as StdMutex, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
        net::TcpListener,
        time::timeout,
    };

    struct Recording {
        opened: Arc<StdMutex<Vec<Target>>>,
    }

    impl Driver for Recording {
        type Connection = DuplexStream;

        async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
            self.opened.lock().unwrap().push(target.clone());
            let (local, mut remote) = tokio::io::duplex(64);
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                loop {
                    match remote.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if remote.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
            Ok(local)
        }
    }

    fn resolver_with_rules(rules: Vec<RuleSpec>) -> (Arc<DnsResolver>, Router) {
        let pool = OutboundPool::new(
            "node".into(),
            "Other",
            true,
            Arc::new(Outbound::new(Recording {
                opened: Arc::new(StdMutex::new(Vec::new())),
            })),
        );
        let router = pool.router();
        let plan = RulePlan::compile(RoutingMode::Rule, &rules, &HashMap::new()).unwrap();
        router.replace_plan(plan);
        let resolver = DnsResolver::new(DnsConfig::default(), router.clone(), pool, true).unwrap();
        (Arc::new(resolver), router)
    }

    #[tokio::test]
    async fn socks5_fakeip_target_is_restored_to_domain_for_routing() {
        let (dns, router) =
            resolver_with_rules(vec![RuleSpec::new("DOMAIN-SUFFIX", "ts.net", "TAILSCALE")]);
        let fake = dns.fake_ip().allocate_v4("edge.tailnet.ts.net");
        let opened = Arc::new(StdMutex::new(Vec::new()));
        let driver = RestoreDriver::new(
            Recording {
                opened: opened.clone(),
            },
            dns.clone(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_with_lan(stream, &driver, Duration::from_secs(5), false).await
        });

        // SOCKS5 client connects to the FakeIP, as the TUN data plane does.
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&fake.octets());
        request.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        timeout(Duration::from_secs(2), client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply[..4], [5, 0, 0, 1]);

        // The driver sees the restored domain, never the FakeIP.
        let targets = opened.lock().unwrap().clone();
        assert_eq!(
            targets,
            vec![Target {
                host: Host::Domain("edge.tailnet.ts.net".into()),
                port: 443,
            }]
        );
        // And rule evaluation on the restored target matches `*.ts.net`.
        let decision = router.snapshot().evaluate(NetProto::Tcp, &targets[0]);
        assert_eq!(decision.action, RuleAction::Outbound("TAILSCALE".into()));
        assert_eq!(decision.rule_label, "DOMAIN-SUFFIX,ts.net");

        client.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"ping");
        drop(client);
        let _ = timeout(Duration::from_secs(2), server).await;
    }
}
