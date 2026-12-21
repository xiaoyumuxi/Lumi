#[cfg(any(feature = "static-direct", test))]
use crate::dispatch::Driver;
use crate::{
    dns,
    socks::{Host, Target},
    udp::{self, BUFFER, IDLE},
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::{TcpStream, UdpSocket, lookup_host},
    time::{sleep, timeout},
};

/// RFC 2544 benchmark range, also the default FakeIP range. DIRECT must never
/// dial an address inside it, otherwise traffic would loop back into TUN.
fn is_reserved_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => (0xC612_0000..=0xC613_FFFF).contains(&u32::from(v4)),
        IpAddr::V6(_) => false,
    }
}

pub(super) fn is_fake_destination(ip: IpAddr) -> bool {
    is_reserved_fake_ip(ip)
        || dns::direct_resolver().is_some_and(|resolver| resolver.is_fake_ip(ip))
}

/// Resolve a DIRECT target without consulting the OS resolver when the
/// runtime resolver is installed: domains go straight to `direct_server`, and
/// any address inside the FakeIP range is dropped so DIRECT never loops into
/// TUN. Falls back to the system resolver (still with FakeIP filtering) only
/// when the direct upstream lookup fails.
pub(super) async fn resolve_ips(target: &Target) -> io::Result<Vec<IpAddr>> {
    match &target.host {
        Host::Ip(ip) => {
            if is_fake_destination(*ip) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to dial a FakeIP address directly",
                ));
            }
            Ok(vec![*ip])
        }
        Host::Domain(domain) => {
            let resolver = dns::direct_resolver();
            let resolved: Vec<IpAddr> = match resolver {
                Some(resolver) => match resolver.resolve_direct_ips(domain).await {
                    Ok(ips) => ips,
                    // Upstream answered but every address was filtered (FakeIP
                    // or empty): fail closed instead of asking the system
                    // resolver, which may itself be pointed at our FakeIP DNS.
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(e),
                    Err(_) => lookup_host(target.address())
                        .await?
                        .map(|addr| addr.ip())
                        .collect(),
                },
                None => lookup_host(target.address())
                    .await?
                    .map(|addr| addr.ip())
                    .collect(),
            };
            let filtered: Vec<IpAddr> = resolved
                .into_iter()
                .filter(|ip| !is_fake_destination(*ip))
                .collect();
            if filtered.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no routable direct address",
                ));
            }
            Ok(filtered)
        }
    }
}

#[cfg(any(feature = "static-direct", test))]
pub(super) struct Direct;
#[cfg(any(feature = "static-direct", test))]
impl Driver for Direct {
    type Connection = TcpStream;
    async fn open(&self, target: &Target) -> io::Result<TcpStream> {
        let ips = resolve_ips(target).await?;
        let mut last_error = None;
        for ip in ips {
            match TcpStream::connect(SocketAddr::new(ip, target.port)).await {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no direct address")
        }))
    }
    async fn udp_flow(&self, flow: udp::Flow, deadline: Duration) -> io::Result<()> {
        run(flow, deadline, connect_direct).await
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
    connect: impl Fn(SocketAddr) -> F + Clone + Send + Sync + 'static,
) -> io::Result<()>
where
    F: Future<Output = io::Result<UdpSocket>> + Send + 'static,
{
    udp::serve_fixed(control, hint, deadline, move |flow| {
        run(flow, deadline, connect.clone())
    })
    .await
}

pub(super) async fn run<F: Future<Output = io::Result<UdpSocket>> + Send>(
    flow: udp::Flow,
    deadline: Duration,
    connect: impl Fn(SocketAddr) -> F + Send,
) -> io::Result<()> {
    let socket = timeout(deadline, async {
        let mut last_error = None;
        for ip in resolve_ips(&flow.dst).await? {
            match connect(SocketAddr::new(ip, flow.dst.port)).await {
                Ok(socket) => return Ok(socket),
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable)))
    })
    .await??;
    direct(socket, flow).await
}

#[cfg(any(feature = "static-direct", test))]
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

async fn direct(socket: UdpSocket, mut flow: udp::Flow) -> io::Result<()> {
    let src = Target::from(socket.peer_addr()?);
    let mut buf = vec![0; BUFFER];
    loop {
        tokio::select! {
            _ = sleep(IDLE) => return Ok(()),
            data = flow.recv() => {
                let Some(data) = data else { return Ok(()) };
                timeout(IDLE, socket.send(&data)).await??;
            }
            n = socket.recv(&mut buf) => flow.respond(&src, &buf[..n?]).await,
        }
    }
}

#[cfg(all(test, feature = "static-direct"))]
mod tests {
    use super::*;
    use crate::{
        dispatch::Driver,
        dns::{DnsConfig, DnsResolver, TYPE_A, wire},
        outbound::Outbound,
        pool::OutboundPool,
        router::{RoutingMode, RulePlan},
    };
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    struct UnusedDriver;

    impl Driver for UnusedDriver {
        type Connection = tokio::io::DuplexStream;
        async fn open(&self, _: &Target) -> io::Result<Self::Connection> {
            Err(io::Error::other("unused"))
        }
    }

    #[tokio::test]
    async fn direct_open_uses_direct_dns_and_refuses_fakeip() {
        // Mock direct upstream DNS reachable only through `direct_server`.
        let dns_server = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let dns_addr = dns_server.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let dns_task = {
            let queries = queries.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok((n, from)) = dns_server.recv_from(&mut buf).await else {
                        return;
                    };
                    let query = wire::parse_query(&buf[..n]).unwrap();
                    queries.lock().unwrap().push(query.qname.clone());
                    let answer = match (query.qname.as_str(), query.qtype) {
                        ("direct.test", TYPE_A) => {
                            wire::build_a_response(&query, std::net::Ipv4Addr::LOCALHOST, 60)
                        }
                        ("loop.test", TYPE_A) => wire::build_a_response(
                            &query,
                            std::net::Ipv4Addr::new(198, 18, 0, 33),
                            60,
                        ),
                        _ => wire::build_empty_noerror(&query),
                    };
                    let _ = dns_server.send_to(&answer, from).await;
                }
            })
        };

        // Local echo server; counts distinct TCP connections.
        let echo = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let echo_task = {
            let accepts = accepts.clone();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = echo.accept().await {
                    accepts.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 256];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    if stream.write_all(&buf[..n]).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    });
                }
            })
        };

        let pool = OutboundPool::new(
            "node".into(),
            "Other",
            true,
            Arc::new(Outbound::new(UnusedDriver)),
        );
        let router = pool.router();
        let plan = RulePlan::compile(RoutingMode::Rule, &[], &HashMap::new()).unwrap();
        router.replace_plan(plan);
        let config = DnsConfig {
            direct_server: dns_addr,
            ..Default::default()
        };
        let resolver = DnsResolver::new(config, router, pool, true).unwrap();
        dns::install_test_direct_resolver(Arc::new(resolver));

        // 1. A domain that only the direct upstream knows resolves through
        //    `direct_server` and reaches the local echo server.
        let mut stream = Direct
            .open(&Target {
                host: Host::Domain("direct.test".into()),
                port: echo_port,
            })
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        assert!(
            queries
                .lock()
                .unwrap()
                .iter()
                .any(|name| name == "direct.test")
        );

        // 2. Refuse to dial FakeIP addresses directly.
        for ip in ["198.18.0.5", "198.19.255.255"] {
            let err = Direct
                .open(&Target {
                    host: Host::Ip(ip.parse().unwrap()),
                    port: echo_port,
                })
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        // A host whose direct upstream answer lies in the FakeIP range is
        // dropped as well; fallback (system DNS) cannot resolve it either.
        let err = Direct
            .open(&Target {
                host: Host::Domain("loop.test".into()),
                port: echo_port,
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // 3. No FakeIP attempt ever created a connection.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        dns::clear_test_direct_resolver();
        dns_task.abort();
        echo_task.abort();
    }
}
