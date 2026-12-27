mod cli {
    mod args;
    pub(crate) mod failover;
    pub(crate) mod lumi;
    pub(super) mod preset;
    pub(super) use args::{USAGE, parse};
}
use cli::preset;

use rill::{
    core::{Registry, Runtime},
    dispatch,
    dns::{DnsConfig, DnsResolver},
    http,
    model::NodeConfig,
    pool::{OutboundPool, PoolDocument},
    reactor::{ConnHandler, ShardPool},
    router::{RoutedDriver, RoutingMode},
    tracker::{TrackContext, TrackedOutbound, Tracker},
};
use std::{io, net::SocketAddr, path::PathBuf, pin::Pin, sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const OPTIONS: &str = "Select --inbound socks5|http|mixed (default socks5), or replace MODE and --inbound with --preset FILE.json.
--buffer-kib N       Initial TCP read window per direction (1..256, default 16)
--buffer-max-kib N   Maximum adaptive window (initial..256, default initial)
--max-connections N  Concurrent inbound tasks (1..65535, default 4096)
--shards N           Reactor shards (1..64 or auto, default 1)
--lumi-pool-stdin    Read bounded outbound pool JSON from stdin at startup
--allow-lan          Allow private LAN clients (loopback + RFC1918/ULA/link-local); rejects public IPs
--dns-listen ADDR    Serve built-in DNS/FakeIP UDP listener (loopback, or private LAN with --allow-lan)
--lumi-ipc ADDR --lumi-api ADDR  Local Lumi control (mixed only; set RILL_LUMI_NODE)";

fn limits(args: &mut pico_args::Arguments) -> Result<usize, &'static str> {
    let mut number = |key: &'static str, default: usize| {
        args.opt_value_from_str::<_, usize>(key)
            .map(|v| v.unwrap_or(default))
            .map_err(|_| "invalid relay limit")
    };
    let initial = number("--buffer-kib", 16)?;
    let maximum = number("--buffer-max-kib", initial)?;
    let connections = number("--max-connections", 4096)?;
    if !(1..=65535).contains(&connections) {
        return Err("invalid --max-connections");
    }
    rill_relay::configure(initial, maximum)
        .map_err(|_| "require 1 <= --buffer-kib <= --buffer-max-kib <= 256")?;
    Ok(connections)
}

fn shards(args: &mut pico_args::Arguments) -> Result<usize, &'static str> {
    let raw: Option<String> = args
        .opt_value_from_str("--shards")
        .map_err(|_| "invalid --shards")?;
    if args.contains("--shards") {
        return Err("duplicate --shards");
    }
    rill::reactor::resolve_shards(raw.as_deref())
}

fn pool_stdin(args: &mut pico_args::Arguments) -> Result<bool, &'static str> {
    let enabled = args.contains("--lumi-pool-stdin");
    if enabled && args.contains("--lumi-pool-stdin") {
        return Err("duplicate --lumi-pool-stdin");
    }
    Ok(enabled)
}

fn allow_lan_flag(args: &mut pico_args::Arguments) -> Result<bool, &'static str> {
    let enabled = args.contains("--allow-lan");
    if enabled && args.contains("--allow-lan") {
        return Err("duplicate --allow-lan");
    }
    Ok(enabled)
}

fn dns_listen_arg(
    args: &mut pico_args::Arguments,
    allow_lan: bool,
) -> Result<Option<SocketAddr>, &'static str> {
    let addr: Option<SocketAddr> = args
        .opt_value_from_str("--dns-listen")
        .map_err(|_| "invalid --dns-listen")?;
    if args.contains("--dns-listen") {
        return Err("duplicate --dns-listen");
    }
    if let Some(addr) = addr
        && !rill::bind_ip_allowed(addr.ip(), allow_lan)
    {
        return Err("invalid --dns-listen");
    }
    Ok(addr)
}

fn read_pool_stdin() -> Result<String, &'static str> {
    use std::io::Read;
    const LIMIT: usize = 2 * 1024 * 1024;
    let mut data = Vec::new();
    std::io::stdin()
        .lock()
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| "cannot read --lumi-pool-stdin")?;
    if data.len() > LIMIT {
        return Err("--lumi-pool-stdin exceeds 2 MiB");
    }
    String::from_utf8(data).map_err(|_| "--lumi-pool-stdin is not UTF-8")
}

struct Route {
    listen: SocketAddr,
    pool: Arc<OutboundPool>,
    fallbacks: Option<cli::failover::Fallbacks>,
    protocol: cli::lumi::Protocol,
    deadline: Duration,
    tracker: Arc<Tracker>,
    shards: usize,
    direct: Arc<rill::outbound::Outbound>,
    direct_available: bool,
    allow_lan: bool,
    dns: Arc<DnsResolver>,
}

/// Placeholder used when built-in Direct is not compiled in. It fails closed
/// instead of silently leaking traffic through another path.
struct NoDirect;

impl dispatch::Driver for NoDirect {
    type Connection = tokio::io::DuplexStream;

    async fn open(&self, _: &rill::Target) -> io::Result<Self::Connection> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "direct outbound unavailable",
        ))
    }

    async fn associate(
        &self,
        mut control: TcpStream,
        _: rill::Target,
        _: Duration,
    ) -> io::Result<()> {
        rill::socks::reply(&mut control, 7).await
    }
}

fn build_shared_direct(module_dir: Option<PathBuf>) -> (Arc<rill::outbound::Outbound>, bool) {
    // Explicit DIRECT rules are independent of the failover policy. A
    // module-only worker loads Direct from the primary's module directory.
    match (NodeConfig::Direct { module_dir }).build() {
        Ok(driver) => (Arc::new(driver), true),
        Err(_) => (Arc::new(rill::builtin::Outbound::new(NoDirect)), false),
    }
}
type Task = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;
struct Endpoint {
    label: &'static str,
    route: Arc<Route>,
    accept: fn(TcpStream, Arc<Route>, usize) -> Task,
}

fn tracked_for(stream: &TcpStream, route: &Route, shard: usize) -> TrackedOutbound {
    let source = stream
        .peer_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_default();
    let (name, outbound) = route.pool.active();
    TrackedOutbound::new(
        outbound,
        route.tracker.clone(),
        shard,
        source,
        name,
        "default".into(),
    )
}

fn assemble(
    args: pico_args::Arguments,
    plan: Option<cli::failover::Plan>,
    document: Option<PoolDocument>,
    shards: usize,
    allow_lan: bool,
    dns_config: DnsConfig,
) -> Result<(Runtime<'static>, String), Box<dyn std::error::Error>> {
    let (root, args) = preset::resolve(args)?;
    let enabled = plan.is_some();
    if enabled && root != "inbound.mixed" {
        return Err("Lumi requires mixed inbound".into());
    }
    let mut graph = Registry::new();
    graph.register("outbound", &[], move |_| {
        let tracker = Tracker::new(shards);
        let parsed = cli::parse(args, allow_lan, document.is_none(), &|key| {
            std::env::var(key).ok()
        })?;
        let (pool, module_dir) = match document {
            Some(document) => {
                let module_dir = document
                    .primary_config()
                    .and_then(|config| config.module_dir().map(PathBuf::from))
                    .filter(|_| !cfg!(feature = "static-direct"));
                (document.build()?, module_dir)
            }
            None => {
                let node = parsed.node.ok_or("invalid arguments")?;
                let (protocol, udp) = (node.protocol(), node.udp());
                let name = std::env::var("RILL_LUMI_NODE")
                    .ok()
                    .filter(|name| rill::pool::valid_node_name(name))
                    .unwrap_or_else(|| protocol.to_string());
                let driver = Arc::new(node.build()?);
                (OutboundPool::new(name, protocol, udp, driver), None)
            }
        };
        let protocol = cli::lumi::Protocol {
            name: pool.primary_protocol(),
        };
        if enabled && protocol.name == "Other" {
            return Err("invalid Lumi primary".into());
        }
        let fallbacks = plan.map(|p| p.build()).transpose()?;
        let (direct, direct_available) = build_shared_direct(module_dir);
        let dns = DnsResolver::new(
            dns_config.clone(),
            pool.router(),
            pool.clone(),
            direct_available,
        )?;
        let dns = Arc::new(dns);
        // DIRECT dialing resolves domains directly against `direct_server`
        // (never the system resolver, which may point back at our local DNS
        // listener) and refuses to connect to any FakeIP.
        rill::dns::install_direct_resolver(dns.clone());
        Ok(Arc::new(Route {
            listen: parsed.listen,
            pool,
            fallbacks,
            protocol,
            deadline: parsed.timeout,
            tracker,
            shards,
            direct,
            direct_available,
            allow_lan,
            dns,
        }))
    })?;
    let mut register =
        |id: &str, label: &'static str, accept: fn(TcpStream, Arc<Route>, usize) -> Task| {
            graph.register(id, &["outbound"], move |deps| {
                Ok(Endpoint {
                    label,
                    accept,
                    route: Arc::clone(deps.get("outbound")?),
                })
            })
        };
    register("inbound.socks5", "SOCKS5", |s, r, shard| {
        Box::pin(async move {
            let router = r.pool.router();
            if router.mode() == RoutingMode::Global {
                let tracked =
                    dispatch::RestoreDriver::new(tracked_for(&s, &r, shard), r.dns.clone());
                dispatch::handle_with_lan(s, &tracked, r.deadline, r.allow_lan).await
            } else {
                let source = s
                    .peer_addr()
                    .map(|addr| addr.to_string())
                    .unwrap_or_default();
                let routed = dispatch::RestoreDriver::new(
                    RoutedDriver::new_checked(
                        router,
                        r.pool.clone(),
                        r.direct.clone(),
                        r.direct_available,
                        r.tracker.clone(),
                        shard,
                        source,
                    ),
                    r.dns.clone(),
                );
                dispatch::handle_with_lan(s, &routed, r.deadline, r.allow_lan).await
            }
        })
    })?;
    register("inbound.http", "HTTP CONNECT", |s, r, shard| {
        Box::pin(async move {
            let router = r.pool.router();
            if router.mode() == RoutingMode::Global {
                let tracked =
                    dispatch::RestoreDriver::new(tracked_for(&s, &r, shard), r.dns.clone());
                http::handle_with_lan(s, &tracked, r.deadline, r.allow_lan).await
            } else {
                let source = s
                    .peer_addr()
                    .map(|addr| addr.to_string())
                    .unwrap_or_default();
                let routed = dispatch::RestoreDriver::new(
                    RoutedDriver::new_checked(
                        router,
                        r.pool.clone(),
                        r.direct.clone(),
                        r.direct_available,
                        r.tracker.clone(),
                        shard,
                        source,
                    ),
                    r.dns.clone(),
                );
                http::handle_with_lan(s, &routed, r.deadline, r.allow_lan).await
            }
        })
    })?;
    if enabled {
        register("inbound.mixed", "Mixed", |s, r, shard| {
            Box::pin(async move {
                let router = r.pool.router();
                if router.mode() != RoutingMode::Global {
                    let source = s
                        .peer_addr()
                        .map(|addr| addr.to_string())
                        .unwrap_or_default();
                    let routed = dispatch::RestoreDriver::new(
                        RoutedDriver::new_checked(
                            router,
                            r.pool.clone(),
                            r.direct.clone(),
                            r.direct_available,
                            r.tracker.clone(),
                            shard,
                            source,
                        ),
                        r.dns.clone(),
                    );
                    return rill::mixed::handle_with_lan(s, &routed, r.deadline, r.allow_lan).await;
                }
                let source = s
                    .peer_addr()
                    .map(|addr| addr.to_string())
                    .unwrap_or_default();
                let (name, outbound) = r.pool.active();
                let track = TrackContext {
                    tracker: r.tracker.clone(),
                    shard,
                    source,
                };
                r.fallbacks
                    .as_ref()
                    .expect("assembled plan")
                    .handle_tracked(s, &outbound, &name, r.deadline, Some(track), r.allow_lan)
                    .await
            })
        })?;
    } else {
        register("inbound.mixed", "Mixed", |s, r, shard| {
            Box::pin(async move {
                let router = r.pool.router();
                if router.mode() == RoutingMode::Global {
                    let tracked =
                        dispatch::RestoreDriver::new(tracked_for(&s, &r, shard), r.dns.clone());
                    rill::mixed::handle_with_lan(s, &tracked, r.deadline, r.allow_lan).await
                } else {
                    let source = s
                        .peer_addr()
                        .map(|addr| addr.to_string())
                        .unwrap_or_default();
                    let routed = RoutedDriver::new_checked(
                        router,
                        r.pool.clone(),
                        r.direct.clone(),
                        r.direct_available,
                        r.tracker.clone(),
                        shard,
                        source,
                    );
                    let routed = dispatch::RestoreDriver::new(routed, r.dns.clone());
                    rill::mixed::handle_with_lan(s, &routed, r.deadline, r.allow_lan).await
                }
            })
        })?;
    }
    Ok((graph.start(&[&root])?, root))
}

async fn serve(
    endpoint: &Endpoint,
    connections: usize,
    control: Option<cli::lumi::Control>,
    dns_listen: Option<(UdpSocket, Arc<DnsResolver>, bool)>,
) -> io::Result<()> {
    if control.is_some() && endpoint.label != "Mixed" {
        return Err(io::Error::other("Lumi requires mixed inbound"));
    }
    // Register before advertising readiness: ctrl_c() alone is lazy, and a
    // supervisor may send SIGINT immediately after reading the first line.
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(unix)]
    let stop = async {
        interrupt
            .recv()
            .await
            .ok_or_else(|| io::Error::other("SIGINT stream closed"))
    };
    #[cfg(not(unix))]
    let stop = tokio::signal::ctrl_c();
    let listener = TcpListener::bind(endpoint.route.listen).await?;
    eprintln!("{} listening on {}", endpoint.label, listener.local_addr()?);
    let addr = listener.local_addr()?;
    let mut dns_session = None;
    let mut dns_addr = None;
    if let Some((socket, resolver, allow_lan)) = dns_listen {
        let local = socket.local_addr()?;
        dns_addr = Some(local);
        eprintln!("DNS listening on {local}");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(rill::dns::serve_udp(socket, resolver, allow_lan, stop_rx));
        dns_session = Some((stop_tx, handle));
    }
    let route = endpoint.route.clone();
    let accept = endpoint.accept;
    let handler: ConnHandler = Arc::new(move |stream, shard| accept(stream, route.clone(), shard));
    let shards = endpoint.route.shards;
    let pool = ShardPool::new(shards, connections, handler)?;
    let active = pool.total_counter();
    let control_loop = async {
        match control {
            Some(controller) => {
                let route = &endpoint.route;
                let direct = route.direct_available.then(|| route.direct.clone());
                tokio::select! {
                    result = controller.run(
                        addr,
                        active.clone(),
                        route.protocol,
                        route.tracker.clone(),
                        route.pool.clone(),
                        shards,
                        route.allow_lan,
                        route.dns.config().fake_ip,
                        dns_addr,
                    ) => result,
                    _ = route.tracker.monitor_network(&route.pool, direct) => Ok(()),
                }
            }
            None => std::future::pending().await,
        }
    };
    tokio::pin!(control_loop);
    tokio::pin!(stop);
    let mut pending: Option<TcpStream> = None;
    let result = loop {
        // At the connection limit, leave new connections in the kernel
        // backlog instead of accepting one extra into `pending`.
        let can_accept = pending.is_none() && pool.active_total() < connections;
        let waiting = pending.is_some() || pool.active_total() >= connections;
        tokio::select! {
            outcome = &mut control_loop => break outcome,
            outcome = &mut stop => break outcome,
            result = listener.accept(), if can_accept => match result {
                Ok((socket, _)) => {
                    if pool.try_reserve() {
                        if let Err(e) = pool.dispatch_reserved(socket).await {
                            eprintln!("connection task terminated unexpectedly: {e}");
                        }
                    } else {
                        pending = Some(socket);
                    }
                }
                Err(e) if rill::fdlimit::transient_accept_error(&e) => {
                    eprintln!("accept failed, retrying: {e}");
                    tokio::time::sleep(rill::fdlimit::ACCEPT_BACKOFF).await;
                }
                Err(e) => break Err(e),
            },
            _ = pool.wait_for_capacity(), if waiting => {
                if let Some(socket) = pending.take() {
                    if pool.try_reserve() {
                        if let Err(e) = pool.dispatch_reserved(socket).await {
                            eprintln!("connection task terminated unexpectedly: {e}");
                        }
                    } else {
                        pending = Some(socket);
                    }
                }
            }
        }
    };
    drop(listener);
    drop(pending);
    pool.shutdown().await;
    if let Some((stop, handle)) = dns_session {
        let _ = stop.send(());
        let _ = handle.await;
    }
    result
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    if let Err(e) = rill::fdlimit::raise_fd_limit() {
        eprintln!("could not raise open-file limit: {e}");
    }
    let mut args = pico_args::Arguments::from_env();
    if args.contains(["-h", "--help"]) {
        println!("{}\n{OPTIONS}", cli::USAGE);
        return Ok(());
    }
    let connections = limits(&mut args).unwrap_or_else(|err| {
        eprintln!("{err}\n{OPTIONS}");
        std::process::exit(2)
    });
    let shards = shards(&mut args).unwrap_or_else(|err| {
        eprintln!("{err}\n{OPTIONS}");
        std::process::exit(2)
    });
    let mut control = cli::lumi::Control::parse(&mut args).unwrap_or_else(|err| {
        eprintln!("{err}");
        std::process::exit(2)
    });
    let pool_stdin = pool_stdin(&mut args).unwrap_or_else(|err| {
        eprintln!("{err}");
        std::process::exit(2)
    });
    let allow_lan = allow_lan_flag(&mut args).unwrap_or_else(|err| {
        eprintln!("{err}\n{OPTIONS}");
        std::process::exit(2)
    });
    let dns_listen = dns_listen_arg(&mut args, allow_lan).unwrap_or_else(|err| {
        eprintln!("{err}\n{OPTIONS}");
        std::process::exit(2)
    });
    let pool_raw = if pool_stdin {
        Some(read_pool_stdin().unwrap_or_else(|err| {
            eprintln!("{err}");
            std::process::exit(2)
        }))
    } else {
        None
    };
    let dns_config = match &pool_raw {
        Some(raw) => DnsConfig::from_pool_json(raw).unwrap_or_else(|err| {
            eprintln!("{err}");
            std::process::exit(2)
        }),
        None => DnsConfig::default(),
    };
    let mut document = pool_raw.map(|raw| {
        PoolDocument::parse(&raw).unwrap_or_else(|err| {
            eprintln!("{err}");
            std::process::exit(2)
        })
    });
    let plan = document.as_mut().and_then(|doc| {
        let policy = doc.failover.take()?;
        let plan = cli::failover::Plan::new(policy, doc.primary());
        Some(plan.unwrap_or_else(|err| {
            eprintln!("{err}");
            std::process::exit(2)
        }))
    });
    if let Some(control) = &mut control {
        control.last = plan.as_ref().map(cli::failover::Plan::last);
    }
    let (runtime, root) = assemble(args, plan, document, shards, allow_lan, dns_config)
        .unwrap_or_else(|err| {
            eprintln!("{err}\n{}\n{OPTIONS}", cli::USAGE);
            std::process::exit(2)
        });
    rill_loader::freeze();
    let endpoint: &Endpoint = runtime
        .get(&root)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let dns_binding = match dns_listen {
        Some(addr) => match UdpSocket::bind(addr).await {
            Ok(socket) => Some((socket, endpoint.route.dns.clone(), endpoint.route.allow_lan)),
            Err(error) => {
                runtime.shutdown();
                return Err(error);
            }
        },
        None => None,
    };
    if control.is_some() {
        rill::diagnostics::init()?;
    }
    let result = serve(endpoint, connections, control, dns_binding).await;
    runtime.shutdown();
    result
}
