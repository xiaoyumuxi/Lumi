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
    dispatch, http,
    pool::OutboundPool,
    reactor::{ConnHandler, ShardPool},
    router::{RoutedDriver, RoutingMode},
    tracker::{TrackContext, Tracker, TrackedOutbound},
};
use std::{io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpStream};

const OPTIONS: &str = "Select --inbound socks5|http|mixed (default socks5), or replace MODE and --inbound with --preset FILE.json.
--buffer-kib N       Initial TCP read window per direction (1..256, default 16)
--buffer-max-kib N   Maximum adaptive window (initial..256, default initial)
--max-connections N  Concurrent inbound tasks (1..65535, default 4096)
--shards N           Reactor shards (1..64 or auto, default 1)
--lumi-pool-stdin    Read bounded outbound pool JSON from stdin at startup
--lumi-ipc ADDR --lumi-api ADDR  Local Lumi control (mixed only; set RILL_LUMI_NODE)
--lumi-failover     Enable explicit TCP fallback policy from RILL_LUMI_PLAN (Lumi only)";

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

fn build_shared_direct() -> (Arc<rill::outbound::Outbound>, bool) {
    match rill::pool::build_node(&["direct".to_string()], &[]) {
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

fn stdin_route_args(
    args: &pico_args::Arguments,
    pool: &OutboundPool,
) -> Result<(SocketAddr, Duration, cli::lumi::Protocol), &'static str> {
    let mut copy = args.clone();
    let listen: SocketAddr = copy
        .opt_value_from_str("--listen")
        .map_err(|_| "invalid arguments")?
        .unwrap_or(([127, 0, 0, 1], 1080).into());
    if !listen.ip().is_loopback() {
        return Err("listen IP must be loopback");
    }
    let timeout_ms: Option<u64> = copy
        .opt_value_from_str("--timeout-ms")
        .map_err(|_| "invalid arguments")?;
    let deadline = timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(rill::model::DEFAULT_TIMEOUT);
    if deadline.is_zero() || deadline > Duration::from_secs(86400) {
        return Err("invalid timeout");
    }
    Ok((
        listen,
        deadline,
        cli::lumi::Protocol {
            name: pool.primary_protocol(),
            udp: pool.primary_udp(),
        },
    ))
}

fn assemble(
    args: pico_args::Arguments,
    plan: Option<cli::failover::Plan>,
    pool_raw: Option<String>,
    shards: usize,
) -> Result<(Runtime<'static>, String), Box<dyn std::error::Error>> {
    let (root, args) = preset::resolve(args)?;
    let enabled = plan.is_some();
    if enabled && root != "inbound.mixed" {
        return Err("Lumi requires mixed inbound".into());
    }
    let mut graph = Registry::new();
    graph.register("outbound", &[], move |_| {
        let plan_nodes = plan.as_ref().map(|p| p.pool_nodes()).unwrap_or_default();
        let tracker = Tracker::new(shards);
        let (listen, deadline, protocol, pool) = if let Some(raw) = pool_raw {
            let pool = OutboundPool::from_json(&raw)?;
            let (listen, deadline, protocol) = match cli::parse(args.clone()) {
                Ok((listen, _driver, deadline, protocol)) => (listen, deadline, protocol),
                Err(_) => stdin_route_args(&args, &pool)?,
            };
            if enabled && protocol.name == "Other" {
                return Err("invalid Lumi primary".into());
            }
            (listen, deadline, protocol, pool)
        } else {
            let cli_name: Option<String> = args
                .clone()
                .opt_value_from_str("--name")
                .ok()
                .flatten();
            let (listen, driver, deadline, protocol) = cli::parse(args)?;
            if enabled && protocol.name == "Other" {
                return Err("invalid Lumi primary".into());
            }
            let name = std::env::var("RILL_LUMI_NODE")
                .ok()
                .filter(|name| rill::pool::valid_node_name(name))
                .or_else(|| cli_name.filter(|name| rill::pool::valid_node_name(name)))
                .unwrap_or_else(|| protocol.name.to_string());
            let pool = OutboundPool::new(name, protocol.name, protocol.udp, Arc::new(driver));
            for (node_name, node_args, node_env) in plan_nodes {
                match rill::pool::build_node(&node_args, &node_env) {
                    Ok(driver) => {
                        let (protocol, udp) = rill::pool::protocol_info(&node_args);
                        if let Err(error) =
                            pool.add_node(node_name, Arc::new(driver), protocol, udp)
                        {
                            eprintln!("pool node skipped: {error}");
                        }
                    }
                    Err(error) => eprintln!("pool node skipped: {error}"),
                }
            }
            (listen, deadline, protocol, pool)
        };
        let fallbacks = plan.map(|p| p.build(deadline)).transpose()?;
        let (direct, direct_available) = build_shared_direct();
        Ok(Arc::new(Route {
            listen,
            pool,
            fallbacks,
            protocol,
            deadline,
            tracker,
            shards,
            direct,
            direct_available,
        }))
    })?;
    let mut register = |id: &str,
                        label: &'static str,
                        accept: fn(TcpStream, Arc<Route>, usize) -> Task| {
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
                let tracked = tracked_for(&s, &r, shard);
                dispatch::handle(s, &tracked, r.deadline).await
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
                dispatch::handle(s, &routed, r.deadline).await
            }
        })
    })?;
    register("inbound.http", "HTTP CONNECT", |s, r, shard| {
        Box::pin(async move {
            let router = r.pool.router();
            if router.mode() == RoutingMode::Global {
                let tracked = tracked_for(&s, &r, shard);
                http::handle(s, &tracked, r.deadline).await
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
                http::handle(s, &routed, r.deadline).await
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
                    let routed = RoutedDriver::new_checked(
                        router,
                        r.pool.clone(),
                        r.direct.clone(),
                        r.direct_available,
                        r.tracker.clone(),
                        shard,
                        source,
                    );
                    return rill::mixed::handle(s, &routed, r.deadline).await;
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
                    .handle_tracked(s, &outbound, &name, r.deadline, Some(track))
                    .await
            })
        })?;
    } else {
        register("inbound.mixed", "Mixed", |s, r, shard| {
            Box::pin(async move {
                let router = r.pool.router();
                if router.mode() == RoutingMode::Global {
                    let tracked = tracked_for(&s, &r, shard);
                    rill::mixed::handle(s, &tracked, r.deadline).await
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
                    rill::mixed::handle(s, &routed, r.deadline).await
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
) -> io::Result<()> {
    if control.is_some() && endpoint.label != "Mixed" {
        return Err(io::Error::other("Lumi requires mixed inbound"));
    }
    let listener = TcpListener::bind(endpoint.route.listen).await?;
    eprintln!("{} listening on {}", endpoint.label, listener.local_addr()?);
    let addr = listener.local_addr()?;
    let route = endpoint.route.clone();
    let accept = endpoint.accept;
    let handler: ConnHandler = Arc::new(move |stream, shard| accept(stream, route.clone(), shard));
    let shards = endpoint.route.shards;
    let pool = ShardPool::new(shards, connections, handler)?;
    let active = pool.total_counter();
    let control_loop = async {
        match control {
            Some(controller) => {
                controller
                    .run(
                        addr,
                        active.clone(),
                        endpoint.route.protocol,
                        endpoint.route.tracker.clone(),
                        endpoint.route.pool.clone(),
                        shards,
                    )
                    .await
            }
            None => std::future::pending().await,
        }
    };
    tokio::pin!(control_loop);
    let stop = tokio::signal::ctrl_c();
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
    result
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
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
    let pool_raw = if pool_stdin {
        Some(read_pool_stdin().unwrap_or_else(|err| {
            eprintln!("{err}");
            std::process::exit(2)
        }))
    } else {
        None
    };
    let plan = control.as_mut().and_then(|c| c.plan.take());
    let (runtime, root) = assemble(args, plan, pool_raw, shards).unwrap_or_else(|err| {
        eprintln!("{err}\n{}\n{OPTIONS}", cli::USAGE);
        std::process::exit(2)
    });
    rill_loader::freeze();
    let result = serve(
        runtime
            .get(&root)
            .map_err(|e| io::Error::other(e.to_string()))?,
        connections,
        control,
    )
    .await;
    runtime.shutdown();
    result
}
