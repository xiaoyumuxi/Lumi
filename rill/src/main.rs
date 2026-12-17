mod cli {
    mod args;
    pub(super) mod preset;
    pub(super) use args::{USAGE, parse};
}
use cli::preset;

use rill::{
    builtin::Outbound,
    core::{Registry, Runtime},
    dispatch, http,
};
use std::{io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

const OPTIONS: &str = "Select --inbound socks5|http (default socks5), or replace MODE and --inbound with --preset FILE.json.
--buffer-kib N       Initial TCP read window per direction (1..256, default 16)
--buffer-max-kib N   Maximum adaptive window (initial..256, default initial)
--max-connections N  Concurrent inbound tasks (1..65535, default 4096)";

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
struct Route {
    listen: SocketAddr,
    driver: Outbound,
    deadline: Duration,
}
type Task = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;
struct Endpoint {
    label: &'static str,
    route: Arc<Route>,
    accept: fn(TcpStream, Arc<Route>) -> Task,
}

fn assemble(
    args: pico_args::Arguments,
) -> Result<(Runtime<'static>, String), Box<dyn std::error::Error>> {
    let (root, args) = preset::resolve(args)?;
    let mut graph = Registry::new();
    graph.register("outbound", &[], move |_| {
        let (listen, driver, deadline) = cli::parse(args)?;
        Ok(Arc::new(Route {
            listen,
            driver,
            deadline,
        }))
    })?;
    let mut register =
        |id: &str, label: &'static str, accept: fn(TcpStream, Arc<Route>) -> Task| {
            graph.register(id, &["outbound"], move |deps| {
                Ok(Endpoint {
                    label,
                    accept,
                    route: Arc::clone(deps.get("outbound")?),
                })
            })
        };
    register("inbound.socks5", "SOCKS5", |s, r| {
        Box::pin(async move { dispatch::handle(s, &r.driver, r.deadline).await })
    })?;
    register("inbound.http", "HTTP CONNECT", |s, r| {
        Box::pin(async move { http::handle(s, &r.driver, r.deadline).await })
    })?;
    Ok((graph.start(&[&root])?, root))
}

async fn serve(endpoint: &Endpoint, connections: usize) -> io::Result<()> {
    let listener = TcpListener::bind(endpoint.route.listen).await?;
    eprintln!("{} listening on {}", endpoint.label, listener.local_addr()?);
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);
    let mut tasks = JoinSet::new();
    let result = loop {
        tokio::select! {
            outcome = &mut stop => break outcome,
            // Leave new arrivals in the kernel backlog while all slots are occupied.
            result = listener.accept(), if tasks.len() < connections => match result {
                Ok((socket,_)) => { tasks.spawn((endpoint.accept)(socket,endpoint.route.clone())); }
                Err(e) => break Err(e),
            },
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if result.is_err() { eprintln!("connection task terminated unexpectedly"); }
            }
        }
    };
    drop(listener);
    tasks.shutdown().await;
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
    let (runtime, root) = assemble(args).unwrap_or_else(|err| {
        eprintln!("{err}\n{}\n{OPTIONS}", cli::USAGE);
        std::process::exit(2)
    });
    rill_loader::freeze();
    let result = serve(
        runtime
            .get(&root)
            .map_err(|e| io::Error::other(e.to_string()))?,
        connections,
    )
    .await;
    runtime.shutdown();
    result
}
