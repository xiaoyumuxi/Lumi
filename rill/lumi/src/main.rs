mod api;
mod backup;
use lumi_shared::{config, rulesets, state, subscription};
mod connectivity;
mod engine;
mod log_file;
mod logs;
mod metrics;
mod sysproxy;
mod tailscale;
mod tun_service;
mod worker;
use api::app;
use engine::{Core, Daemon};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
type Shared = Arc<Core>;

#[cfg(any(windows, test))]
async fn launcher_quit(mut pipe: impl std::io::Read + Send + 'static) -> std::io::Result<()> {
    // A blocking stdin read must not stall the current-thread runtime or
    // make runtime shutdown wait for an uncancellable blocking task.
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("launcher-eof".into())
        .spawn(move || {
            let result = std::io::copy(&mut pipe, &mut std::io::sink());
            let _ = tx.send(result.map(|_| ()));
        })?;
    rx.await.map_err(std::io::Error::other)?
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The Rill worker and Tailscale helper inherit this limit.
    let _ = rill::fdlimit::raise_fd_limit();
    let mut args = pico_args::Arguments::from_env();
    if args.subcommand()?.as_deref() != Some("daemon") {
        return Err("expected daemon --data-dir DIR [--listen ADDR --ipc ADDR]".into());
    }
    let dir: PathBuf = args.value_from_str("--data-dir")?;
    let addr = |v: String| -> Result<SocketAddr, String> {
        v.replace("localhost:", "127.0.0.1:")
            .parse::<SocketAddr>()
            .ok()
            .filter(|a| a.ip() == std::net::Ipv4Addr::LOCALHOST && a.port() != 0)
            .ok_or("loopback required".into())
    };
    let listen = addr(
        args.opt_value_from_str("--listen")?
            .unwrap_or("127.0.0.1:9091".into()),
    )?;
    let ipc = addr(
        args.opt_value_from_str("--ipc")?
            .unwrap_or("127.0.0.1:9092".into()),
    )?;
    #[cfg(windows)]
    let supervised = args.contains("--exit-on-stdin-eof");
    if !args.finish().is_empty() || listen == ipc {
        return Err("invalid daemon arguments".into());
    }
    let listener = tokio::net::TcpListener::bind(listen).await?;
    // A quit during startup must not terminate the process halfway through
    // applying the system proxy. Queue the signal until cleanup can run.
    #[cfg(unix)]
    let (mut term, mut interrupt) = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::terminate())?,
            signal(SignalKind::interrupt())?,
        )
    };
    std::fs::create_dir_all(&dir)?;
    let (settings, mut profiles) = config::load(&dir)?;
    // Older node-only imports have lost provider policy; keep their counts
    // unknown until a successful refresh rather than inventing zeroes.
    for profile in &mut profiles {
        if profile["sourceStats"].is_null()
            && let Some(raw) = profile["rawConfig"].as_str()
            && config::list_nodes(profile).is_ok()
        {
            let stats = subscription::stats(raw);
            if ["groups", "ruleSets", "rules"]
                .iter()
                .any(|key| stats[*key] != 0)
            {
                profile["sourceStats"] = stats;
            }
        }
    }
    let logs = logs::LogBuffer::for_daemon(&dir, &settings);
    let mut d = Daemon {
        dir,
        listen,
        ipc,
        settings,
        profiles,
        worker: None,
        started: 0,
        restarts: 0,
        error: String::new(),
        logs,
        speed: metrics::SpeedMeter::default(),
        sysproxy: sysproxy::SysProxyManager::new(),
        tun_service: tun_service::TunServiceClient::new(),
        dns_listen: None,
    };
    if config::active_is_tailscale(&d.settings, &d.profiles) {
        let _ = tailscale::manager_for(&d.dir)
            .ensure_enabled_and_running()
            .await;
    } else {
        tailscale::manager_for(&d.dir).resume_if_enabled().await;
    }
    let tailscale_ready = tailscale::manager_for(&d.dir).route_config().is_some();
    if !d.profiles.is_empty()
        || (config::no_active_profile(&d.settings, &d.profiles) && tailscale_ready)
    {
        let _ = d.start().await;
    }
    let shared = Arc::new(Core::new(d));
    let server = axum::serve(listener, app(shared.clone(), listen)).into_future();
    let shutdown = async {
        #[cfg(windows)]
        if supervised {
            return launcher_quit(std::io::stdin()).await;
        }
        #[cfg(unix)]
        tokio::select! {
            _ = term.recv() => {},
            _ = interrupt.recv() => {},
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await?;
        Ok(())
    };
    let result = tokio::select! {
        res = server => res,
        res = shutdown => res,
        _ = api::schedule_subscriptions(shared.clone()) => Ok(()),
        _ = tailscale::maintain_routes(shared.clone()) => Ok(()),
    };
    shared.lock().await.stop().await?;
    result?;
    Ok(())
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn launcher_shutdown_waits_for_pipe_eof_without_blocking_runtime() {
    use std::{io::Write, time::Duration};
    use tokio::time::timeout;

    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(b"not a shutdown command").unwrap();
    let mut shutdown = std::pin::pin!(launcher_quit(reader));
    assert!(
        timeout(Duration::from_millis(50), &mut shutdown)
            .await
            .is_err()
    );
    drop(writer);
    timeout(Duration::from_secs(3), shutdown)
        .await
        .unwrap()
        .unwrap();
}
