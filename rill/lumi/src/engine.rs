use crate::{
    config, logs::LogBuffer, metrics::SpeedMeter, state, sysproxy::SysProxyManager,
    tun_service::TunServiceClient, worker::Worker,
};
use lumi_types::{CoreState, Settings, Status, TunService, read};
use serde_json::{Value as V, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// How long a status request waits for a running command.
const BUSY_AFTER: std::time::Duration = std::time::Duration::from_millis(200);
const DEFAULT_FAKEIP_RANGE: &str = "198.18.0.0/15";

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub(crate) fn save(path: &Path, data: &V) -> Result<(), String> {
    lumi_shared::runtime::save_json(path, data, usize::MAX)
}

fn dns_listen_addr(
    mixed: u16,
    api: u16,
    ipc: SocketAddr,
    listen: SocketAddr,
) -> Result<SocketAddr, String> {
    let used = [mixed, api, ipc.port(), listen.port()];
    if let Some(raw) = std::env::var_os("LUMI_RILL_DNS_LISTEN") {
        let raw = raw
            .into_string()
            .map_err(|_| "invalid LUMI_RILL_DNS_LISTEN".to_string())?;
        let addr: SocketAddr = raw
            .parse()
            .map_err(|_| "invalid LUMI_RILL_DNS_LISTEN".to_string())?;
        if addr.ip() != Ipv4Addr::LOCALHOST || addr.port() == 0 || used.contains(&addr.port()) {
            return Err("invalid LUMI_RILL_DNS_LISTEN".into());
        }
        return Ok(addr);
    }
    for _ in 0..32 {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|_| "cannot probe local DNS port".to_string())?;
        let port = socket
            .local_addr()
            .map_err(|_| "cannot read local DNS port".to_string())?
            .port();
        drop(socket);
        if port != 0 && !used.contains(&port) {
            return Ok((Ipv4Addr::LOCALHOST, port).into());
        }
    }
    Err("cannot allocate local DNS port".into())
}

/// The daemon and the last status it reported. Commands run one at a time and
/// may hold the daemon while the core restarts; the snapshot stays readable.
pub(crate) struct Core {
    daemon: tokio::sync::Mutex<Daemon>,
    status: std::sync::Mutex<Option<Status>>,
}

impl Core {
    pub(crate) fn new(daemon: Daemon) -> Self {
        Self {
            daemon: tokio::sync::Mutex::new(daemon),
            status: std::sync::Mutex::new(None),
        }
    }
    pub(crate) async fn lock(&self) -> tokio::sync::MutexGuard<'_, Daemon> {
        self.daemon.lock().await
    }
    /// The daemon, or the last status marked `busy` while a command holds it.
    pub(crate) async fn lock_or_status(
        &self,
    ) -> Result<tokio::sync::MutexGuard<'_, Daemon>, Box<Status>> {
        match tokio::time::timeout(BUSY_AFTER, self.daemon.lock()).await {
            Ok(daemon) => Ok(daemon),
            Err(_) => {
                let last = self.status.lock().unwrap().clone();
                match last {
                    Some(last) => Err(Box::new(Status { busy: true, ..last })),
                    None => Ok(self.daemon.lock().await),
                }
            }
        }
    }
    pub(crate) fn publish(&self, status: &Status) {
        *self.status.lock().unwrap() = Some(status.clone());
    }
}

/// What the running core was started with, apart from its routing, which it can
/// take while running. Holds credentials: compare it, never log it.
struct LaunchPlan {
    fixed: V,
    routing: V,
}

pub(crate) struct Daemon {
    pub(crate) dir: PathBuf,
    pub(crate) ipc: SocketAddr,
    pub(crate) listen: SocketAddr,
    pub(crate) settings: V,
    pub(crate) profiles: Vec<V>,
    pub(crate) worker: Option<Worker>,
    pub(crate) started: u64,
    pub(crate) restarts: u32,
    pub(crate) error: String,
    pub(crate) logs: LogBuffer,
    pub(crate) speed: SpeedMeter,
    pub(crate) sysproxy: SysProxyManager,
    pub(crate) tun_service: TunServiceClient,
    pub(crate) dns_listen: Option<SocketAddr>,
}
impl Daemon {
    pub(crate) fn tailscale(&self) -> crate::tailscale::Manager {
        crate::tailscale::manager_for(&self.dir)
    }
    pub(crate) fn public(&self) -> V {
        let mut st = self.settings.clone();
        st["engine"] = json!("rill");
        if let Some(m) = st.as_object_mut() {
            m.entry("autoSwitch").or_insert(json!(false));
            m.entry("directFallback").or_insert(json!(false));
            m.entry("backupNode").or_insert(json!(""));
            m.remove("webdav");
            m.remove("webDav");
        }
        st
    }
    pub(crate) fn check(&mut self) {
        if self.worker.as_mut().is_some_and(Worker::exited) {
            self.worker = None;
            self.started = 0;
            self.speed.reset();
            self.error = "Rill exited unexpectedly".into();
            if let Err(e) = self.restore_network() {
                self.error.push_str(&format!("; {e}"));
            }
            self.logs
                .push("error", "daemon", "Rill worker exited unexpectedly");
        }
    }
    pub(crate) fn is_running(&mut self) -> bool {
        self.check();
        self.worker.is_some()
    }
    pub(crate) fn status(&mut self) -> Status {
        self.check();
        self.status_with_tun(self.tun_service.status())
    }
    pub(crate) fn status_with_tun(&self, tun: TunService) -> Status {
        let core_state = if self.worker.is_some() {
            CoreState::Running
        } else if self.error.is_empty() {
            CoreState::Stopped
        } else {
            CoreState::Error
        };
        let selected_node = match &self.worker {
            Some(worker) => worker.selected_node.clone(),
            None => config::selected(&self.settings, &self.profiles)
                .map(|node| node.name)
                .unwrap_or_default(),
        };
        let settings: Settings = read(self.public());
        let route = self.tailscale().route_config();
        let tailscale_state = if route.is_some() {
            "Running"
        } else {
            "Stopped"
        };
        let tailscale_only = config::active_is_tailscale(&self.settings, &self.profiles)
            || (self.worker.is_some() && config::no_active_profile(&self.settings, &self.profiles));
        let windows = tun.platform.as_deref() == Some("windows");
        Status {
            core_state,
            supervisor: "lumi-rust".into(),
            engine: "rill".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            selected_node,
            mode: Some(settings.mode.clone().unwrap_or_else(|| "global".into())),
            active_profile_id: settings.active_profile_id.clone(),
            started_at: Some(self.started),
            restart_count: Some(self.restarts),
            worker_pid: Some(self.worker.as_ref().map_or(0, Worker::pid)),
            last_error: Some(self.error.clone()),
            rule_count: Some(self.settings["rules"].as_array().map_or(0, Vec::len) as u64),
            tailscale_state: tailscale_state.into(),
            tailscale_only,
            tailscale_exit_node: route.as_ref().is_some_and(|route| route.exit_node),
            tailscale_embedded: Some(true),
            tailscale_socks_addr: route.map(|route| route.socks_addr),
            upload_total: Some(0),
            download_total: Some(0),
            upload_speed: Some(0),
            download_speed: Some(0),
            active_connections: Some(0),
            goroutines: Some(0),
            memory_bytes: Some(0),
            shards: Some(0),
            pool_size: Some(0),
            system_proxy_active: Some(self.sysproxy.is_active()),
            allow_lan: Some(settings.allow_lan == Some(true)),
            fake_ip: Some(settings.fake_ip == Some(true)),
            dns_listen: self.dns_listen.map(|addr| addr.to_string()),
            // A second /health can observe a different phase of the same activation.
            tun_active: Some(tun.active == Some(true)),
            tun_pending: windows.then_some(tun.pending == Some(true)),
            tun_error: tun.error.clone().filter(|_| windows),
            tun_service: Some(tun),
            settings: Some(settings),
            ..Status::default()
        }
    }
    // The system proxy and TUN DNS can both point at Rill. Detach them
    // while it is still serving, including on restart and failed startup.
    fn restore_network(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        if let Err(first) = self.sysproxy.clear() {
            // Retry a transient failure before closing the listener. The
            // proxy manager checks ownership again on each restore attempt.
            self.logs
                .push("warn", "daemon", &format!("重试恢复系统代理: {first}"));
            if let Err(e) = self.sysproxy.clear() {
                errors.push(format!("恢复系统代理失败: {e}"));
            }
        }
        if let Err(e) = self.tun_service.stop() {
            errors.push(format!("停止独立 TUN 服务失败: {e}"));
        }
        self.dns_listen = None;
        if errors.is_empty() {
            return Ok(());
        }
        let message = errors.join("; ");
        self.logs.push("error", "daemon", &message);
        Err(message)
    }

    pub(crate) async fn stop(&mut self) -> Result<(), String> {
        self.error.clear();
        self.started = 0;
        self.speed.reset();
        let restored = self.restore_network();
        let Some(mut worker) = self.worker.take() else {
            return restored;
        };
        let stopped = worker.stop().await;
        match &stopped {
            Ok(()) => self.logs.push("info", "daemon", "Rill worker stopped"),
            Err(e) => self
                .logs
                .push("error", "daemon", &format!("停止核心失败: {e}")),
        }
        restored.and(stopped)
    }
    fn validate_routes(&self, settings: &V) -> Result<bool, String> {
        config::validate(settings)?;
        let routes = rill::exit_route::parse_routes(&settings["exitRoute"])?;
        if routes
            .iter()
            .filter_map(|r| r.port)
            .any(|p| [self.ipc.port(), self.listen.port()].contains(&p))
        {
            return Err("Exit proxy conflicts with control port".into());
        }
        Ok(routes.iter().any(|r| r.node.is_some()))
    }
    async fn launch(&mut self) -> Result<(), String> {
        self.validate_routes(&self.settings)?;
        if config::active_is_tailscale(&self.settings, &self.profiles)
            && self.tailscale().route_config().is_none()
        {
            self.tailscale().ensure_enabled_and_running().await?;
        }
        let tailscale_route = self.tailscale().route_config();
        let (node, pool) = config::worker_plan(
            &self.settings,
            &self.profiles,
            &self.dir,
            tailscale_route.as_ref(),
        )?;
        let port = |key: &str| {
            self.settings[key]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .filter(|p| *p != 0 && *p != self.listen.port() && *p != self.ipc.port())
                .ok_or("invalid or occupied port")
        };
        let (mixed, api) = (port("mixedPort")?, port("apiPort")?);
        let allow_lan = self.settings["allowLan"] == true;
        let tun_mode = self.settings["tunMode"] == true;
        let fake_ip = self.settings["fakeIp"] == true;
        let dns_override = self.settings["dns"]["override"] == true;
        let need_dns = fake_ip || tun_mode || dns_override;
        let dns_listen = if need_dns {
            Some(dns_listen_addr(mixed, api, self.ipc, self.listen)?)
        } else {
            None
        };
        if tun_mode {
            let range = self.settings["dns"]["fakeIpRange"]
                .as_str()
                .unwrap_or(DEFAULT_FAKEIP_RANGE);
            let dns_port = dns_listen.map(|addr| addr.port()).unwrap_or(0);
            let tailnet =
                config::injects_tailnet(&self.settings, &self.profiles, tailscale_route.as_ref());
            self.tun_service
                .start_with_routes(tailnet, mixed, dns_port, range)?;
        }
        let worker = match Worker::start(
            node.name,
            mixed,
            api,
            self.ipc,
            self.logs.clone(),
            pool,
            allow_lan,
            dns_listen,
        )
        .await
        {
            Ok(worker) => worker,
            Err(e) => {
                let _ = self.restore_network();
                return Err(e);
            }
        };
        if self.settings["systemProxy"] == true
            && let Err(e) = self.sysproxy.apply(mixed)
        {
            self.worker = Some(worker);
            let _ = self.stop().await;
            return Err(e);
        }
        let pid = worker.pid();
        self.worker = Some(worker);
        self.dns_listen = dns_listen;
        self.speed.reset();
        self.started = now();
        self.error.clear();
        self.logs.push(
            "info",
            "daemon",
            &format!("Rill worker started (pid {pid})"),
        );
        Ok(())
    }
    pub(crate) async fn start(&mut self) -> Result<(), String> {
        self.check();
        if self.worker.is_none()
            && let Err(e) = self.launch().await
        {
            self.error = e.clone();
            self.logs
                .push("error", "daemon", &format!("核心启动失败: {e}"));
            return Err(e);
        }
        Ok(())
    }
    /// Rebuild the Rill worker pool/routing after the embedded Tailscale
    /// helper starts, stops or changes its advertised subnet routes.
    pub(crate) async fn refresh_after_tailscale_change(&mut self) {
        let Some(worker) = &self.worker else { return };
        // Only the routing document changes on an exit/subnet update. A new
        // helper socket, however, requires replacing the worker's outbound pool.
        let route = self.tailscale().route_config();
        if let Some(ts) = route.as_ref()
            && worker.tailnet_socket.as_deref() == Some(ts.socks_addr.as_str())
            && config::injects_tailnet(&self.settings, &self.profiles, Some(ts))
            && let Ok(Some(routing)) = config::effective_routing_document(
                &self.settings,
                &self.profiles,
                &self.dir,
                Some(ts),
            )
            && worker.update_rules(routing).await.is_ok()
        {
            self.logs
                .push("info", "daemon", "已热更新 Tailscale 分流，保留当前连接");
            return;
        }
        if let Err(e) = self.stop().await {
            self.logs.push(
                "error",
                "daemon",
                &format!("停止核心以更新 Tailscale 分流失败: {e}"),
            );
        }
        if config::no_active_profile(&self.settings, &self.profiles)
            && self.tailscale().route_config().is_none()
        {
            // Tailscale-only worker: the embedded helper is gone, so there is
            // nothing left to serve and no profile to fall back to.
            self.logs.push(
                "info",
                "daemon",
                "Tailscale 小核已停止，仅 Tailscale 模式随之结束",
            );
            return;
        }
        if let Err(e) = self.start().await {
            self.logs.push(
                "error",
                "daemon",
                &format!("重启核心应用 Tailscale 分流失败: {e}"),
            );
        }
    }
    fn launch_plan(
        &self,
        settings: &V,
        route: Option<&config::TailscaleRouteConfig>,
    ) -> Result<LaunchPlan, String> {
        let (node, mut pool) = config::worker_plan(settings, &self.profiles, &self.dir, route)?;
        let routing = match pool["routing"].take() {
            // Left out of the pool when everything uses the selected node.
            V::Null => json!({"mode": "global", "rules": []}),
            routing => routing,
        };
        let dns = &settings["dns"];
        let tun = settings["tunMode"] == true;
        Ok(LaunchPlan {
            fixed: json!({
                "node": node.name,
                "pool": pool,
                "ports": [settings["mixedPort"], settings["apiPort"]],
                "allowLan": settings["allowLan"] == true,
                "tun": tun,
                "tunRange": if tun { dns["fakeIpRange"].clone() } else { V::Null },
                "dns": tun || settings["fakeIp"] == true || dns["override"] == true,
            }),
            routing,
        })
    }
    /// Take settings that do not change how the core was started, keeping its
    /// connections open. Returns false when it has to restart instead.
    async fn apply_live(
        &mut self,
        next: &V,
        route: Option<&config::TailscaleRouteConfig>,
    ) -> Result<bool, String> {
        // The old settings may no longer produce a plan; a restart recovers.
        let Ok(old) = self.launch_plan(&self.settings, route) else {
            return Ok(false);
        };
        let new = self.launch_plan(next, route)?;
        let Some(worker) = &self.worker else {
            return Ok(false);
        };
        let reroute = old.routing != new.routing;
        if old.fixed != new.fixed {
            return Ok(false);
        }
        if reroute && worker.update_rules(new.routing).await.is_err() {
            return Ok(false);
        }
        let proxy = next["systemProxy"] == true;
        let proxy_changed = proxy != (self.settings["systemProxy"] == true);
        let mixed = next["mixedPort"].as_u64().unwrap_or(0) as u16;
        let switch = |on: bool| {
            if on {
                self.sysproxy.apply(mixed)
            } else {
                self.sysproxy.clear()
            }
        };
        let old_level = self.logs.level();
        let new_level = crate::logs::configured_level(next);
        let mut result = if old_level != new_level {
            worker.set_log_level(new_level).await
        } else {
            Ok(())
        };
        if result.is_ok() && proxy_changed {
            result = switch(proxy);
        }
        if result.is_ok() {
            result = save(&self.dir.join("settings.json"), next);
            if result.is_err() && proxy_changed {
                let _ = switch(!proxy);
            }
        }
        if let Err(e) = result {
            if old_level != new_level {
                let _ = worker.set_log_level(old_level).await;
            }
            if reroute {
                let _ = worker.update_rules(old.routing).await;
            }
            return Err(e);
        }
        self.logs.set_level(new_level);
        self.settings = next.clone();
        Ok(true)
    }
    pub(crate) async fn apply(&mut self, mut next: V, activate: bool) -> Result<(), String> {
        // Desktop tailnet connectivity is independent of the public subscription.
        // Explicit disable and deletion still stop it; mobile owns a separate VPN.
        let switching = state::settle_switch(&self.settings, &mut next)?;
        let start_tailnet = switching && config::active_is_tailscale(&next, &self.profiles);
        let named = self.validate_routes(&next)?;
        self.check();
        let running = self.worker.is_some();
        if start_tailnet {
            self.tailscale().ensure_enabled_and_running().await?;
        }
        if named
            || running
            || activate
            || next["autoSwitch"] == true
            || next["directFallback"] == true
        {
            let tailscale_route = self.tailscale().route_config();
            config::worker_plan(&next, &self.profiles, &self.dir, tailscale_route.as_ref())?;
        }
        // Withdrawing a permission also ends the connections that used it.
        let revoked = (!self.settings["exitRoute"].is_null()
            && next["exitRoute"] != self.settings["exitRoute"])
            || ["autoSwitch", "directFallback"]
                .iter()
                .any(|key| self.settings[*key] == true && next[*key] != true);
        if running && !activate && !revoked && !switching {
            let route = self.tailscale().route_config();
            if self.apply_live(&next, route.as_ref()).await? {
                return Ok(());
            }
        }
        if running || activate {
            self.stop().await?;
        }
        // A revoked permission must not come back if the replacement worker cannot start.
        let prev = std::mem::replace(&mut self.settings, next);
        self.logs
            .set_level(crate::logs::configured_level(&self.settings));
        let result = async {
            if running || activate {
                self.start().await?;
            }
            save(&self.dir.join("settings.json"), &self.settings)
        }
        .await;
        if let Err(e) = result {
            let stopped = self.stop().await;
            self.settings = prev;
            self.logs
                .set_level(crate::logs::configured_level(&self.settings));
            stopped?;
            if revoked {
                self.settings["autoSwitch"] = json!(false);
                self.settings["directFallback"] = json!(false);
                // Preserve the last working split on failed replacement. Removing it
                // could silently send protected targets to the normal proxy after restart.
                self.error = "Worker stopped; routing permissions revoked".into();
                save(&self.dir.join("settings.json"), &self.settings)?;
                return Err(self.error.clone());
            }
            if running {
                self.start().await?;
            }
            return Err(e);
        }
        Ok(())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // Retry incomplete restores before kill_on_drop closes the listener.
        let _ = self.restore_network();
        let _ = self.worker.take();
        self.tailscale().shutdown();
    }
}
