use crate::{config, logs::LogBuffer, metrics::SpeedMeter, worker::Worker};
use serde_json::{Value as V, json};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub(crate) fn save(path: &Path, data: &V) -> Result<(), String> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().ok_or("invalid directory")?)
        .map_err(|_| "cannot create temporary file")?;
    serde_json::to_writer(&mut tmp, data).map_err(|_| "write failed")?;
    tmp.as_file().sync_all().map_err(|_| "sync failed")?;
    tmp.persist(path).map_err(|_| "atomic replacement failed")?;
    Ok(())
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
}
impl Daemon {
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
            self.logs
                .push("error", "daemon", "Rill worker exited unexpectedly");
        }
    }
    pub(crate) fn is_running(&mut self) -> bool {
        self.check();
        self.worker.is_some()
    }
    pub(crate) fn status(&mut self) -> V {
        self.check();
        let state = if self.worker.is_some() {
            "running"
        } else if self.error.is_empty() {
            "stopped"
        } else {
            "error"
        };
        let selected = match &self.worker {
            Some(worker) => worker.selected_node.clone(),
            None => config::selected(&self.settings, &self.profiles)
                .map(|node| node.name)
                .unwrap_or_default(),
        };
        let mode = self.settings["mode"].as_str().unwrap_or("global");
        let rule_count = self.settings["rules"]
            .as_array()
            .map_or(0, Vec::len);
        json!({"selectedNode":selected,"coreState":state,"supervisor":"lumi-rust","engine":"rill","version":env!("CARGO_PKG_VERSION"),"mode":mode,"ruleCount":rule_count,"workerPid":self.worker.as_ref().map_or(0,Worker::pid),"startedAt":self.started,"restartCount":self.restarts,"lastError":self.error,"settings":self.public(),"activeProfileId":self.settings["activeProfileId"],"tailscaleState":"Stopped","goroutines":0,"memoryBytes":0,"uploadTotal":0u64,"downloadTotal":0u64,"uploadSpeed":0u64,"downloadSpeed":0u64,"activeConnections":0usize,"shards":0usize,"poolSize":0usize,"tunService":{"supported":false},"warnings":[]})
    }
    pub(crate) async fn stop(&mut self) -> Result<(), String> {
        self.error.clear();
        self.started = 0;
        self.speed.reset();
        if let Some(mut w) = self.worker.take() {
            if let Err(e) = w.stop().await {
                self.logs
                    .push("error", "daemon", &format!("停止核心失败: {e}"));
                return Err(e);
            }
            self.logs.push("info", "daemon", "Rill worker stopped");
        }
        Ok(())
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
        let node = config::selected(&self.settings, &self.profiles)?;
        let pool = config::pool_document(&self.settings, &self.profiles, &node, &self.dir)?;
        let port = |key: &str| {
            self.settings[key]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .filter(|p| *p != 0 && *p != self.listen.port() && *p != self.ipc.port())
                .ok_or("invalid or occupied port")
        };
        let (mixed, api) = (port("mixedPort")?, port("apiPort")?);
        let worker =
            Worker::start(node, mixed, api, self.ipc, self.logs.clone(), Some(pool)).await?;
        let pid = worker.pid();
        self.worker = Some(worker);
        self.speed.reset();
        self.started = now();
        self.error.clear();
        self.logs
            .push("info", "daemon", &format!("Rill worker started (pid {pid})"));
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
    pub(crate) async fn apply(&mut self, mut next: V, activate: bool) -> Result<(), String> {
        if next["activeProfileId"] != self.settings["activeProfileId"] {
            next["autoSwitch"] = json!(false);
            next["directFallback"] = json!(false);
            next["backupNode"] = json!("");
        }
        let named = self.validate_routes(&next)?;
        // Never rebind a trusted destination to a different subscription by name.
        if named && next["activeProfileId"] != self.settings["activeProfileId"] {
            return Err("Remove node routes before switching profile".into());
        }
        self.check();
        let running = self.worker.is_some();
        if named
            || running
            || activate
            || next["autoSwitch"] == true
            || next["directFallback"] == true
        {
            config::selected(&next, &self.profiles)?;
        }
        if running || activate {
            self.stop().await?;
        }
        // A revoked permission must not come back if the replacement worker cannot start.
        let revoked = (!self.settings["exitRoute"].is_null()
            && next["exitRoute"] != self.settings["exitRoute"])
            || ["autoSwitch", "directFallback"]
                .iter()
                .any(|key| self.settings[*key] == true && next[*key] != true);
        let prev = std::mem::replace(&mut self.settings, next);
        let result = async {
            if running || activate {
                self.start().await?;
            }
            save(&self.dir.join("settings.json"), &self.settings)
        }
        .await;
        if let Err(e) = result {
            self.stop().await?;
            self.settings = prev;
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
