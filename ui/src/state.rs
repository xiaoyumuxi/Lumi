use super::*;
use std::time::Duration;

#[derive(Clone, Copy)]
pub(super) struct Ui {
    owner: Owner,
    pub tab: Signal<usize>,
    pub busy: Signal<bool>,
    polling: Signal<bool>,
    revision: Signal<u64>,
    pub message: Signal<String>,
    pub status: Signal<Value>,
    pub tail: Signal<Value>,
    pub profiles: Signal<Value>,
    pub draft: Signal<String>,
    pub preview: Signal<Value>,
    pub limit: Signal<usize>,
    pub backup: Signal<String>,
    pub query: Signal<String>,
    pub devices: Signal<String>,
    pub confirm_direct: Signal<bool>,
    pub confirm_clear: Signal<Option<Vec<Value>>>,
    pub editing: Signal<Option<(Vec<Value>, usize)>>,
    pub use_tail: Signal<bool>,
    pub exit_node: Signal<String>,
    pub exit_port: Signal<String>,
    pub exit_rules: Signal<String>,
    pub sidebar_collapsed: Signal<bool>,
    pub more_open: Signal<bool>,
    pub status_open: Signal<bool>,
}

impl Ui {
    pub fn new() -> Self {
        let ui = Self {
            owner: Owner::current(),
            tab: signal(0),
            busy: signal(false),
            polling: signal(false),
            revision: signal(0),
            message: signal(String::new()),
            status: signal(Value::Null),
            tail: signal(Value::Null),
            profiles: signal(Value::Null),
            draft: signal(String::new()),
            preview: signal(Value::Null),
            limit: signal(30),
            backup: signal(String::new()),
            query: signal(String::new()),
            devices: signal(String::new()),
            confirm_direct: signal(false),
            confirm_clear: signal(None),
            editing: signal(None),
            use_tail: signal(false),
            exit_node: signal(String::new()),
            exit_port: signal(String::new()),
            exit_rules: signal(String::new()),
            sidebar_collapsed: signal(false),
            more_open: signal(false),
            status_open: signal(false),
        };
        if is_desktop() || cfg!(target_os = "android") {
            ui.refresh();
            set_interval(Duration::from_secs(6), move || ui.refresh());
        }
        ui
    }

    pub fn navigate(self, tab: usize) {
        self.confirm_direct.set(false);
        self.confirm_clear.set(None);
        self.more_open.set(false);
        self.tab.set(tab);
        self.message.set(String::new());
        self.refresh();
    }

    pub fn refresh(self) {
        if (!is_desktop() && !cfg!(target_os = "android"))
            || self.busy.get_untracked()
            || self.polling.get_untracked()
        {
            return;
        }
        let tail = is_desktop() && matches!(self.tab.get_untracked(), 0 | 3);
        if tail && self.status.get_untracked().is_null() {
            self.status.set(json!({}));
        }
        let rev = self.revision.get_untracked();
        self.polling.set(true);
        self.owner.run(|| {
            spawn(async move {
                let result: Result<(Value, Option<Result<Value, String>>, Option<Value>), String> =
                    async move {
                        let status = backend::get("/api/v1/status").await?;
                        let peers = if tail {
                            Some(backend::get("/api/v1/tailscale/status").await)
                        } else {
                            None
                        };
                        let profiles = backend::get("/api/v1/profiles").await.ok();
                        Ok((status, peers, profiles))
                    }
                    .await;
                self.polling.set(false);
                // A mutation or a change of data source invalidates this snapshot.
                if self.revision.get() != rev
                    || tail != (is_desktop() && matches!(self.tab.get(), 0 | 3))
                {
                    self.refresh();
                    return;
                }
                let (data, peers, profiles) = result
                    .unwrap_or_else(|e| (json!({"readError": e.clone()}), Some(Err(e)), None));
                if data != self.status.get() {
                    self.status.set(data);
                }
                if let Some(peers) = peers {
                    let peers = peers.unwrap_or_else(|e| json!({"readError": e}));
                    if peers != self.tail.get() {
                        self.tail.set(peers);
                    }
                }
                if let Some(profiles) = profiles {
                    if profiles != self.profiles.get() {
                        self.profiles.set(profiles);
                    }
                }
            });
        });
    }

    pub fn request(self, path: impl Into<String>, body: Value, done: impl FnOnce(Value) + 'static) {
        if !is_desktop() || self.busy.get_untracked() {
            return;
        }
        let path = path.into();
        self.revision.update(|n| *n += 1);
        self.busy.set(true);
        self.message.set(String::new());
        // Keep tasks under the root even when a dynamic page is replaced.
        self.owner.run(|| {
            spawn(async move {
                let result = match path.as_str() {
                    "/api/v1/settings" | "/api/v1/tailscale/config" => {
                        backend::patch(&path, body).await
                    }
                    _ => backend::post(&path, body).await,
                };
                self.busy.set(false);
                match result {
                    Ok(data) => done(data),
                    Err(e) => self.message.set(format!("操作失败 · {e}")),
                }
                self.refresh();
            });
        });
    }

    pub fn toggle_core(self) {
        if !is_desktop() || self.busy.get_untracked() {
            return;
        }
        let running = self.status.get_untracked()["coreState"] == "running";
        let path = if running {
            "/api/v1/core/stop"
        } else {
            "/api/v1/core/start"
        };
        self.request(path, json!({}), move |status| {
            self.status.set(status);
        });
    }

    pub fn activate_profile(self, id: String) {
        if !is_desktop() || self.busy.get_untracked() {
            return;
        }
        if id.is_empty()
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            self.message.set("配置标识无效".into());
            return;
        }
        self.request(
            format!("/api/v1/profiles/{id}/activate"),
            json!({}),
            move |status| {
                self.status.set(status);
                self.message.set("已切换当前配置".into());
            },
        );
    }

    pub fn open(self, url: &'static str) {
        self.owner.run(|| {
            spawn(async move {
                self.message.set(
                    if open_url(url).await {
                        "已交给系统处理"
                    } else {
                        "无法打开，请检查系统配置"
                    }
                    .into(),
                );
            });
        });
    }

    pub fn copy(self, ip: String) {
        self.owner.run(|| {
            spawn(async move {
                self.message.set(
                    match set_clipboard_text(ip).await {
                        ClipboardWrite::Failed => "无法访问剪贴板",
                        _ => "已复制内网地址",
                    }
                    .into(),
                );
            });
        });
    }
}
