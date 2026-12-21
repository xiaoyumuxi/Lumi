//! In-process bridge to the same cdylib loaded by Android's Rill object.
use super::*;
use std::{
    ffi::{c_char, c_void},
    sync::OnceLock,
};

type Reply = extern "C" fn(*mut c_void, *const u8, usize);
type Call = unsafe extern "C" fn(*const u8, usize, *mut c_void, Reply);

#[link(name = "dl")]
unsafe extern "C" {
    fn dlopen(name: *const c_char, flags: i32) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> i32;
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
}

fn resolve() -> Option<Call> {
    static CALL: OnceLock<Call> = OnceLock::new();
    if let Some(call) = CALL.get() {
        return Some(*call);
    }
    // Cache successes only: the Android class loader may load Rill later.
    unsafe {
        // RTLD_NOW. Keep the library resident for the process lifetime.
        let handle = dlopen(c"liblumi_mobile.so".as_ptr(), 2);
        if handle.is_null() {
            return None;
        }
        let symbol = dlsym(handle, c"lumi_mobile_v1".as_ptr());
        if symbol.is_null() {
            dlclose(handle);
            return None;
        }
        let call = std::mem::transmute::<*mut c_void, Call>(symbol);
        if CALL.set(call).is_err() {
            dlclose(handle);
        }
        CALL.get().copied()
    }
}

extern "C" fn copy_reply(ctx: *mut c_void, ptr: *const u8, len: usize) {
    // The v1 ABI invokes this synchronously with a borrowed byte slice.
    unsafe {
        *ctx.cast::<Vec<u8>>() = std::slice::from_raw_parts(ptr, len).to_vec();
    }
}

async fn call(mut req: Value) -> Result<Value, String> {
    // NSH's Android data directory is filesDir/nsh/<app id>.
    let app = nsh_core::prelude::data_dir().ok_or("应用目录不可用")?;
    let dir = app
        .ancestors()
        .find(|p| p.ends_with("files"))
        .ok_or("无法定位应用私有目录")?;
    req["dir"] = json!(dir);
    blocking(move || -> Result<Value, String> {
        let invoke = resolve().ok_or("无法加载 Rill 移动核心")?;
        let request = req.to_string();
        let mut bytes = Vec::<u8>::new();
        unsafe {
            invoke(
                request.as_ptr(),
                request.len(),
                (&mut bytes as *mut Vec<u8>).cast(),
                copy_reply,
            )
        };
        let result: Value = serde_json::from_slice(&bytes).map_err(|_| "移动核心响应无效")?;
        if let Some(message) = result["error"].as_str() {
            return Err(message.to_owned());
        }
        Ok(result)
    })
    .await
    .map_err(|_| "移动核心任务失败")?
}

fn string<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

fn set_changed(signal: Signal<Value>, value: &Value) {
    if signal.get_untracked() != *value {
        signal.set(value.clone());
    }
}

pub(super) fn refresh(ui: Ui) {
    let tab = ui.tab.get_untracked();
    let revision = ui.revision.get_untracked();
    ui.polling.set(true);
    ui.owner.run(|| {
        spawn(async move {
            let result = call(json!({"op":"snapshot","tab":tab})).await;
            ui.polling.set(false);
            if ui.tab.get_untracked() != tab || ui.revision.get_untracked() != revision {
                ui.refresh();
                return;
            }
            let data = match result {
                Ok(data) => data,
                Err(e) => {
                    ui.message.set(e);
                    return;
                }
            };
            let status = &data["status"];
            let old = ui.status.get_untracked();
            if old["revision"] != status["revision"] {
                if tab != 4 {
                    ui.rules.set(Value::Null);
                }
                if tab > 2 {
                    ui.nodes.set(Value::Null);
                }
                ui.node_delays.set(json!({}));
                ui.conn_results.set(json!({}));
                ui.rule_match.set(Value::Null);
            }
            if !ui.dns_synced.get_untracked() || old["settings"]["dns"] != status["settings"]["dns"]
            {
                let dns = &status["settings"]["dns"];
                ui.dns_direct.set(string(dns, "directServer").into());
                ui.dns_remote.set(string(dns, "remoteServer").into());
                ui.dns_fake_range.set(string(dns, "fakeIpRange").into());
                ui.dns_synced.set(true);
            }
            for (key, signal) in [
                ("profiles", ui.profiles),
                ("nodes", ui.nodes),
                ("rules", ui.rules),
                ("logs", ui.logs),
                ("connections", ui.connections),
                ("targets", ui.conn_targets),
                ("tailscale", ui.tail),
            ] {
                if let Some(v) = data.get(key) {
                    set_changed(signal, v);
                }
            }
            set_changed(ui.status, status);
        })
    });
}

impl Ui {
    pub(crate) fn mobile_command(self, mut req: Value) {
        if self.busy.get_untracked() {
            self.message.set("正在处理上一项操作".into());
            return;
        }
        self.busy.set(true);
        self.revision
            .set(self.revision.get_untracked().wrapping_add(1));
        req["revision"] = self.status.get_untracked()["revision"].clone();
        self.message.set(match string(&req, "op") {
            "probe_all" => "正在并发测速全部节点…".into(),
            "probe" => "正在测速…".into(),
            "probe_connectivity_all" => "正在并发检测连通性…".into(),
            "update_check" => "正在检查更新…".into(),
            "update_download" => "正在下载并校验更新，请稍候…".into(),
            _ => "处理中…".into(),
        });
        self.owner.run(|| {
            spawn(async move {
                let result = call(req.clone()).await;
                self.busy.set(false);
                match result {
                    Err(e) => self.message.set(e),
                    Ok(data) => match string(&req, "op") {
                        "match" => {
                            self.rule_match.set(data);
                            self.message.set(String::new());
                        }
                        "probe_all" => {
                            if let Some(map) = data["results"].as_object() {
                                let mut delays = self.node_delays.get_untracked();
                                for (k, v) in map {
                                    delays[k] = v.clone();
                                }
                                self.node_delays.set(delays);
                            }
                            let ok = data["okCount"].as_u64().unwrap_or(0);
                            let total = data["total"].as_u64().unwrap_or(0);
                            self.message
                                .set(format!("全量测速完成 · {ok}/{total} 个节点可用"));
                        }
                        "probe_connectivity_all" => {
                            if let Some(map) = data["results"].as_object() {
                                let mut results = self.conn_results.get_untracked();
                                for (k, v) in map {
                                    results[k] = v.clone();
                                }
                                self.conn_results.set(results);
                            }
                            let ok = data["okCount"].as_u64().unwrap_or(0);
                            let total = data["total"].as_u64().unwrap_or(0);
                            self.message
                                .set(format!("连通性检测完成 · {ok}/{total} 项可达"));
                        }
                        "probe" => {
                            let mut delays = self.node_delays.get_untracked();
                            delays[string(&req, "name")] = data.clone();
                            self.node_delays.set(delays);
                            if req["connectivity"] == true {
                                let mut results = self.conn_results.get_untracked();
                                results[string(&req, "target")] = data.clone();
                                self.conn_results.set(results);
                            }
                            self.message.set(if data["ok"] == true {
                                format!("{} ms · HTTP {}", data["delayMs"], data["httpStatus"])
                            } else {
                                "探测失败或超时".into()
                            });
                        }
                        "tailscale_config" => {
                            set_changed(self.tail, &data);
                            self.message.set(if data["enabled"] == true {
                                "内置 Tailscale 已更新".into()
                            } else {
                                "内置 Tailscale 已停用".into()
                            });
                        }
                        "tailscale_login" => {
                            set_changed(self.tail, &data);
                            let auth_url = string(&data, "authUrl");
                            if !auth_url.is_empty() {
                                self.open(auth_url);
                                self.message.set("已打开登录页面，完成后返回 Lumi".into());
                            } else if data["loggedIn"] == true {
                                self.message.set("已登录 Tailnet".into());
                            } else {
                                self.message
                                    .set("正在等待 Tailscale 登录链接，请稍后重试".into());
                            }
                        }
                        "tailscale_logout" => {
                            set_changed(self.tail, &data);
                            self.message.set("已退出 Tailscale 登录".into());
                        }
                        "tailscale_ping" => {
                            self.message.set(if data["ok"] == true {
                                let via = if data["direct"] == true {
                                    "直连"
                                } else {
                                    "中继"
                                };
                                format!(
                                    "Tailscale {via} · {:.1} ms",
                                    data["latencyMs"].as_f64().unwrap_or(0.0)
                                )
                            } else {
                                format!("Ping 失败：{}", string(&data, "error"))
                            });
                        }
                        "update_check" => {
                            self.mobile_update.set(data.clone());
                            if data["hasUpdate"] == true {
                                let ver = string(&data, "latestVersion");
                                let mode = if string(&data, "mode") == "delta" {
                                    "增量补丁"
                                } else {
                                    "完整包"
                                };
                                self.message.set(format!("发现新版本 v{ver}（{mode}）"));
                            } else {
                                self.message.set("当前已是最新版本".into());
                            }
                        }
                        "update_download" => {
                            let mut info = self.mobile_update.get_untracked();
                            if !info.is_object() {
                                info = json!({});
                            }
                            info["hasUpdate"] = json!(true);
                            info["latestVersion"] = data["version"].clone();
                            info["mode"] = data["mode"].clone();
                            info["readyToInstall"] = json!(true);
                            if !data["releaseUrl"].is_null() {
                                info["releaseUrl"] = data["releaseUrl"].clone();
                            }
                            self.mobile_update.set(info);
                            self.message
                                .set("更新已校验完成，正在打开系统安装器…".into());
                            self.open("lumi://update/install");
                        }
                        "backup_export" => {
                            let raw = string(&data, "backup").to_owned();
                            self.backup.set(raw);
                            self.message
                                .set("已导出配置备份，可点击「复制备份」保存".into());
                        }
                        "backup_import" => {
                            self.backup.set(String::new());
                            self.message.set("已从备份恢复配置".into());
                        }
                        op => {
                            if op == "delete" {
                                self.edit_profile_id.set(None);
                            }
                            if op == "setImport" {
                                self.new_ruleset_name.set(String::new());
                                self.new_ruleset_source.set(String::new());
                            }
                            if op == "planCreate" {
                                self.new_rp_id.set(String::new());
                                self.new_rp_name.set(String::new());
                            }
                            if op.starts_with("plan")
                                || op.starts_with("set")
                                || matches!(op, "rules" | "protocolRouting" | "mode")
                            {
                                self.rule_match.set(Value::Null);
                            }
                            if op == "rules" {
                                self.new_rule_payload.set(String::new());
                            }
                            self.message.set(if op == "add_tailscale_profile" {
                                "已切到仅 Tailscale 模式".into()
                            } else {
                                "已保存".into()
                            });
                        }
                    },
                }
                self.refresh();
            })
        });
    }
}
