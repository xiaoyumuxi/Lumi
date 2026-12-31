use crate::{engine::now, log_file::LogFile};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};

const CAPACITY: usize = 2000;
const MAX_MESSAGE_BYTES: usize = 512;
const LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

pub fn level_index(level: &str) -> Option<usize> {
    let level = level.trim();
    if level.eq_ignore_ascii_case("warning") {
        return Some(1);
    }
    LEVELS.iter().position(|s| level.eq_ignore_ascii_case(s))
}

pub fn configured_level(settings: &Value) -> &'static str {
    LEVELS[settings["logLevel"]
        .as_str()
        .and_then(level_index)
        .unwrap_or(2)]
}

#[derive(Debug)]
struct LogEntry {
    id: u64,
    ts: u64,
    level: &'static str,
    source: &'static str,
    message: String,
}

impl LogEntry {
    fn value(&self) -> Value {
        json!({"id": self.id, "ts": self.ts, "level": self.level,
               "source": self.source, "message": self.message})
    }
}

#[derive(Debug)]
struct LogInner {
    stream: String,
    next_id: u64,
    level: usize,
    entries: VecDeque<Arc<LogEntry>>,
    last_tailnet: Option<String>,
    file: Option<LogFile>,
}

#[derive(Clone, Debug)]
pub struct LogBuffer {
    inner: Arc<Mutex<LogInner>>,
}

impl Default for LogBuffer {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_source(source: &str) -> &'static str {
    match source.trim().to_ascii_lowercase().as_str() {
        "rill" => "rill",
        "tailscale" => "tailscale",
        "dns" => "dns",
        _ => "daemon",
    }
}

// Never keep a raw diagnostic containing a URL or credential. This runs
// before both sinks; a cut-off URL must not leak through a truncated prefix.
fn sanitize_message(message: &str) -> String {
    let mut out = String::new();
    for ch in message.chars() {
        if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_MESSAGE_BYTES {
            break;
        }
        out.push(ch);
    }
    let lower = out.to_ascii_lowercase();
    if [
        "://",
        "authorization",
        "bearer ",
        "cookie",
        "password",
        "passwd",
        "secret",
        "token=",
        "token:",
        "token\"",
        "authkey",
        "key=",
        "tskey-",
        "private key",
        "@",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return "[已隐藏含敏感信息的日志]".into();
    }
    out
}

impl LogBuffer {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(LogInner {
                stream: format!("{}-{}", std::process::id(), now()),
                next_id: 1,
                level: 2,
                entries: VecDeque::new(),
                last_tailnet: None,
                file: None,
            })),
        }
    }

    pub fn for_daemon(dir: &Path, settings: &Value) -> Self {
        let logs = Self::new();
        logs.set_level(configured_level(settings));
        if std::env::var_os("LUMI_LOG_FILE").is_some_and(|v| v == "1") {
            match LogFile::start(dir) {
                Ok(file) => logs.lock().file = Some(file),
                Err(_) => logs.push("error", "daemon", "无法创建滚动日志文件，仅保留内存日志"),
            }
        }
        logs
    }

    fn lock(&self) -> MutexGuard<'_, LogInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn level(&self) -> &'static str {
        LEVELS[self.lock().level]
    }

    pub fn set_level(&self, level: &str) {
        self.lock().level = level_index(level).unwrap_or(2);
    }

    pub fn push(&self, level: &str, source: &str, message: &str) {
        self.push_at(now(), level, source, message);
    }

    fn push_at(&self, ts: u64, level: &str, source: &str, message: &str) {
        let priority = level_index(level).unwrap_or(2);
        let mut inner = self.lock();
        if priority > inner.level {
            return;
        }
        let entry = Arc::new(LogEntry {
            id: inner.next_id,
            ts,
            level: LEVELS[priority],
            source: normalize_source(source),
            message: sanitize_message(message),
        });
        inner.next_id = inner.next_id.saturating_add(1);
        if let Some(file) = &inner.file {
            file.write(entry.value());
        }
        if inner.entries.len() == CAPACITY {
            inner.entries.pop_front();
        }
        inner.entries.push_back(entry);
    }

    pub fn worker_line(&self, line: &str) {
        let line = line.trim();
        if let Some(raw) = line.strip_prefix("LUMI_LOG ") {
            if let Ok(event) = serde_json::from_str::<Value>(raw)
                && let Some(level) = event["level"].as_str()
                && level_index(level).is_some()
                && let Some(message) = event["message"].as_str()
            {
                let source = match event["source"].as_str() {
                    Some("dns") => "dns",
                    Some("tailscale") => "tailscale",
                    _ => "rill",
                };
                self.push_at(
                    event["ts"].as_u64().unwrap_or_else(now),
                    level,
                    source,
                    message,
                );
            }
            return;
        }
        // Compatibility with startup messages and earlier workers.
        if !line.is_empty() {
            let lower = line.to_ascii_lowercase();
            let level = if ["error", "failed", "unexpectedly"]
                .iter()
                .any(|s| lower.contains(s))
            {
                "error"
            } else if lower.contains("warn") {
                "warn"
            } else {
                "info"
            };
            self.push(level, "rill", line);
        }
    }

    // Do not pipe tsnet stderr here: it can contain sign-in links and identity data.
    pub fn tailnet_status(&self, status: &Value) {
        let state = match status["backendState"].as_str() {
            Some("Running") => "运行中",
            Some("Stopped") => "已停止",
            Some("NeedsLogin") => "等待登录",
            Some("NeedsMachineAuth") => "等待设备授权",
            Some("Starting") => "正在启动",
            _ => "未知",
        };
        let failed = status["error"].as_str().is_some_and(|s| !s.is_empty());
        let exit = status["exitNode"].as_str().is_some_and(|s| !s.is_empty());
        let relay = status["directWarning"]
            .as_str()
            .is_some_and(|s| !s.is_empty());
        let mut summary = format!(
            "{} · 登录={} · 设备={} · 出口节点={} · 接受路由={}",
            if failed { "状态异常" } else { state },
            status["loggedIn"] == true,
            status["peers"].as_array().map_or(0, Vec::len),
            exit,
            status["acceptRoutes"] == true
        );
        let unstable = status["exitWarning"]
            .as_str()
            .is_some_and(|s| !s.is_empty());
        if unstable {
            summary.push_str(" · 出口节点探测异常");
        }
        if relay {
            summary.push_str(" · 直连暂不可用，正在使用中继");
        }
        {
            let mut inner = self.lock();
            if inner.last_tailnet.as_ref() == Some(&summary) {
                return;
            }
            inner.last_tailnet = Some(summary.clone());
        }
        if status["enabled"] == true || status["running"] == true || failed {
            self.push(
                if failed || relay || unstable {
                    "warn"
                } else {
                    "info"
                },
                "tailscale",
                &summary,
            );
        }
    }

    #[cfg(test)]
    pub fn query(&self, after: u64, level: Option<&str>, limit: usize) -> Value {
        self.page(after, level, limit, false)
    }

    // lastId is the high water mark, not necessarily the cursor for the next
    // page. Select the newest matching entries for tail, still oldest first.
    pub fn page(&self, after: u64, level: Option<&str>, limit: usize, tail: bool) -> Value {
        let limit = if limit == 0 { 200 } else { limit.min(CAPACITY) };
        let filter = level.and_then(level_index).map(|i| LEVELS[i]);
        let inner = self.lock();
        let first = inner.entries.front().map_or(inner.next_id, |e| e.id);
        let start = after
            .saturating_add(1)
            .saturating_sub(first)
            .min(CAPACITY as u64) as usize;
        let matches = inner
            .entries
            .iter()
            .skip(start)
            .filter(|e| filter.is_none_or(|l| e.level == l));
        let selected: Vec<_> = if tail {
            let mut items: Vec<_> = matches.rev().take(limit).cloned().collect();
            items.reverse();
            items
        } else {
            matches.take(limit).cloned().collect()
        };
        let mut page = json!({
            "streamId": inner.stream, "firstId": first, "lastId": inner.next_id - 1,
            "captureLevel": LEVELS[inner.level], "capacity": CAPACITY,
            "fileDropped": inner.file.as_ref().map_or(0, LogFile::dropped),
        });
        drop(inner);
        page["entries"] = Value::Array(selected.iter().map(|e| e.value()).collect());
        page
    }

    pub fn clear(&self) {
        let mut inner = self.lock();
        inner.entries.clear();
        inner.last_tailnet = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_messages_and_filters_fields() {
        let logs = LogBuffer::new();
        logs.push("WARN", "Rill", "line one\r\nline\ttwo\u{0007}");
        logs.push("error", "tailscale", "boom");
        logs.set_level("debug");
        logs.push("debug", "unknown", "fallback");
        let all = logs.query(0, None, 0);
        let entries = all["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["level"], "warn");
        assert_eq!(entries[0]["source"], "rill");
        assert_eq!(entries[0]["message"], "line onelinetwo");
        assert_eq!(entries[1]["level"], "error");
        assert_eq!(entries[1]["source"], "tailscale");
        assert_eq!(entries[2]["level"], "debug");
        assert_eq!(entries[2]["source"], "daemon");
        assert_eq!(all["lastId"], 3);

        let after = logs.query(1, None, 10);
        assert_eq!(after["entries"].as_array().unwrap().len(), 2);
        assert_eq!(after["entries"][0]["id"], 2);
        let errors = logs.query(0, Some("error"), 10);
        assert_eq!(errors["entries"].as_array().unwrap().len(), 1);
        assert_eq!(errors["entries"][0]["message"], "boom");
        let warns = logs.query(0, Some("warn"), 1);
        assert_eq!(warns["entries"].as_array().unwrap().len(), 1);
        let debug = logs.query(0, Some("debug"), 10);
        assert_eq!(debug["entries"].as_array().unwrap().len(), 1);
        let unknown = logs.query(0, Some("unknown"), 10);
        assert_eq!(unknown["entries"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn truncates_utf8_safely_at_512_bytes() {
        let logs = LogBuffer::new();
        logs.push("info", "daemon", &"测".repeat(400));
        let message = logs.query(0, None, 10)["entries"][0]["message"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(message.len() <= 512);
        assert_eq!(message.len(), 510);
        assert!(message.chars().all(|c| c == '测'));
    }

    #[test]
    fn ring_evicts_oldest_and_limit_is_capped() {
        let logs = LogBuffer::new();
        for i in 0..CAPACITY + 10 {
            logs.push("info", "daemon", &format!("m{i}"));
        }
        let page = logs.query(0, None, 10_000);
        let entries = page["entries"].as_array().unwrap();
        assert_eq!(entries.len(), CAPACITY);
        assert_eq!(entries[0]["id"], 11);
        assert_eq!(entries[0]["message"], "m10");
        assert_eq!(page["lastId"], CAPACITY + 10);
        let limited = logs.query(0, None, 3);
        assert_eq!(limited["entries"].as_array().unwrap().len(), 3);
        assert_eq!(limited["entries"][0]["id"], 11);
    }

    #[test]
    fn capture_and_tail_are_independent_of_display_filter() {
        let logs = LogBuffer::new();
        logs.push("debug", "rill", "not collected");
        logs.set_level("trace");
        for i in 0..10 {
            logs.push(if i % 2 == 0 { "trace" } else { "debug" }, "dns", "query");
        }
        let page = logs.page(1, Some("debug"), 2, true);
        assert_eq!(page["captureLevel"], "trace");
        assert_eq!(page["entries"][0]["id"], 8);
        assert_eq!(page["entries"][1]["id"], 10);
        assert_eq!(page["lastId"], 10);
        assert_eq!(logs.page(9, Some("trace"), 2, true)["entries"], json!([]));
        logs.clear();
        assert_eq!(logs.page(0, None, 10, true)["firstId"], 11);
    }

    #[test]
    fn tailnet_changes_are_deduplicated_and_credentials_not_stored() {
        let logs = LogBuffer::new();
        let mut status = json!({"enabled":true,"backendState":"NeedsLogin","authUrl":"https://local.invalid/hidden"});
        logs.tailnet_status(&status);
        logs.tailnet_status(&status);
        status["backendState"] = json!("Running");
        logs.tailnet_status(&status);
        logs.worker_line("Authorization: hidden");
        logs.push("warn", "daemon", "https://local.invalid/hidden");
        let page = logs.page(0, None, 100, true);
        assert_eq!(page["lastId"], 4);
        assert!(!page.to_string().contains("hidden"));
    }

    #[test]
    fn clear_keeps_ids_monotonic() {
        let logs = LogBuffer::new();
        logs.push("info", "daemon", "a");
        logs.push("info", "daemon", "b");
        assert_eq!(logs.query(0, None, 0)["lastId"], 2);
        logs.clear();
        let cleared = logs.query(0, None, 0);
        assert_eq!(cleared["entries"], json!([]));
        assert_eq!(cleared["lastId"], 2);
        logs.push("info", "daemon", "c");
        let next = logs.query(2, None, 0);
        assert_eq!(next["entries"].as_array().unwrap().len(), 1);
        assert_eq!(next["entries"][0]["id"], 3);
        assert_eq!(next["lastId"], 3);
    }
}
