use crate::engine::now;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard},
};

const CAPACITY: usize = 500;
const MAX_MESSAGE_BYTES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
struct LogEntry {
    id: u64,
    ts: u64,
    level: &'static str,
    source: &'static str,
    message: String,
}

#[derive(Debug)]
struct LogInner {
    next_id: u64,
    entries: VecDeque<LogEntry>,
}

/// In-memory ring buffer for control-plane and worker log lines.
#[derive(Clone, Debug)]
pub struct LogBuffer {
    inner: Arc<Mutex<LogInner>>,
}

impl Default for LogBuffer {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_level(level: &str) -> &'static str {
    match level.trim().to_ascii_lowercase().as_str() {
        "error" => "error",
        "warn" | "warning" => "warn",
        _ => "info",
    }
}

fn normalize_source(source: &str) -> &'static str {
    match source.trim().to_ascii_lowercase().as_str() {
        "rill" => "rill",
        "tailscale" => "tailscale",
        _ => "daemon",
    }
}

fn sanitize_message(message: &str) -> String {
    let mut out = String::new();
    for ch in message.chars() {
        if ch == '\n' || ch == '\r' || ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_MESSAGE_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

impl LogBuffer {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(LogInner {
                next_id: 1,
                entries: VecDeque::new(),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, LogInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Append one entry. IDs are monotonic and never reused, even after clear
    /// or ring eviction.
    pub fn push(&self, level: &str, source: &str, message: &str) {
        let ts = now();
        let level = normalize_level(level);
        let source = normalize_source(source);
        let message = sanitize_message(message);
        let mut inner = self.lock();
        let id = inner.next_id;
        inner.next_id = inner.next_id.saturating_add(1);
        inner.entries.push_back(LogEntry {
            id,
            ts,
            level,
            source,
            message,
        });
        while inner.entries.len() > CAPACITY {
            inner.entries.pop_front();
        }
    }

    /// Return entries newer than `after`, optionally filtered by level.
    /// `limit` defaults to 200 and is capped at the buffer capacity.
    pub fn query(&self, after: u64, level: Option<&str>, limit: usize) -> Value {
        let limit = match limit {
            0 => 200,
            n => n.min(CAPACITY),
        };
        let filter = level
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|l| matches!(l.as_str(), "info" | "warn" | "error"));
        let inner = self.lock();
        let last_id = inner
            .entries
            .back()
            .map_or(inner.next_id.saturating_sub(1), |e| e.id);
        let entries: Vec<Value> = inner
            .entries
            .iter()
            .filter(|e| e.id > after)
            .filter(|e| filter.as_deref().is_none_or(|l| e.level == l))
            .take(limit)
            .map(|e| {
                json!({
                    "id": e.id,
                    "ts": e.ts,
                    "level": e.level,
                    "source": e.source,
                    "message": e.message,
                })
            })
            .collect();
        json!({"entries": entries, "lastId": last_id})
    }

    /// Drop buffered entries while keeping the monotonic ID counter.
    pub fn clear(&self) {
        self.lock().entries.clear();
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
        logs.push("debug", "unknown", "fallback");
        let all = logs.query(0, None, 0);
        let entries = all["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["level"], "warn");
        assert_eq!(entries[0]["source"], "rill");
        assert_eq!(entries[0]["message"], "line onelinetwo");
        assert_eq!(entries[1]["level"], "error");
        assert_eq!(entries[1]["source"], "tailscale");
        assert_eq!(entries[2]["level"], "info");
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
        let unknown = logs.query(0, Some("debug"), 10);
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
        for i in 0..510 {
            logs.push("info", "daemon", &format!("m{i}"));
        }
        let page = logs.query(0, None, 10_000);
        let entries = page["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 500);
        assert_eq!(entries[0]["id"], 11);
        assert_eq!(entries[0]["message"], "m10");
        assert_eq!(page["lastId"], 510);
        let limited = logs.query(0, None, 3);
        assert_eq!(limited["entries"].as_array().unwrap().len(), 3);
        assert_eq!(limited["entries"][0]["id"], 11);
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
