//! Bounded worker -> Lumi diagnostic stream. Standalone Rill stays silent.
use crate::tracker::now_ms;
use serde_json::json;
use std::{
    io::{self, Write},
    sync::{
        OnceLock,
        atomic::{AtomicU8, AtomicUsize, Ordering::Relaxed},
        mpsc::{SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

const LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];
struct Event {
    ts: u64,
    level: Level,
    source: &'static str,
    message: String,
}
struct Sink {
    level: AtomicU8,
    sender: SyncSender<Event>,
    dropped: AtomicUsize,
}
static SINK: OnceLock<Sink> = OnceLock::new();

fn write(out: &mut impl Write, event: Event) -> io::Result<()> {
    let record = json!({
        "ts": event.ts, "level": LEVELS[event.level as usize],
        "source": event.source, "message": event.message,
    });
    writeln!(out, "LUMI_LOG {record}")
}

pub fn init() -> io::Result<()> {
    let Ok(level) = std::env::var("RILL_LUMI_LOG_LEVEL") else {
        return Ok(());
    };
    let Some(index) = LEVELS.iter().position(|&s| s == level) else {
        return Ok(());
    };
    let (sender, rx) = sync_channel(512);
    thread::Builder::new()
        .name("rill-log".into())
        .spawn(move || {
            let mut stderr = io::stderr();
            let mut last = Instant::now();
            for event in rx {
                if write(&mut stderr, event).is_err() {
                    break;
                }
                if last.elapsed() >= Duration::from_secs(1) {
                    last = Instant::now();
                    let n = SINK.get().map_or(0, |sink| sink.dropped.swap(0, Relaxed));
                    if n > 0 {
                        let _ = write(
                            &mut stderr,
                            Event {
                                ts: now_ms(),
                                level: Level::Warn,
                                source: "rill",
                                message: format!("日志队列已满，跳过 {n} 条事件"),
                            },
                        );
                    }
                }
            }
        })?;
    let _ = SINK.set(Sink {
        level: AtomicU8::new(index as u8),
        sender,
        dropped: AtomicUsize::new(0),
    });
    Ok(())
}

pub fn set_level(level: &str) -> bool {
    let Some(sink) = SINK.get() else { return false };
    let Some(index) = LEVELS.iter().position(|&s| s == level) else {
        return false;
    };
    sink.level.store(index as u8, Relaxed);
    true
}

pub fn emit(level: Level, source: &'static str, build: impl FnOnce() -> String) {
    let Some(sink) = SINK.get() else { return };
    if level as u8 > sink.level.load(Relaxed) {
        return;
    }
    let message = build();
    // Retain only the bounded prefix, not a long input's backing allocation.
    let message = message[..message.floor_char_boundary(512)].to_owned();
    if sink
        .sender
        .try_send(Event {
            ts: now_ms(),
            level,
            source,
            message,
        })
        .is_err()
    {
        sink.dropped.fetch_add(1, Relaxed);
    }
}

// Only caller-selected metadata, never the payload, raw errors or proxy URLs.
pub fn field(value: &str) -> &str {
    if value.contains(['@', '/', '?', '#', '\\']) || value.chars().any(char::is_control) {
        return "[已隐藏]";
    }
    &value[..value.floor_char_boundary(256)]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fields_cannot_inject_records_or_expose_urls() {
        assert_eq!(field("host.test:123"), "host.test:123");
        for unsafe_value in ["https://example.test", "line\nnext", "name@host", "a?b"] {
            assert_eq!(field(unsafe_value), "[已隐藏]");
        }
        let mut output = Vec::new();
        write(
            &mut output,
            Event {
                ts: 123,
                level: Level::Trace,
                source: "dns",
                message: "a\nb".into(),
            },
        )
        .unwrap();
        let line = String::from_utf8(output).unwrap();
        assert_eq!(line.lines().count(), 1);
        let record: serde_json::Value =
            serde_json::from_str(line.strip_prefix("LUMI_LOG ").unwrap()).unwrap();
        assert_eq!(record["level"], "trace");
        assert_eq!(record["ts"], 123);
    }
}
