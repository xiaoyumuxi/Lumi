//! Optional, local-only JSONL diagnostics. Never block a proxy or the daemon
//! event loop on disk I/O. The two files are private to the data directory.
use serde_json::Value;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{SyncSender, sync_channel},
    },
    thread,
};

const MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug)]
pub struct LogFile {
    tx: Option<SyncSender<Value>>,
    worker: Option<thread::JoinHandle<()>>,
    dropped: AtomicU64,
}

fn rotate(dir: &Path) -> io::Result<File> {
    let path = dir.join("lumi.log");
    if let Ok(meta) = path.symlink_metadata() {
        if !meta.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        fs::rename(&path, dir.join("lumi.previous.log"))?;
    }
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.write(true).create_new(true).open(path)
}

impl LogFile {
    pub fn start(dir: &Path) -> io::Result<Self> {
        let mut file = rotate(dir)?;
        let dir = dir.to_path_buf();
        let (tx, rx) = sync_channel::<Value>(256);
        let worker = thread::Builder::new()
            .name("lumi-log".into())
            .spawn(move || {
                let mut bytes = 0;
                for entry in rx {
                    let mut line = entry.to_string();
                    line.push('\n');
                    if bytes + line.len() > MAX_BYTES {
                        drop(file);
                        let Ok(next) = rotate(&dir) else { break };
                        file = next;
                        bytes = 0;
                    }
                    if file.write_all(line.as_bytes()).is_err() {
                        break;
                    }
                    bytes += line.len();
                }
            })?;
        Ok(Self {
            tx: Some(tx),
            worker: Some(worker),
            dropped: AtomicU64::new(0),
        })
    }

    pub fn write(&self, entry: Value) {
        if let Some(tx) = &self.tx
            && tx.try_send(entry).is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Drop for LogFile {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolls_and_flushes_json_lines_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let file = LogFile::start(dir.path()).unwrap();
        let tx = file.tx.as_ref().unwrap();
        for i in 0..9000 {
            tx.send(serde_json::json!({"id": i, "message": "x".repeat(512)}))
                .unwrap();
        }
        drop(file);
        let mut last = None;
        for name in ["lumi.previous.log", "lumi.log"] {
            let lines = fs::read_to_string(dir.path().join(name)).unwrap();
            assert!(lines.len() <= MAX_BYTES);
            for line in lines.lines() {
                last = serde_json::from_str::<Value>(line).unwrap()["id"].as_u64();
            }
        }
        assert_eq!(last, Some(8999));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
