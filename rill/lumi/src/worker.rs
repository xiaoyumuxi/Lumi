use crate::{config::Node, logs::LogBuffer};
use serde_json::Value;
use std::{
    env, io,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{sleep, timeout},
};

// The bundled Lumi and Rill binaries are versioned together.
const VERSION: &str = concat!("rill/", env!("CARGO_PKG_VERSION"));
const MAX_RESPONSE: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

pub struct Worker {
    pub(crate) selected_node: String,
    child: Child,
    pid: u32,
    ipc: SocketAddr,
    api: SocketAddr,
}

impl Worker {
    pub async fn start(
        node: Node,
        mixed: u16,
        api: u16,
        ipc: SocketAddr,
        logs: LogBuffer,
    ) -> Result<Self, String> {
        let (mixed, api) = endpoints(mixed, api, ipc)?;
        let selected_node = node.name.clone();
        let mut command = command(node, mixed, api, ipc)?;
        // Avoid even probing an unrelated listener. Rill's own binds remain authoritative.
        for addr in [mixed, api, ipc] {
            TcpListener::bind(addr)
                .await
                .map_err(|e| format!("Rill cannot bind {addr}: {e}"))?;
        }
        let mut child = command.spawn().map_err(|e| format!("start Rill: {e}"))?;
        // Stream worker stderr into the control-plane log buffer. The task ends
        // on pipe EOF when the child exits, so it never holds the runtime awake.
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let lower = line.to_ascii_lowercase();
                    let level = if lower.contains("error")
                        || lower.contains("failed")
                        || lower.contains("unexpectedly")
                    {
                        "error"
                    } else {
                        "info"
                    };
                    logs.push(level, "rill", &line);
                }
            });
        }
        let Some(pid) = child.id() else {
            terminate(&mut child).await?;
            return Err("missing Rill PID".into());
        };
        let ready = tokio::select! {
            biased;
            status = child.wait() => return Err(match status {
                Ok(status) => format!("Rill exited during startup: {status}"),
                Err(e) => format!("wait for Rill: {e}"),
            }),
            result = timeout(Duration::from_secs(5), handshake(ipc, api, pid)) => {
                result.unwrap_or_else(|_| Err("Rill startup timed out".into()))
            }
        };
        if let Err(error) = ready {
            // Never send shutdown to a server that failed identity verification.
            terminate(&mut child).await?;
            return Err(error);
        }
        Ok(Self {
            selected_node,
            child,
            pid,
            ipc,
            api,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn exited(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }

    /// Real worker health snapshot (including activeInboundTasks).
    pub async fn health(&self) -> Result<Value, String> {
        if self.child.id().is_none() {
            return Err("Rill has exited".into());
        }
        request(self.ipc, "GET /internal/health").await
    }

    pub async fn stop(&mut self) -> Result<(), String> {
        if self.exited() {
            return Ok(());
        }
        let graceful = async {
            self.check_health().await?;
            let reply = request(self.ipc, "POST /internal/shutdown").await?;
            if reply["ok"] != true {
                return Err("Rill refused shutdown".to_owned());
            }
            self.child.wait().await.map_err(|e| e.to_string())?;
            Ok(())
        };
        if matches!(timeout(Duration::from_secs(3), graceful).await, Ok(Ok(()))) {
            return Ok(());
        }
        terminate(&mut self.child).await
    }

    async fn check_health(&self) -> Result<(), String> {
        let health = request(self.ipc, "GET /internal/health").await?;
        verify_health(&health, self.pid)
    }

    pub async fn proxies(&self) -> Result<Value, String> {
        if self.child.id().is_none() {
            return Err("Rill has exited".into());
        }
        self.check_health().await?;
        request(self.api, "GET /proxies").await
    }
}

async fn terminate(child: &mut Child) -> Result<(), String> {
    // Tokio's kill waits for the child; it may also have exited before the signal.
    match child.kill().await {
        Ok(()) => Ok(()),
        Err(_) if matches!(child.try_wait(), Ok(Some(_))) => Ok(()),
        Err(e) => Err(format!("kill/reap Rill: {e}")),
    }
}

fn endpoints(mixed: u16, api: u16, ipc: SocketAddr) -> Result<(SocketAddr, SocketAddr), String> {
    let local = Ipv4Addr::LOCALHOST;
    if ipc.ip() != local
        || [mixed, api, ipc.port()].contains(&0)
        || mixed == api
        || [mixed, api].contains(&ipc.port())
    {
        return Err("Rill requires three distinct nonzero ports on 127.0.0.1".into());
    }
    Ok(((local, mixed).into(), (local, api).into()))
}

fn command(
    node: Node,
    mixed: SocketAddr,
    api: SocketAddr,
    ipc: SocketAddr,
) -> Result<Command, String> {
    if node.args.iter().any(|arg| {
        matches!(
            arg.split('=').next(),
            Some("--listen" | "--inbound" | "--lumi-ipc" | "--lumi-api" | "--preset")
        )
    }) {
        return Err("outbound arguments override Rill listeners".into());
    }
    let bin = match env::var_os("LUMI_RILL_BIN").map(PathBuf::from) {
        Some(path) if path.is_absolute() => path,
        Some(_) => return Err("LUMI_RILL_BIN must be an absolute path".into()),
        None => env::current_exe()
            .map_err(|e| e.to_string())?
            .with_file_name(format!("rill{}", env::consts::EXE_SUFFIX)),
    };
    let mut cmd = Command::new(bin);
    cmd.env_clear();
    #[cfg(windows)]
    if let Some(root) = env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    cmd.envs(node.env)
        .env("RILL_LUMI_NODE", node.name)
        .arg("--listen")
        .arg(mixed.to_string())
        .args(["--inbound", "mixed"])
        .arg("--lumi-ipc")
        .arg(ipc.to_string())
        .arg("--lumi-api")
        .arg(api.to_string())
        .args(node.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    Ok(cmd)
}

async fn handshake(ipc: SocketAddr, api: SocketAddr, pid: u32) -> Result<(), String> {
    let stream = loop {
        match TcpStream::connect(ipc).await {
            Ok(stream) => break stream,
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                sleep(Duration::from_millis(40)).await;
            }
            Err(e) => return Err(format!("connect Rill IPC: {e}")),
        }
    };
    let health = exchange(stream, ipc, "GET /internal/health").await?;
    verify_health(&health, pid)?;
    if request(api, "GET /version").await?["version"] != VERSION {
        return Err("unexpected Rill API version".into());
    }
    Ok(())
}

fn verify_health(health: &Value, pid: u32) -> Result<(), String> {
    if health["ok"] != true || health["pid"] != pid || health["version"] != VERSION {
        return Err("unexpected Rill health, PID or version".into());
    }
    Ok(())
}

async fn request(addr: SocketAddr, route: &str) -> Result<Value, String> {
    timeout(REQUEST_TIMEOUT, async {
        let stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        exchange(stream, addr, route).await
    })
    .await
    .map_err(|_| "Rill request timed out".to_owned())?
}

async fn exchange(mut stream: TcpStream, addr: SocketAddr, route: &str) -> Result<Value, String> {
    let req = format!(
        "{route} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    stream
        .take((MAX_RESPONSE + 1) as u64)
        .read_to_end(&mut bytes)
        .await
        .map_err(|e| e.to_string())?;
    parse_response(&bytes)
}

fn parse_response(bytes: &[u8]) -> Result<Value, String> {
    const BAD: &str = "invalid Rill HTTP response";
    if bytes.len() > MAX_RESPONSE {
        return Err("Rill response too large".into());
    }
    let (head, body) = std::str::from_utf8(bytes)
        .map_err(|_| BAD)?
        .split_once("\r\n\r\n")
        .ok_or(BAD)?;
    let mut lines = head.split("\r\n");
    if head.len() > 8192 || lines.next() != Some("HTTP/1.1 200 OK") {
        return Err(BAD.into());
    }
    let mut length = None;
    for line in lines {
        let (key, value) = line.split_once(':').ok_or(BAD)?;
        if key.trim() != key || key.eq_ignore_ascii_case("transfer-encoding") {
            return Err(BAD.into());
        }
        if key.eq_ignore_ascii_case("content-length") {
            let value = value.trim();
            if length.is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BAD.into());
            }
            length = Some(value.parse::<usize>().map_err(|_| BAD)?);
        }
    }
    if length != Some(body.len()) {
        return Err(BAD.into());
    }
    serde_json::from_str(body).map_err(|_| "invalid Rill JSON".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn local_distinct_ports_only() {
        let ipc = "127.0.0.1:3".parse().unwrap();
        assert!(endpoints(1, 2, ipc).is_ok());
        for (mixed, api) in [(0, 2), (1, 0), (1, 1), (3, 2), (1, 3)] {
            assert!(endpoints(mixed, api, ipc).is_err());
        }
        for addr in ["127.0.0.1:0", "0.0.0.0:3", "127.0.0.2:3", "[::1]:3"] {
            assert!(endpoints(1, 2, addr.parse().unwrap()).is_err());
        }
    }

    #[test]
    fn require_child_identity() {
        let mut health = json!({"ok":true,"pid":42,"version":VERSION});
        verify_health(&health, 42).unwrap();
        assert!(verify_health(&health, 43).is_err());
        health["version"] = json!("rill/other");
        assert!(verify_health(&health, 42).is_err());
    }

    #[tokio::test]
    async fn handshake_checks_both_listeners() {
        async fn reply(listener: &TcpListener, route: &str, body: Value) {
            let (mut socket, _) = listener.accept().await.unwrap();
            let addr = listener.local_addr().unwrap();
            let prefix = format!("GET {route} HTTP/1.1\r\nHost: {addr}\r\n");
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 1024);
                request.push(socket.read_u8().await.unwrap());
            }
            assert!(request.starts_with(prefix.as_bytes()));
            let body = body.to_string();
            let wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(wire.as_bytes()).await.unwrap();
        }

        timeout(Duration::from_secs(3), async {
            let ipc = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
            for version in [VERSION, "rill/other"] {
                let (result, (), ()) = tokio::join!(
                    handshake(ipc.local_addr().unwrap(), api.local_addr().unwrap(), 42),
                    reply(
                        &ipc,
                        "/internal/health",
                        json!({"pid":42,"ok":true,"version":VERSION})
                    ),
                    reply(&api, "/version", json!({"version":version})),
                );
                assert_eq!(result.is_ok(), version == VERSION);
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn bounded_unambiguous_http() {
        let parse = |headers: &str| {
            parse_response(format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\n{{}}").as_bytes())
        };
        assert_eq!(parse("Content-Length: 2").unwrap(), json!({}));
        for headers in [
            "Content-Length: 1",
            "Content-Length: 3",
            "Connection: close",
            "Content-Length: 2\r\ncontent-length: 2",
            "Content-Length: 2\r\nTransfer-Encoding: chunked",
        ] {
            assert!(parse(headers).is_err());
        }
        let body = json!("x".repeat(MAX_RESPONSE)).to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        assert!(parse_response(response.as_bytes()).is_err());
    }
}
