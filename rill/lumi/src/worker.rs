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
const MAX_RESPONSE: usize = 512 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const POOL_STDIN_LIMIT: usize = 2 * 1024 * 1024;

pub struct Worker {
    pub(crate) selected_node: String,
    child: Child,
    pid: u32,
    ipc: SocketAddr,
    api: SocketAddr,
}

impl Worker {
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        node: Node,
        mixed: u16,
        api: u16,
        ipc: SocketAddr,
        logs: LogBuffer,
        pool_json: Option<Value>,
        allow_lan: bool,
        dns_listen: Option<SocketAddr>,
    ) -> Result<Self, String> {
        let (mixed, api) = endpoints(mixed, api, ipc, allow_lan)?;
        if let Some(addr) = dns_listen
            && (addr.ip() != Ipv4Addr::LOCALHOST
                || addr.port() == 0
                || [mixed.port(), api.port(), ipc.port()].contains(&addr.port()))
        {
            return Err("Rill requires a distinct loopback --dns-listen address".into());
        }
        let selected_node = node.name.clone();
        let pool_bytes = match pool_json {
            Some(pool) => {
                let bytes =
                    serde_json::to_vec(&pool).map_err(|_| "invalid pool JSON".to_owned())?;
                if bytes.len() > POOL_STDIN_LIMIT {
                    return Err("Rill pool document too large".into());
                }
                Some(bytes)
            }
            None => None,
        };
        let mut command = command(
            node,
            mixed,
            api,
            ipc,
            pool_bytes.is_some(),
            allow_lan,
            dns_listen,
        )?;
        // Avoid even probing an unrelated listener. Rill's own binds remain authoritative.
        for addr in [mixed, api, ipc] {
            TcpListener::bind(addr)
                .await
                .map_err(|e| format!("Rill cannot bind {addr}: {e}"))?;
        }
        let mut child = command.spawn().map_err(|e| format!("start Rill: {e}"))?;
        // Feed the bounded pool document and close stdin immediately so the
        // child never blocks waiting for EOF on a full pipe.
        if let Some(bytes) = pool_bytes {
            if let Some(mut stdin) = child.stdin.take() {
                tokio::spawn(async move {
                    if stdin.write_all(&bytes).await.is_ok() {
                        let _ = stdin.shutdown().await;
                    }
                });
            } else {
                terminate(&mut child).await?;
                return Err("Rill stdin unavailable".into());
            }
        }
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

    fn alive(&self) -> Result<(), String> {
        if self.child.id().is_none() {
            return Err("Rill has exited".into());
        }
        Ok(())
    }

    /// Real worker health snapshot (including activeInboundTasks).
    pub async fn health(&self) -> Result<Value, String> {
        self.alive()?;
        request(self.ipc, "GET /internal/health").await
    }

    /// Live connection table snapshot from the worker.
    pub async fn connections(&self) -> Result<Value, String> {
        self.alive()?;
        request_with(
            self.ipc,
            "GET",
            "/internal/connections",
            None,
            REQUEST_TIMEOUT,
        )
        .await
    }

    /// Close one tracked connection by id.
    pub async fn close_connection(&self, id: u64) -> Result<Value, String> {
        self.alive()?;
        request_with(
            self.ipc,
            "DELETE",
            &format!("/internal/connections/{id}"),
            None,
            REQUEST_TIMEOUT,
        )
        .await
    }

    /// Close every tracked connection without stopping the worker.
    pub async fn close_all_connections(&self) -> Result<Value, String> {
        self.alive()?;
        request_with(
            self.ipc,
            "DELETE",
            "/internal/connections",
            None,
            REQUEST_TIMEOUT,
        )
        .await
    }

    /// Hot-switch a selector group inside the running worker.
    pub async fn select(&mut self, group: &str, name: &str) -> Result<Value, String> {
        self.alive()?;
        let body = serde_json::json!({"group": group, "name": name});
        let reply = request_with(
            self.ipc,
            "POST",
            "/internal/select",
            Some(&body),
            REQUEST_TIMEOUT,
        )
        .await?;
        if reply["ok"] != true {
            return Err("Rill refused node selection".into());
        }
        if group == "GLOBAL" {
            self.selected_node = name.to_owned();
        }
        Ok(reply)
    }

    /// Zero-restart routing mode switch inside the running worker.
    pub async fn set_mode(&self, mode: &str) -> Result<Value, String> {
        self.alive()?;
        let body = serde_json::json!({"mode": mode});
        let reply = request_with(
            self.ipc,
            "POST",
            "/internal/mode",
            Some(&body),
            REQUEST_TIMEOUT,
        )
        .await?;
        if reply["ok"] != true {
            return Err("Rill refused mode switch".into());
        }
        Ok(reply)
    }

    /// Hot-replace routing rules and referenced rule sets. The worker accepts
    /// up to 4 MiB on this route, so allow a matching bounded body window.
    pub async fn update_rules(&self, routing: Value) -> Result<Value, String> {
        self.alive()?;
        let reply = request_with(
            self.ipc,
            "POST",
            "/internal/rules",
            Some(&routing),
            Duration::from_secs(10),
        )
        .await?;
        if reply["ok"] != true {
            return Err("Rill refused rules update".into());
        }
        Ok(reply)
    }

    /// Evaluate one target against the worker's current compiled routing plan.
    #[allow(dead_code)]
    pub async fn match_rule(&self, target: &str, network: &str) -> Result<Value, String> {
        self.alive()?;
        let body = serde_json::json!({"target": target, "network": network});
        request_with(
            self.ipc,
            "POST",
            "/internal/rules/match",
            Some(&body),
            REQUEST_TIMEOUT,
        )
        .await
    }

    pub fn ipc_if_alive(&self) -> Result<SocketAddr, String> {
        self.alive()?;
        Ok(self.ipc)
    }

    /// Dial one node directly and measure delay without changing GLOBAL.
    #[allow(dead_code)]
    pub async fn probe_delay(
        &self,
        name: &str,
        url: &str,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        probe_delay_ipc(self.ipc_if_alive()?, name, url, timeout_ms).await
    }

    /// Dial many nodes (or every pooled node) concurrently.
    #[allow(dead_code)]
    pub async fn probe_delays(
        &self,
        names: Option<Vec<String>>,
        url: &str,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        probe_delays_ipc(self.ipc_if_alive()?, names, url, timeout_ms).await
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
        self.alive()?;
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

pub async fn probe_delay_ipc(
    ipc: SocketAddr,
    name: &str,
    url: &str,
    timeout_ms: u64,
) -> Result<Value, String> {
    let body = serde_json::json!({"name": name, "url": url, "timeoutMs": timeout_ms});
    request_with(
        ipc,
        "POST",
        "/internal/delay",
        Some(&body),
        Duration::from_millis(timeout_ms.saturating_add(3000)),
    )
    .await
}

pub async fn probe_delays_ipc(
    ipc: SocketAddr,
    names: Option<Vec<String>>,
    url: &str,
    timeout_ms: u64,
) -> Result<Value, String> {
    let mut body = serde_json::json!({"url": url, "timeoutMs": timeout_ms});
    if let Some(names) = names {
        body["names"] = serde_json::json!(names);
    }
    request_with(
        ipc,
        "POST",
        "/internal/delays",
        Some(&body),
        Duration::from_millis(timeout_ms.saturating_mul(2).max(15_000)),
    )
    .await
}

fn endpoints(
    mixed: u16,
    api: u16,
    ipc: SocketAddr,
    allow_lan: bool,
) -> Result<(SocketAddr, SocketAddr), String> {
    let local = Ipv4Addr::LOCALHOST;
    if ipc.ip() != local
        || [mixed, api, ipc.port()].contains(&0)
        || mixed == api
        || [mixed, api].contains(&ipc.port())
    {
        return Err("Rill requires three distinct nonzero ports on 127.0.0.1".into());
    }
    let mixed_ip = if allow_lan {
        Ipv4Addr::UNSPECIFIED
    } else {
        local
    };
    Ok(((mixed_ip, mixed).into(), (local, api).into()))
}

#[allow(clippy::too_many_arguments)]
fn command(
    node: Node,
    mixed: SocketAddr,
    api: SocketAddr,
    ipc: SocketAddr,
    pool_stdin: bool,
    allow_lan: bool,
    dns_listen: Option<SocketAddr>,
) -> Result<Command, String> {
    if node.args.iter().any(|arg| {
        matches!(
            arg.split('=').next(),
            Some(
                "--listen"
                    | "--inbound"
                    | "--lumi-ipc"
                    | "--lumi-api"
                    | "--preset"
                    | "--shards"
                    | "--lumi-pool-stdin"
                    | "--allow-lan"
                    | "--dns-listen"
            )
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
        .args(["--shards", "auto"]);
    if allow_lan {
        cmd.arg("--allow-lan");
    }
    if let Some(addr) = dns_listen {
        cmd.arg("--dns-listen").arg(addr.to_string());
    }
    if pool_stdin {
        cmd.arg("--lumi-pool-stdin").stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.args(node.args)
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
    let (method, path) = route.split_once(' ').ok_or("invalid Rill route")?;
    request_with(addr, method, path, None, REQUEST_TIMEOUT).await
}

async fn request_with(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&Value>,
    deadline: Duration,
) -> Result<Value, String> {
    let payload = match body {
        Some(value) => serde_json::to_vec(value).map_err(|_| "invalid Rill request JSON")?,
        None => Vec::new(),
    };
    timeout(deadline, async {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
            payload.len()
        );
        if body.is_some() {
            head.push_str("Content-Type: application/json\r\n");
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        if !payload.is_empty() {
            stream
                .write_all(&payload)
                .await
                .map_err(|e| e.to_string())?;
        }
        let mut bytes = Vec::new();
        stream
            .take((MAX_RESPONSE + 1) as u64)
            .read_to_end(&mut bytes)
            .await
            .map_err(|e| e.to_string())?;
        parse_response(&bytes)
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
    if head.len() > 8192 {
        return Err(BAD.into());
    }
    let mut lines = head.split("\r\n");
    let status = lines.next().ok_or(BAD)?;
    let code = status
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.split(' ').next())
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| (100..=599).contains(value))
        .ok_or(BAD)?;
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
    let value: Value = serde_json::from_str(body).map_err(|_| "invalid Rill JSON")?;
    if code == 200 {
        return Ok(value);
    }
    let message = value
        .get("error")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("Rill HTTP {code}"));
    Err(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn local_distinct_ports_only() {
        let ipc = "127.0.0.1:3".parse().unwrap();
        assert_eq!(
            endpoints(1, 2, ipc, false).unwrap(),
            (
                "127.0.0.1:1".parse().unwrap(),
                "127.0.0.1:2".parse().unwrap()
            )
        );
        assert_eq!(
            endpoints(1, 2, ipc, true).unwrap(),
            ("0.0.0.0:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap())
        );
        for allow_lan in [false, true] {
            for (mixed, api) in [(0, 2), (1, 0), (1, 1), (3, 2), (1, 3)] {
                assert!(endpoints(mixed, api, ipc, allow_lan).is_err());
            }
            for addr in ["127.0.0.1:0", "0.0.0.0:3", "127.0.0.2:3", "[::1]:3"] {
                assert!(endpoints(1, 2, addr.parse().unwrap(), allow_lan).is_err());
            }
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
    fn reject_arguments_that_override_worker_flags() {
        for arg in [
            "--shards",
            "--shards=auto",
            "--lumi-pool-stdin",
            "--allow-lan",
            "--dns-listen",
            "--dns-listen=127.0.0.1:53",
        ] {
            let node = Node {
                name: "A".into(),
                args: vec!["vless".into(), arg.into()],
                env: vec![],
            };
            assert!(
                command(
                    node,
                    "127.0.0.1:1".parse().unwrap(),
                    "127.0.0.1:2".parse().unwrap(),
                    "127.0.0.1:3".parse().unwrap(),
                    false,
                    false,
                    None,
                )
                .is_err(),
                "{arg}"
            );
        }
    }

    #[test]
    fn http_errors_pass_through_body_message() {
        let response = |status: &str, error: &str| {
            let body = format!("{{\"error\":\"{error}\"}}");
            format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        assert_eq!(
            parse_response(response("400 Bad Request", "unknown node").as_bytes()).unwrap_err(),
            "unknown node"
        );
        assert_eq!(
            parse_response(response("501 Not Implemented", "unsupported by Rill").as_bytes())
                .unwrap_err(),
            "unsupported by Rill"
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap_err(),
            "Rill HTTP 500"
        );
        assert!(parse_response(b"HTTP/1.1 abc Bad\r\nContent-Length: 2\r\n\r\n{}").is_err());
    }

    #[tokio::test]
    async fn request_with_sends_method_body_and_reads_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            let mut buf = [0u8; 512];
            loop {
                let n = socket.read(&mut buf).await.unwrap();
                data.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&data);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if body.len() >= length {
                        break;
                    }
                }
            }
            let text = String::from_utf8(data).unwrap();
            assert!(text.starts_with("POST /internal/select HTTP/1.1\r\n"));
            assert!(text.contains("Content-Type: application/json"));
            assert!(text.ends_with(r#"{"group":"GLOBAL","name":"B"}"#));
            let body = r#"{"ok":true,"group":"GLOBAL","now":"B"}"#;
            let wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(wire.as_bytes()).await.unwrap();
        });
        let body = json!({"group": "GLOBAL", "name": "B"});
        let reply = request_with(
            addr,
            "POST",
            "/internal/select",
            Some(&body),
            REQUEST_TIMEOUT,
        )
        .await
        .unwrap();
        assert_eq!(reply["now"], "B");
        server.await.unwrap();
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
