//! Opt-in Lumi development bridge. One request per socket, no routing changes.
use super::failover::{LastExit, Plan};
use futures_util::{StreamExt, stream::FuturesUnordered};
use rill::{
    pool::{DEFAULT_DELAY_TIMEOUT_MS, DEFAULT_DELAY_URL, OutboundPool},
    router::{NetProto, RoutingMode, compile_routing_value},
    tracker::Tracker,
};
use serde_json::{Value, json};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const MAX_HEAD: usize = 8192;
const MAX_BODY: usize = 64 * 1024;
const MAX_RULES_BODY: usize = 4 * 1024 * 1024;
const MAX_CLIENTS: usize = 16;
const DEADLINE: Duration = Duration::from_secs(3);
const MAX_PROBE_TIMEOUT_MS: u64 = 120_000;
const VERSION: &str = concat!("rill/", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Copy)]
pub(crate) struct Protocol {
    pub name: &'static str,
    pub udp: bool,
}

pub(crate) struct Control {
    ipc: SocketAddr,
    api: SocketAddr,
    #[allow(dead_code)]
    node: String,
    pub(crate) plan: Option<Plan>,
    last: Option<Arc<LastExit>>,
}

fn local(addr: SocketAddr) -> bool {
    addr.ip() == Ipv4Addr::LOCALHOST && addr.port() != 0
}

pub(super) fn valid_node(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.trim() == name
        && name.chars().any(char::is_alphanumeric)
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '/' | '\\'
                        | '%'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        && !matches!(
            name.to_ascii_lowercase().as_str(),
            "global"
                | "direct"
                | "reject"
                | "reject-drop"
                | "pass"
                | "compatible"
                | "__proto__"
                | "prototype"
                | "constructor"
                | "tostring"
                | "valueof"
                | "hasownproperty"
        )
}

impl Control {
    pub(crate) fn parse(args: &mut pico_args::Arguments) -> Result<Option<Self>, &'static str> {
        let invalid = "expected distinct --lumi-ipc and --lumi-api 127.0.0.1:port";
        let ipc = args
            .opt_value_from_str::<_, SocketAddr>("--lumi-ipc")
            .map_err(|_| invalid)?;
        let api = args
            .opt_value_from_str::<_, SocketAddr>("--lumi-api")
            .map_err(|_| invalid)?;
        let enabled = args.contains("--lumi-failover");
        if enabled && args.contains("--lumi-failover") {
            return Err("duplicate --lumi-failover");
        }
        let (ipc, api) = match (ipc, api) {
            (None, None) if !enabled => return Ok(None),
            (Some(i), Some(a))
                if local(i)
                    && local(a)
                    && i != a
                    && !args.contains("--lumi-ipc")
                    && !args.contains("--lumi-api") =>
            {
                (i, a)
            }
            _ => return Err(invalid),
        };
        let node = std::env::var("RILL_LUMI_NODE")
            .ok()
            .filter(|n| valid_node(n))
            .ok_or("missing or unsafe RILL_LUMI_NODE")?;
        let plan = if enabled {
            let raw = std::env::var("RILL_LUMI_PLAN").map_err(|_| "missing RILL_LUMI_PLAN")?;
            Some(Plan::parse(&raw, &node)?)
        } else {
            None
        };
        let last = plan.as_ref().map(Plan::last);
        Ok(Some(Self {
            ipc,
            api,
            node,
            plan,
            last,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run(
        self,
        mixed: SocketAddr,
        active: Arc<AtomicUsize>,
        protocol: Protocol,
        tracker: Arc<Tracker>,
        pool: Arc<OutboundPool>,
        shards: usize,
        allow_lan: bool,
        fake_ip: bool,
        dns_listen: Option<SocketAddr>,
    ) -> io::Result<()> {
        let mixed_ok = local(mixed)
            || (allow_lan
                && (mixed.ip().is_unspecified() || rill::is_private_lan_ip(mixed.ip())));
        if protocol.name == "Other" || !mixed_ok || mixed == self.ipc || mixed == self.api {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Lumi mixed address",
            ));
        }
        let ipc = TcpListener::bind(self.ipc).await?;
        let api = TcpListener::bind(self.api).await?;
        State {
            mixed,
            active,
            last: self.last,
            started: Instant::now(),
            tracker,
            pool,
            shards,
            allow_lan,
            fake_ip,
            dns_listen,
        }
        .serve(ipc, api)
        .await
    }
}

struct State {
    mixed: SocketAddr,
    active: Arc<AtomicUsize>,
    started: Instant,
    last: Option<Arc<LastExit>>,
    tracker: Arc<Tracker>,
    pool: Arc<OutboundPool>,
    shards: usize,
    allow_lan: bool,
    fake_ip: bool,
    dns_listen: Option<SocketAddr>,
}

fn respond_result(result: Result<Value, &'static str>) -> (&'static str, Value, bool) {
    match result {
        Ok(value) => ("200 OK", value, false),
        Err(error) => ("400 Bad Request", json!({"error": error}), false),
    }
}

fn respond_owned(result: Result<Value, String>) -> (&'static str, Value, bool) {
    match result {
        Ok(value) => ("200 OK", value, false),
        Err(error) => ("400 Bad Request", json!({"error": error}), false),
    }
}

fn json_body(body: &[u8]) -> Result<Value, &'static str> {
    let value: Value = serde_json::from_slice(body).map_err(|_| "invalid JSON")?;
    if !value.is_object() {
        return Err("invalid JSON");
    }
    Ok(value)
}

fn parse_timeout(body: &Value) -> Result<u64, &'static str> {
    match body.get("timeoutMs") {
        None | Some(Value::Null) => Ok(DEFAULT_DELAY_TIMEOUT_MS),
        Some(value) => {
            let ms = value.as_u64().ok_or("invalid timeoutMs")?;
            if !(1..=MAX_PROBE_TIMEOUT_MS).contains(&ms) {
                return Err("invalid timeoutMs");
            }
            Ok(ms)
        }
    }
}

fn parse_url(body: &Value) -> Result<&str, &'static str> {
    match body.get("url") {
        None | Some(Value::Null) => Ok(DEFAULT_DELAY_URL),
        Some(Value::String(url)) => Ok(url.as_str()),
        _ => Err("invalid url"),
    }
}

impl State {
    async fn serve(&self, ipc: TcpListener, api: TcpListener) -> io::Result<()> {
        // Owned futures, not spawned tasks: dropping run closes even half-read sockets.
        let mut clients = FuturesUnordered::new();
        loop {
            let (accepted, internal) = tokio::select! {
                biased;
                result = clients.next(), if !clients.is_empty() => {
                    if matches!(result, Some(Ok(true))) { return Ok(()); }
                    continue;
                }
                result = ipc.accept() => (result, true),
                result = api.accept() => (result, false),
            };
            let (stream, peer) = match accepted {
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                other => other?,
            };
            if local(peer) && clients.len() < MAX_CLIENTS {
                clients.push(self.handle(stream, internal));
            }
        }
    }

    async fn handle(&self, mut stream: TcpStream, internal: bool) -> io::Result<bool> {
        let host = stream.local_addr()?.to_string();
        let req = match timeout(DEADLINE, request(&mut stream, &host)).await {
            Ok(Ok(req)) => req,
            Ok(Err(status)) => {
                let data = json!({"error": status});
                let _ = timeout(DEADLINE, send(&mut stream, status, &data)).await;
                if status == "413 Payload Too Large" {
                    // Drain a bounded prefix so closing does not reset the
                    // connection before the client reads the response.
                    let _ = timeout(Duration::from_millis(100), async {
                        let mut sink = [0u8; 4096];
                        let mut total = 0usize;
                        while total < 128 * 1024 {
                            match stream.read(&mut sink).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => total += n,
                            }
                        }
                    })
                    .await;
                }
                return Ok(false);
            }
            Err(_) => return Ok(false),
        };
        let deadline = request_deadline(internal, &req);
        let exchange = async {
            let (status, data, stop) = self.route(internal, req).await;
            send(&mut stream, status, &data).await?;
            Ok::<bool, io::Error>(stop)
        };
        match timeout(deadline, exchange).await {
            Ok(result) => result,
            Err(_) => Err(io::ErrorKind::TimedOut.into()),
        }
    }

    fn internal_select(&self, body: &[u8]) -> Result<Value, &'static str> {
        let value = json_body(body)?;
        let group = match value.get("group") {
            None | Some(Value::Null) => "GLOBAL",
            Some(Value::String(group)) => group.as_str(),
            _ => return Err("invalid group"),
        };
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .ok_or("invalid name")?;
        let now = self.pool.select(group, name)?;
        Ok(json!({"ok": true, "group": group, "now": now}))
    }

    fn api_select(&self, group: &str, body: &[u8]) -> Result<Value, &'static str> {
        let value = json_body(body)?;
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .ok_or("invalid name")?;
        let now = self.pool.select(group, name)?;
        Ok(json!({"ok": true, "group": group, "now": now}))
    }

    async fn internal_delay(&self, body: &[u8]) -> Result<Value, &'static str> {
        let value = json_body(body)?;
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .ok_or("invalid name")?;
        let url = parse_url(&value)?;
        let timeout_ms = parse_timeout(&value)?;
        self.pool.probe_delay(name, url, timeout_ms).await
    }

    async fn internal_delays(&self, body: &[u8]) -> Result<Value, &'static str> {
        let value = json_body(body)?;
        let names = match value.get("names") {
            None | Some(Value::Null) => None,
            Some(Value::Array(items)) => {
                if items.len() > 256 {
                    return Err("too many names");
                }
                let mut names = Vec::with_capacity(items.len());
                for item in items {
                    names.push(item.as_str().ok_or("invalid names")?.to_string());
                }
                Some(names)
            }
            _ => return Err("invalid names"),
        };
        let url = parse_url(&value)?;
        let timeout_ms = parse_timeout(&value)?;
        Ok(self.pool.probe_delays(names, url, timeout_ms).await)
    }

    fn internal_mode(&self, body: &[u8]) -> Result<Value, &'static str> {
        let value = json_body(body)?;
        let raw = value
            .get("mode")
            .and_then(Value::as_str)
            .ok_or("invalid mode")?;
        let mode = RoutingMode::parse(raw)?;
        self.pool.router().set_mode(mode);
        Ok(json!({"ok": true, "mode": mode.as_str()}))
    }

    fn internal_rules(&self, body: &[u8]) -> Result<Value, String> {
        let value = json_body(body).map_err(str::to_string)?;
        let router = self.pool.router();
        let plan = compile_routing_value(&value, router.mode(), true)?;
        let mode = plan.mode.as_str();
        let count = plan.rules.len();
        router.replace_plan(plan);
        Ok(json!({"ok": true, "mode": mode, "ruleCount": count}))
    }

    fn internal_rules_match(&self, body: &[u8]) -> Result<Value, String> {
        let value = json_body(body).map_err(str::to_string)?;
        let target_text = value
            .get("target")
            .and_then(Value::as_str)
            .ok_or("invalid target")?;
        let target = rill::Target::from_address(target_text).ok_or("invalid target")?;
        let network = match value.get("network") {
            None | Some(Value::Null) => NetProto::Tcp,
            Some(Value::String(text)) => NetProto::parse(text).map_err(str::to_string)?,
            Some(_) => return Err("invalid network".to_string()),
        };
        let plan = self.pool.router().snapshot();
        let decision = plan.evaluate(network, &target);
        let resolved = match &decision.action {
            rill::router::RuleAction::Direct => Some("DIRECT".to_string()),
            rill::router::RuleAction::Reject => None,
            rill::router::RuleAction::Outbound(name) => {
                self.pool.resolve(name).map(|(resolved, _)| resolved)
            }
        };
        Ok(json!({
            "mode": plan.mode.as_str(),
            "matched": decision.rule_index.is_some(),
            "ruleIndex": decision.rule_index,
            "rule": decision.rule_label,
            "action": decision.action.label(),
            "target": target.address(),
            "resolvedOutbound": resolved,
        }))
    }

    fn api_patch_configs(&self, body: &[u8]) -> Result<Value, &'static str> {
        let value = json_body(body)?;
        let raw = value
            .get("mode")
            .and_then(Value::as_str)
            .ok_or("invalid mode")?;
        let mode = RoutingMode::parse(raw)?;
        self.pool.router().set_mode(mode);
        Ok(json!({"ok": true, "mode": mode.as_str()}))
    }

    async fn route(&self, internal: bool, req: Request) -> (&'static str, Value, bool) {
        let method = req.method.as_str();
        let path = req.path.as_str();
        let body = req.body.as_slice();
        let router = self.pool.router();
        let plan = router.snapshot();
        match (internal, method, path) {
            (true, "GET", "/internal/health") => (
                "200 OK",
                json!({
                    "ok": true,
                    "version": VERSION,
                    "pid": std::process::id(),
                    "uptimeMs": self.started.elapsed().as_millis(),
                    "activeInboundTasks": self.active.load(Ordering::Relaxed),
                    "shards": self.shards,
                    "uploadTotal": self.tracker.upload_total(),
                    "downloadTotal": self.tracker.download_total(),
                    "activeConnections": self.tracker.active_count(),
                    "selectedNode": self.pool.active_name(),
                    "poolSize": self.pool.size(),
                    "mode": plan.mode.as_str(),
                    "ruleCount": plan.rules.len(),
                    "allowLan": self.allow_lan,
                    "fakeIp": self.fake_ip,
                    "dnsListen": self.dns_listen.map(|addr| addr.to_string()),
                }),
                false,
            ),
            (true, "GET", "/internal/connections") => {
                ("200 OK", self.tracker.snapshot(), false)
            }
            (true, "DELETE", "/internal/connections") => {
                let closed = self.tracker.close_all();
                ("200 OK", json!({"closed": closed}), false)
            }
            (true, "DELETE", path) if path.starts_with("/internal/connections/") => {
                let raw = &path["/internal/connections/".len()..];
                match raw.parse::<u64>() {
                    Ok(id) => {
                        let closed = self.tracker.close(id);
                        ("200 OK", json!({"closed": closed}), false)
                    }
                    Err(_) => (
                        "400 Bad Request",
                        json!({"error": "invalid connection id"}),
                        false,
                    ),
                }
            }
            (true, "POST", "/internal/shutdown") => {
                return ("200 OK", json!({"ok": true}), true);
            }
            (true, "POST", "/internal/select") => respond_result(self.internal_select(body)),
            (true, "POST", "/internal/delay") => {
                respond_result(self.internal_delay(body).await)
            }
            (true, "POST", "/internal/delays") => {
                respond_result(self.internal_delays(body).await)
            }
            (true, "POST", "/internal/mode") => {
                respond_result(self.internal_mode(body))
            }
            (true, "POST", "/internal/rules") => {
                respond_owned(self.internal_rules(body))
            }
            (true, "POST", "/internal/rules/match") => {
                respond_owned(self.internal_rules_match(body))
            }
            (false, "GET", "/version") => ("200 OK", json!({"version": VERSION}), false),
            (false, "GET", "/configs") => (
                "200 OK",
                json!({
                    "mode": plan.mode.as_str(),
                    "mixed-port": self.mixed.port(),
                    "allow-lan": self.allow_lan,
                }),
                false,
            ),
            (false, "PATCH", "/configs") => {
                respond_result(self.api_patch_configs(body))
            }
            (false, "GET", "/rules") => (
                "200 OK",
                json!({"mode": plan.mode.as_str(), "rules": plan.describe_rules()}),
                false,
            ),
            (false, "GET", "/proxies") => {
                let mut body = json!({"proxies": self.pool.proxies_value()});
                if let Some(last) = &self.last {
                    body["lastTcpExit"] = json!(last.name());
                }
                ("200 OK", body, false)
            }
            (false, "GET", path) if path.starts_with("/proxies/") => {
                let name = &path["/proxies/".len()..];
                match self.pool.proxy_value(name) {
                    Some(value) => ("200 OK", value, false),
                    None => (
                        "404 Not Found",
                        json!({"error": "unknown proxy"}),
                        false,
                    ),
                }
            }
            (false, "PUT", path) if path.starts_with("/proxies/") => {
                let group = &path["/proxies/".len()..];
                respond_result(self.api_select(group, body))
            }
            (false, "GET", "/connections") => ("200 OK", self.tracker.snapshot(), false),
            (false, "DELETE", "/connections") => {
                let closed = self.tracker.close_all();
                ("200 OK", json!({"closed": closed}), false)
            }
            (false, "DELETE", path) if path.starts_with("/connections/") => {
                let raw = &path["/connections/".len()..];
                match raw.parse::<u64>() {
                    Ok(id) => {
                        let closed = self.tracker.close(id);
                        ("200 OK", json!({"closed": closed}), false)
                    }
                    Err(_) => (
                        "400 Bad Request",
                        json!({"error": "invalid connection id"}),
                        false,
                    ),
                }
            }
            _ => (
                "501 Not Implemented",
                json!({"error": "unsupported by Rill"}),
                false,
            ),
        }
    }
}

fn request_deadline(internal: bool, req: &Request) -> Duration {
    if internal
        && req.method == "POST"
        && matches!(req.path.as_str(), "/internal/delay" | "/internal/delays")
    {
        let timeout_ms = serde_json::from_slice::<Value>(&req.body)
            .ok()
            .and_then(|value| value.get("timeoutMs").and_then(Value::as_u64))
            .filter(|ms| (1..=MAX_PROBE_TIMEOUT_MS).contains(ms))
            .unwrap_or(DEFAULT_DELAY_TIMEOUT_MS);
        Duration::from_millis(timeout_ms) + Duration::from_secs(3)
    } else {
        DEADLINE
    }
}

async fn send(stream: &mut TcpStream, status: &str, data: &Value) -> io::Result<()> {
    let body = data.to_string();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

struct Request {
    method: String,
    path: String,
    body: Vec<u8>,
}

const BAD: &str = "400 Bad Request";
const DENIED: &str = "403 Forbidden";

async fn request(stream: &mut TcpStream, host: &str) -> Result<Request, &'static str> {
    let mut buf = [0; MAX_HEAD];
    let mut used: usize = 0;
    let end = loop {
        if used == MAX_HEAD {
            return Err("431 Request Header Fields Too Large");
        }
        let start = used.saturating_sub(3);
        let n = stream.read(&mut buf[used..]).await.map_err(|_| BAD)?;
        if n == 0 {
            return Err(BAD);
        }
        used += n;
        if let Some(i) = buf[start..used].windows(4).position(|w| w == b"\r\n\r\n") {
            break start + i + 4;
        }
    };
    let head = std::str::from_utf8(&buf[..end - 4]).map_err(|_| BAD)?;
    let (mut req, len) = parse_head(head, host)?;
    let extra = used - end;
    if extra > len {
        return Err(BAD);
    }
    let mut body = vec![0u8; len];
    if extra > 0 {
        body[..extra].copy_from_slice(&buf[end..used]);
    }
    if len > extra {
        stream
            .read_exact(&mut body[extra..])
            .await
            .map_err(|_| BAD)?;
    }
    req.body = body;
    Ok(req)
}

fn parse_head(head: &str, host: &str) -> Result<(Request, usize), &'static str> {
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().ok_or(BAD)?.split(' ');
    let method = parts.next().ok_or(BAD)?;
    let target = parts.next().ok_or(BAD)?;
    if method.is_empty()
        || !method.bytes().all(|c| c.is_ascii_uppercase())
        || parts.next() != Some("HTTP/1.1")
        || parts.next().is_some()
    {
        return Err(BAD);
    }
    let path = decode_path(target)?;
    let mut seen_host = false;
    let mut length = None;
    for (i, line) in lines.enumerate() {
        let (key, raw) = line.split_once(':').ok_or(BAD)?;
        if i >= 64
            || key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !raw.bytes().all(|b| (32..=126).contains(&b))
        {
            return Err(BAD);
        }
        let value = raw.trim_matches(' ');
        match key.to_ascii_lowercase().as_str() {
            "host" => {
                if seen_host {
                    return Err(BAD);
                }
                if value != host {
                    return Err(DENIED);
                }
                seen_host = true;
            }
            "origin" | "referer" | "sec-fetch-site" | "access-control-request-method" => {
                return Err(DENIED);
            }
            "transfer-encoding" | "expect" | "upgrade" | "trailer" | "content-encoding" => {
                return Err(BAD);
            }
            "connection"
                if !value.eq_ignore_ascii_case("close")
                    && !value.eq_ignore_ascii_case("keep-alive") =>
            {
                return Err(BAD);
            }
            "content-length" => {
                if length.is_some() || !value.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(BAD);
                }
                length = Some(value.parse::<usize>().map_err(|_| BAD)?);
            }
            _ => {}
        }
    }
    let len = length.unwrap_or(0);
    if !seen_host
        || (len != 0 && (matches!(method, "GET" | "HEAD") || path == "/internal/shutdown"))
    {
        return Err(BAD);
    }
    let limit = if path == "/internal/rules" {
        MAX_RULES_BODY
    } else {
        MAX_BODY
    };
    if len > limit {
        return Err("413 Payload Too Large");
    }
    Ok((
        Request {
            method: method.into(),
            path,
            body: Vec::new(),
        },
        len,
    ))
}

fn decode_path(target: &str) -> Result<String, &'static str> {
    if !target.starts_with('/') || target.starts_with("//") || !target.is_ascii() {
        return Err(BAD);
    }
    // Keep the query delimiter so unsupported delay URLs never match a node.
    let mut query = false;
    let mut decoded = Vec::with_capacity(target.len());
    let mut bytes = target.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'%' => {
                let hi = (bytes.next().ok_or(BAD)? as char).to_digit(16).ok_or(BAD)?;
                let lo = (bytes.next().ok_or(BAD)? as char).to_digit(16).ok_or(BAD)?;
                let c = (hi * 16 + lo) as u8;
                if c.is_ascii_control() || (!query && b"/\\?#".contains(&c)) {
                    return Err(BAD);
                }
                decoded.push(c);
            }
            b'?' => {
                query = true;
                decoded.push(b);
            }
            b'#' | b'\\' => return Err(BAD),
            c if c.is_ascii_graphic() => decoded.push(c),
            _ => return Err(BAD),
        }
    }
    let path = String::from_utf8(decoded).map_err(|_| BAD)?;
    if path.chars().any(char::is_control) || path.split('/').any(|s| matches!(s, "." | "..")) {
        return Err(BAD);
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opt_in_and_safe_names() {
        let mut args = pico_args::Arguments::from_vec(vec!["vless".into()]);
        assert!(Control::parse(&mut args).unwrap().is_none());
        assert_eq!(args.finish(), ["vless"]);
        for addr in [
            "127.0.0.2:80",
            "0.0.0.0:80",
            "[::1]:80",
            "127.0.0.1:0",
            "127.0.0.1:81",
        ] {
            let mut args = pico_args::Arguments::from_vec(vec![
                "--lumi-ipc".into(),
                addr.into(),
                "--lumi-api".into(),
                "127.0.0.1:81".into(),
            ]);
            assert!(Control::parse(&mut args).is_err());
        }
        for name in [
            "",
            " Global",
            "GLOBAL",
            "direct",
            "__proto__",
            "constructor",
            "a/b",
            "a%2fb",
            "a\n",
            "a\u{202e}b",
        ] {
            assert!(!valid_node(name));
        }
        assert!(valid_node("节点 A"));
        for name in [
            "🇯🇵 日本直连01",
            "香港HY2直连01|x0.2",
            "套餐到期：2027-01-22",
            "🇺🇲 美国直连 4",
        ] {
            assert!(valid_node(name), "{name}");
        }
    }

    async fn exchange(addr: SocketAddr, raw: &str) -> String {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(raw.as_bytes()).await.unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).await.unwrap();
        assert!(response.contains("\r\nConnection: close\r\n"));
        response
    }

    async fn call_with(
        addr: SocketAddr,
        route: &str,
        body: Option<&str>,
        status: u16,
    ) -> Value {
        let raw = match body {
            Some(payload) => format!(
                "{route} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            ),
            None => format!("{route} HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
        };
        let response = exchange(addr, &raw).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
        serde_json::from_str(body).unwrap()
    }

    async fn call(addr: SocketAddr, route: &str, status: u16) -> Value {
        call_with(addr, route, None, status).await
    }

    async fn call_json(addr: SocketAddr, route: &str, body: &str, status: u16) -> Value {
        call_with(addr, route, Some(body), status).await
    }

    fn test_pool() -> Arc<OutboundPool> {
        let driver = rill::builtin::Registry::builtins()
            .build(
                "direct",
                None,
                Duration::from_secs(1),
                pico_args::Arguments::from_vec(vec![]),
            )
            .unwrap();
        OutboundPool::new("节点 A".into(), "VLESS", true, Arc::new(driver))
    }

    fn test_state() -> State {
        State {
            mixed: "127.0.0.1:1080".parse().unwrap(),
            active: Arc::new(AtomicUsize::new(3)),
            last: None,
            started: Instant::now(),
            tracker: Tracker::new(1),
            pool: test_pool(),
            shards: 1,
            allow_lan: false,
            fake_ip: true,
            dns_listen: None,
        }
    }

    async fn exercise(check: impl AsyncFnOnce(SocketAddr, SocketAddr)) {
        let ipc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let i = ipc.local_addr().unwrap();
        let a = api.local_addr().unwrap();
        let state = test_state();
        let client = async {
            check(i, a).await;
            let stop = exchange(i, &format!("POST /internal/shutdown HTTP/1.1\r\nHost: {i}\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n")).await;
            assert!(stop.starts_with("HTTP/1.1 200 OK") && stop.ends_with("{\"ok\":true}"));
        };
        timeout(Duration::from_secs(6), async {
            let (result, ()) = tokio::join!(state.serve(ipc, api), client);
            result.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn isolated_ports_and_concurrent_clients() {
        exercise(async |i, a| {
            let mut stalled = TcpStream::connect(i).await.unwrap();
            stalled
                .write_all(b"POST /internal/shutdown HTTP/1.1\r\n")
                .await
                .unwrap();
            let (health, proxies) = tokio::join!(
                call(i, "GET /internal/health", 200),
                call(a, "GET /proxies", 200)
            );
            assert_eq!(health["pid"], std::process::id());
            assert_eq!(health["ok"], true);
            assert_eq!(health["version"], VERSION);
            assert!(health["uptimeMs"].is_u64());
            assert_eq!(health["activeInboundTasks"], 3);
            assert_eq!(health["shards"], 1);
            assert_eq!(health["uploadTotal"], 0);
            assert_eq!(health["downloadTotal"], 0);
            assert_eq!(health["activeConnections"], 0);
            assert_eq!(health["selectedNode"], "节点 A");
            assert_eq!(health["poolSize"], 1);
            assert_eq!(proxies["proxies"].as_object().unwrap().len(), 2);
            assert_eq!(proxies["proxies"]["GLOBAL"]["now"], "节点 A");
            assert_eq!(
                call(a, "GET /proxies/%E8%8A%82%E7%82%B9%20A", 200).await["name"],
                "节点 A"
            );
            assert_eq!(call(a, "GET /configs", 200).await["mixed-port"], 1080);
            call(a, "POST /internal/shutdown", 501).await;
            call(a, "GET /internal/health", 501).await;
            call(i, "GET /version", 501).await;
            assert_eq!(call(a, "GET /connections", 200).await["activeCount"], 0);
            call(a, "PUT /proxies/GLOBAL", 400).await;
            call(a, "PATCH /configs", 400).await;
            assert_eq!(call(a, "GET /proxies/GLOBAL", 200).await["now"], "节点 A");
            assert_eq!(call(a, "GET /version", 200).await["version"], VERSION);
        })
        .await;
    }

    #[tokio::test]
    async fn internal_and_api_control_routes() {
        exercise(async |i, a| {
            let snapshot = call(i, "GET /internal/connections", 200).await;
            assert_eq!(snapshot["activeCount"], 0);
            assert_eq!(snapshot["shards"], 1);
            assert_eq!(snapshot["connections"], json!([]));
            assert_eq!(call(i, "DELETE /internal/connections", 200).await["closed"], 0);
            assert_eq!(
                call(i, "DELETE /internal/connections/999", 200).await["closed"],
                false
            );
            call(i, "DELETE /internal/connections/nope", 400).await;

            let selected = call_json(
                i,
                "POST /internal/select",
                r#"{"group":"GLOBAL","name":"节点 A"}"#,
                200,
            )
            .await;
            assert_eq!(selected["ok"], true);
            assert_eq!(selected["group"], "GLOBAL");
            assert_eq!(selected["now"], "节点 A");
            call_json(
                i,
                "POST /internal/select",
                r#"{"name":"missing"}"#,
                400,
            )
            .await;
            call_json(i, "POST /internal/select", "{}", 400).await;

            // Strict URL policy rejects plaintext and loopback before any dial.
            call_json(
                i,
                "POST /internal/delay",
                r#"{"name":"节点 A","url":"http://example.com/"}"#,
                400,
            )
            .await;
            call_json(
                i,
                "POST /internal/delay",
                r#"{"name":"节点 A","url":"https://127.0.0.1/"}"#,
                400,
            )
            .await;
            call_json(
                i,
                "POST /internal/delay",
                r#"{"name":"missing","url":"https://example.com/"}"#,
                400,
            )
            .await;
            let delays = call_json(
                i,
                "POST /internal/delays",
                r#"{"names":["节点 A"],"url":"http://example.com/"}"#,
                200,
            )
            .await;
            assert_eq!(delays["results"][0]["node"], "节点 A");
            assert_eq!(delays["results"][0]["ok"], false);
            assert!(delays["results"][0]["error"].is_string());

            let api_snapshot = call(a, "GET /connections", 200).await;
            assert_eq!(api_snapshot["activeCount"], 0);
            assert_eq!(call(a, "DELETE /connections", 200).await["closed"], 0);
            assert_eq!(
                call(a, "DELETE /connections/1", 200).await["closed"],
                false
            );
            let switched = call_json(
                a,
                "PUT /proxies/GLOBAL",
                r#"{"name":"节点 A"}"#,
                200,
            )
            .await;
            assert_eq!(switched["now"], "节点 A");
            call_json(a, "PUT /proxies/GLOBAL", r#"{"name":"missing"}"#, 400).await;
            call(a, "GET /proxies/missing", 404).await;
        })
        .await;
    }

    #[tokio::test]
    async fn slow_clients_are_bounded_and_expire() {
        exercise(async |i, _| {
            let mut idle = Vec::new();
            for _ in 0..MAX_CLIENTS {
                idle.push(TcpStream::connect(i).await.unwrap());
            }
            let mut excess = TcpStream::connect(i).await.unwrap();
            let mut byte = [0];
            assert_eq!(
                timeout(Duration::from_secs(1), excess.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            for mut socket in idle {
                assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
            }
            call(i, "GET /internal/health", 200).await;
        })
        .await;
    }

    #[tokio::test]
    async fn invalid_mixed_address_cannot_start_control() {
        let control = Control {
            ipc: "127.0.0.1:8080".parse().unwrap(),
            api: "127.0.0.1:8081".parse().unwrap(),
            node: "test".into(),
            plan: None,
            last: None,
        };
        let err = control
            .run(
                "127.0.0.2:1080".parse().unwrap(),
                Arc::new(AtomicUsize::new(0)),
                Protocol {
                    name: "VLESS",
                    udp: true,
                },
                Tracker::new(1),
                test_pool(),
                1,
                false,
                true,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn reject_unsafe_shutdown_and_bound_headers() {
        exercise(async |i, a| {
            for header in [
                "Origin: null",
                "Referer: https://example.invalid/",
                "Sec-Fetch-Site: cross-site",
                "Host: bad",
                "Host : bad",
                "Transfer-Encoding: chunked",
                "Content-Length: 0\r\nContent-Length: 0",
                "Content-Length: +0",
                "Content-Length: 1",
                "X: a\nBad: b",
                " folded: yes",
            ] {
                let raw =
                    format!("POST /internal/shutdown HTTP/1.1\r\nHost: {i}\r\n{header}\r\n\r\n");
                assert!(
                    exchange(i, &raw).await.starts_with("HTTP/1.1 4"),
                    "{header}"
                );
            }
            for host in [a.to_string(), "localhost".into(), "example.invalid".into()] {
                let raw = format!("POST /internal/shutdown HTTP/1.1\r\nHost: {host}\r\n\r\n");
                assert!(exchange(i, &raw).await.starts_with("HTTP/1.1 403"));
            }
            let prefix = format!("GET /internal/health HTTP/1.1\r\nHost: {i}\r\nX: ");
            let padding = "a".repeat(MAX_HEAD - prefix.len() - 4);
            assert!(
                exchange(i, &format!("{prefix}{padding}\r\n\r\n"))
                    .await
                    .starts_with("HTTP/1.1 200")
            );
            assert!(
                exchange(i, &format!("{prefix}{padding}abcd"))
                    .await
                    .starts_with("HTTP/1.1 431")
            );
            // Oversized JSON bodies are bounded at 64 KiB.
            let big = format!(
                "{{\"name\":\"{}\"}}",
                "a".repeat(MAX_BODY)
            );
            let raw = format!(
                "POST /internal/select HTTP/1.1\r\nHost: {i}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{big}",
                big.len()
            );
            assert!(exchange(i, &raw).await.starts_with("HTTP/1.1 413"));
        })
        .await;
    }
}
