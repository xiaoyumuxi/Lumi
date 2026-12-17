//! Opt-in Lumi development bridge. One request per socket, no routing changes.
use super::failover::{LastExit, Plan};
use futures_util::{StreamExt, stream::FuturesUnordered};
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
const MAX_BODY: usize = 1024;
const MAX_CLIENTS: usize = 16;
const DEADLINE: Duration = Duration::from_secs(3);
const VERSION: &str = concat!("rill/", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Copy)]
pub(crate) struct Protocol {
    pub name: &'static str,
    pub udp: bool,
}

pub(crate) struct Control {
    ipc: SocketAddr,
    api: SocketAddr,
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
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || " -_.()".contains(c))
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

    pub(crate) async fn run(
        self,
        mixed: SocketAddr,
        active: Arc<AtomicUsize>,
        protocol: Protocol,
    ) -> io::Result<()> {
        if protocol.name == "Other" || !local(mixed) || mixed == self.ipc || mixed == self.api {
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
            node: self.node,
            last: self.last,
            protocol,
            started: Instant::now(),
        }
        .serve(ipc, api)
        .await
    }
}

struct State {
    protocol: Protocol,
    mixed: SocketAddr,
    active: Arc<AtomicUsize>,
    node: String,
    started: Instant,
    last: Option<Arc<LastExit>>,
}

impl State {
    async fn serve(&self, ipc: TcpListener, api: TcpListener) -> io::Result<()> {
        // Owned futures, not spawned tasks: dropping run closes even half-read sockets.
        let mut clients = FuturesUnordered::new();
        loop {
            let (accepted, internal) = tokio::select! {
                biased;
                result = clients.next(), if !clients.is_empty() => {
                    if matches!(result, Some(Ok(Ok(true)))) { return Ok(()); }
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
                clients.push(timeout(DEADLINE, self.handle(stream, internal)));
            }
        }
    }

    async fn handle(&self, mut stream: TcpStream, internal: bool) -> io::Result<bool> {
        let host = stream.local_addr()?.to_string();
        let (status, data, stop) = match request(&mut stream, &host).await {
            Ok(req) => self.route(internal, req),
            Err(status) => (status, json!({"error":status}), false),
        };
        let body = data.to_string();
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await?;
        Ok(stop)
    }

    fn route(&self, internal: bool, req: Request) -> (&'static str, Value, bool) {
        let node = || json!({"name":self.node,"type":self.protocol.name,"udp":self.protocol.udp,"history":[]});
        let group = || json!({"name":"GLOBAL","type":"Selector","now":self.node,"all":[self.node]});
        let body = match (internal, req.method.as_str(), req.path.as_str()) {
            (true, "GET", "/internal/health") => json!({
                "ok":true,"version":VERSION,"pid":std::process::id(),
                "uptimeMs":self.started.elapsed().as_millis(),
                "activeInboundTasks":self.active.load(Ordering::Relaxed),
            }),
            (true, "POST", "/internal/shutdown") => return ("200 OK", json!({"ok":true}), true),
            (false, "GET", "/version") => json!({"version":VERSION}),
            (false, "GET", "/configs") => {
                json!({"mode":"global","mixed-port":self.mixed.port(),"allow-lan":false})
            }
            (false, "GET", "/proxies") => {
                let mut body = json!({"proxies":{"GLOBAL":group(),(self.node.clone()):node()}});
                if let Some(last) = &self.last {
                    body["lastTcpExit"] = json!(last.name());
                }
                body
            }
            (false, "GET", "/proxies/GLOBAL") => group(),
            (false, "GET", p) if p.strip_prefix("/proxies/") == Some(&self.node) => node(),
            _ => {
                return (
                    "501 Not Implemented",
                    json!({"error":"unsupported by Rill"}),
                    false,
                );
            }
        };
        ("200 OK", body, false)
    }
}

struct Request {
    method: String,
    path: String,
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
    let (req, len) = parse_head(head, host)?;
    if used - end > len {
        return Err(BAD);
    }
    // No mutations are implemented. Consume only the declared, bounded payload.
    stream
        .read_exact(&mut buf[..len - (used - end)])
        .await
        .map_err(|_| BAD)?;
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
    if len > MAX_BODY {
        return Err("413 Payload Too Large");
    }
    Ok((
        Request {
            method: method.into(),
            path,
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
    }

    async fn exchange(addr: SocketAddr, raw: &str) -> String {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(raw.as_bytes()).await.unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).await.unwrap();
        assert!(response.contains("\r\nConnection: close\r\n"));
        response
    }

    async fn call(addr: SocketAddr, route: &str, status: u16) -> Value {
        let raw = format!("{route} HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        let response = exchange(addr, &raw).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
        serde_json::from_str(body).unwrap()
    }

    async fn exercise(check: impl AsyncFnOnce(SocketAddr, SocketAddr)) {
        let ipc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let i = ipc.local_addr().unwrap();
        let a = api.local_addr().unwrap();
        let state = State {
            mixed: "127.0.0.1:1080".parse().unwrap(),
            active: Arc::new(AtomicUsize::new(3)),
            node: "节点 A".into(),
            last: None,
            protocol: Protocol {
                name: "VLESS",
                udp: true,
            },
            started: Instant::now(),
        };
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
            call(a, "GET /connections", 501).await;
            call(a, "PUT /proxies/GLOBAL", 501).await;
            call(a, "PATCH /configs", 501).await;
            assert_eq!(call(a, "GET /proxies/GLOBAL", 200).await["now"], "节点 A");
            assert_eq!(call(a, "GET /version", 200).await["version"], VERSION);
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
        })
        .await;
    }
}
