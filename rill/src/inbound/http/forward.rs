//! One downstream HTTP/1 connection, a fresh routed upstream per request.
use super::MAX_HEADER;
use crate::{dispatch::Driver, socks::Target};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version, header};
use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use hyper::{
    body::Incoming, client::conn::http1 as client, server::conn::http1 as server,
    service::service_fn, upgrade,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{convert::Infallible, io, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::timeout,
};

const IO_BUF_SIZE: usize = 64 * 1024;
const DUPLEX_BUF_SIZE: usize = 32 * 1024;

type Reply = Response<UnsyncBoxBody<Bytes, hyper::Error>>;
type Exchange = (Request<Incoming>, oneshot::Sender<Reply>);

fn empty_body() -> UnsyncBoxBody<Bytes, hyper::Error> {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn error(status: StatusCode) -> Reply {
    let mut response = Response::new(empty_body());
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

fn has_connection_token(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|name| name.trim().eq_ignore_ascii_case(token))
}

fn strip_hop_headers(headers: &mut HeaderMap) -> Result<(), ()> {
    for key in ["connection", "proxy-connection"] {
        let values = headers.get_all(key).iter().cloned().collect::<Vec<_>>();
        for value in values {
            for name in value.to_str().map_err(|_| ())?.split(',').map(str::trim) {
                if !name.is_empty() {
                    headers
                        .remove(header::HeaderName::from_bytes(name.as_bytes()).map_err(|_| ())?);
                }
            }
        }
    }
    for key in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authorization",
        "proxy-authenticate",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(key);
    }
    Ok(())
}

fn origin_uri(method: &Method, uri: &Uri) -> Result<Uri, StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    match uri.path_and_query() {
        None if *method == Method::OPTIONS => Ok(Uri::from_static("*")),
        None => Ok(Uri::from_static("/")),
        Some(pq) if pq.as_str().starts_with('?') => {
            format!("/{}", pq.as_str()).parse().map_err(|_| bad)
        }
        Some(pq) => Uri::builder()
            .path_and_query(pq.clone())
            .build()
            .map_err(|_| bad),
    }
}

fn prepare<B>(req: &mut Request<B>) -> Result<(Target, bool), StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    if req.method() == Method::CONNECT
        || !req
            .uri()
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("http"))
    {
        return Err(bad);
    }
    let mut hosts = req.headers().get_all(header::HOST).iter();
    match hosts.next() {
        None if req.version() == Version::HTTP_11 => return Err(bad),
        Some(h)
            if h.is_empty()
                || h.as_bytes()
                    .iter()
                    .any(|b| b.is_ascii_whitespace() || *b == b',')
                || hosts.next().is_some() =>
        {
            return Err(bad);
        }
        _ => {}
    }
    let authority = req.uri().authority().ok_or(bad)?;
    let addr = authority.as_str();
    if addr.contains(['@', '%']) {
        return Err(bad);
    }
    let target = match authority.port() {
        Some(port) => {
            if !port.as_str().bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad);
            }
            Target::from_address(addr)
        }
        None => {
            if addr != authority.host() {
                return Err(bad);
            }
            Target::from_address(&format!("{addr}:80"))
        }
    }
    .ok_or(bad)?;
    let host = HeaderValue::from_str(addr).map_err(|_| bad)?;
    let origin = origin_uri(req.method(), req.uri())?;
    let wants_upgrade = req.headers().contains_key(header::UPGRADE)
        && has_connection_token(req.headers(), "upgrade");
    let upgrade_values = if wants_upgrade {
        req.headers()
            .get_all(header::UPGRADE)
            .iter()
            .cloned()
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    *req.uri_mut() = origin;
    *req.version_mut() = Version::HTTP_11;
    let headers = req.headers_mut();
    strip_hop_headers(headers).map_err(|_| bad)?;
    headers.insert(header::HOST, host);
    headers.remove(header::EXPECT); // The downstream HTTP codec sends 100 Continue.
    if wants_upgrade {
        for value in upgrade_values {
            headers.append(header::UPGRADE, value);
        }
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    } else {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    Ok((target, wants_upgrade))
}

async fn exchange((mut req, mut tx): Exchange, driver: &impl Driver, deadline: Duration) {
    let (target, wants_upgrade) = match prepare(&mut req) {
        Ok(prepared) => prepared,
        Err(status) => {
            let _ = tx.send(error(status));
            return;
        }
    };
    let client_upgrade = wants_upgrade.then(|| upgrade::on(&mut req));
    // The relay, not the raw connection, handles framing, tracking and cancellation.
    let (http, local) = tokio::io::duplex(DUPLEX_BUF_SIZE);
    let relay = tokio::select! {
        biased;
        _ = tx.closed() => return,
        result = timeout(deadline, driver.open_forward(&target, local)) => match result {
            Ok(Ok(relay)) => relay,
            result => {
                let status = match result {
                    Ok(Err(e)) if e.kind() == io::ErrorKind::PermissionDenied => StatusCode::FORBIDDEN,
                    Ok(Err(e)) if e.kind() != io::ErrorKind::TimedOut => StatusCode::BAD_GATEWAY,
                    _ => StatusCode::GATEWAY_TIMEOUT,
                };
                let _ = tx.send(error(status));
                return;
            }
        }
    };
    let Ok((mut sender, conn)) = client::Builder::new()
        .max_buf_size(IO_BUF_SIZE)
        .handshake(TokioIo::new(http))
        .await
    else {
        let _ = tx.send(error(StatusCode::BAD_GATEWAY));
        return;
    };
    let conn = conn.with_upgrades();
    let (abort_tx, abort_rx) = oneshot::channel::<()>();
    let send = async {
        let response = tokio::select! {
            biased;
            _ = tx.closed() => {
                let _ = abort_tx.send(());
                return None;
            }
            response = sender.send_request(req) => response,
        };
        drop(sender);
        match response {
            Ok(mut res) if res.status() == StatusCode::SWITCHING_PROTOCOLS => {
                if !wants_upgrade {
                    let _ = tx.send(error(StatusCode::BAD_GATEWAY));
                    let _ = abort_tx.send(());
                    return None;
                }
                let upstream_upgrade = upgrade::on(&mut res);
                let protos = res
                    .headers()
                    .get_all(header::UPGRADE)
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>();
                if strip_hop_headers(res.headers_mut()).is_err() {
                    let _ = tx.send(error(StatusCode::BAD_GATEWAY));
                    let _ = abort_tx.send(());
                    return None;
                }
                for proto in protos {
                    res.headers_mut().append(header::UPGRADE, proto);
                }
                res.headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                let _ = tx.send(res.map(|_| empty_body()));
                client_upgrade.map(|client_up| (client_up, upstream_upgrade))
            }
            Ok(mut res) => {
                if strip_hop_headers(res.headers_mut()).is_err() {
                    let _ = tx.send(error(StatusCode::BAD_GATEWAY));
                    let _ = abort_tx.send(());
                } else {
                    let _ = tx.send(res.map(BodyExt::boxed_unsync));
                }
                None
            }
            Err(_) => {
                let _ = tx.send(error(StatusCode::BAD_GATEWAY));
                let _ = abort_tx.send(());
                None
            }
        }
    };
    let drive_conn = async {
        let aborted = async {
            if abort_rx.await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            _ = conn => {},
            _ = aborted => {},
        }
    };
    let run_http = async {
        let (upgrade_pair, ()) = tokio::join!(send, drive_conn);
        if let Some((client_up, upstream_up)) = upgrade_pair
            && let (Ok(client_io), Ok(upstream_io)) = tokio::join!(client_up, upstream_up)
        {
            let mut client_io = TokioIo::new(client_io);
            let mut upstream_io = TokioIo::new(upstream_io);
            let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await;
        }
    };
    // Drain buffered response bytes even if the remote closes first. Conversely,
    // stop the relay when the HTTP message ends, even if the peer stays open.
    tokio::select! {
        _ = run_http => {},
        _ = async { let _ = relay.await; std::future::pending::<()>().await } => unreachable!(),
    }
}

pub(super) async fn serve(
    socket: TcpStream,
    head: Vec<u8>,
    driver: &impl Driver,
    deadline: Duration,
) -> io::Result<()> {
    let (read, write) = socket.into_split();
    let stream = tokio::io::join(std::io::Cursor::new(head).chain(read), write);
    let (tx, mut rx) = mpsc::channel::<Exchange>(1);
    let service = service_fn(move |req| {
        let tx = tx.clone();
        async move {
            let (reply, response) = oneshot::channel();
            let _ = tx.send((req, reply)).await;
            Ok::<_, Infallible>(
                response
                    .await
                    .unwrap_or_else(|_| error(StatusCode::BAD_GATEWAY)),
            )
        }
    });
    let server = server::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(deadline)
        .max_header_size(MAX_HEADER)
        .max_buf_size(MAX_HEADER.max(IO_BUF_SIZE))
        .auto_date_header(false)
        .half_close(true)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    // Both codecs run in the accepted socket's task. No detached per-request
    // workers survive cancellation, and neither payload is collected in memory.
    let (result, ()) = tokio::join!(server, async {
        while let Some(item) = rx.recv().await {
            exchange(item, driver, deadline).await;
        }
    });
    result.map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks::Host;
    use std::net::IpAddr;

    fn req(method: Method, uri: &str, version: Version, headers: &[(&str, &str)]) -> Request<()> {
        let mut builder = Request::builder().method(method).uri(uri).version(version);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        builder.body(()).unwrap()
    }

    #[test]
    fn prepares_absolute_uris_and_rewrites_headers() {
        let mut r = req(
            Method::GET,
            "HTTP://Example.COM:8080/v1/models?a=1&b=%2F",
            Version::HTTP_11,
            &[
                ("Host", "stale.invalid"),
                ("Connection", "keep-alive, X-Hop"),
                ("X-Hop", "drop"),
                ("Proxy-Connection", "keep-alive"),
                ("Proxy-Authorization", "Basic secret"),
                ("Expect", "100-continue"),
                ("X-Keep", "ok"),
            ],
        );
        let (target, upgrade) = prepare(&mut r).unwrap();
        assert!(!upgrade);
        assert_eq!(
            target,
            Target {
                host: Host::Domain("Example.COM".into()),
                port: 8080,
            }
        );
        assert_eq!(r.uri(), "/v1/models?a=1&b=%2F");
        assert_eq!(r.version(), Version::HTTP_11);
        assert_eq!(r.headers().get(header::HOST).unwrap(), "Example.COM:8080");
        assert_eq!(r.headers().get(header::CONNECTION).unwrap(), "close");
        assert_eq!(r.headers().get("x-keep").unwrap(), "ok");
        assert!(r.headers().get("x-hop").is_none());
        assert!(r.headers().get("proxy-connection").is_none());
        assert!(r.headers().get("proxy-authorization").is_none());
        assert!(r.headers().get(header::EXPECT).is_none());
    }

    #[test]
    fn handles_empty_path_query_only_ipv6_and_http10() {
        let mut r = req(Method::GET, "http://example.com", Version::HTTP_10, &[]);
        let (target, _) = prepare(&mut r).unwrap();
        assert_eq!(target.port, 80);
        assert_eq!(r.uri(), "/");
        assert_eq!(r.version(), Version::HTTP_11);
        assert_eq!(r.headers().get(header::HOST).unwrap(), "example.com");

        let mut r = req(
            Method::OPTIONS,
            "http://example.com",
            Version::HTTP_11,
            &[("Host", "example.com")],
        );
        let _ = prepare(&mut r).unwrap();
        assert_eq!(r.uri(), "/");

        let mut r = req(
            Method::GET,
            "http://127.0.0.1:3425?x=1",
            Version::HTTP_11,
            &[("Host", "127.0.0.1:3425")],
        );
        let (target, _) = prepare(&mut r).unwrap();
        assert_eq!(target.port, 3425);
        assert_eq!(r.uri(), "/?x=1");

        let mut r = req(
            Method::GET,
            "http://[::1]/status",
            Version::HTTP_11,
            &[("Host", "[::1]")],
        );
        let (target, _) = prepare(&mut r).unwrap();
        assert_eq!(
            target,
            Target {
                host: Host::Ip("::1".parse::<IpAddr>().unwrap()),
                port: 80,
            }
        );
        assert_eq!(r.headers().get(header::HOST).unwrap(), "[::1]");
    }

    #[test]
    fn preserves_upgrade_only_when_negotiated_in_connection() {
        let mut r = req(
            Method::GET,
            "http://127.0.0.1:3425/ws",
            Version::HTTP_11,
            &[
                ("Host", "127.0.0.1:3425"),
                ("Connection", "keep-alive, Upgrade, X-Drop"),
                ("Upgrade", "websocket"),
                ("X-Drop", "1"),
            ],
        );
        let (_, upgrade) = prepare(&mut r).unwrap();
        assert!(upgrade);
        assert_eq!(r.headers().get(header::UPGRADE).unwrap(), "websocket");
        assert_eq!(r.headers().get(header::CONNECTION).unwrap(), "upgrade");
        assert!(r.headers().get("x-drop").is_none());

        let mut r = req(
            Method::GET,
            "http://127.0.0.1:3425/ws",
            Version::HTTP_11,
            &[("Host", "127.0.0.1:3425"), ("Upgrade", "websocket")],
        );
        let (_, upgrade) = prepare(&mut r).unwrap();
        assert!(!upgrade);
        assert!(r.headers().get(header::UPGRADE).is_none());
        assert_eq!(r.headers().get(header::CONNECTION).unwrap(), "close");
    }

    #[test]
    fn rejects_invalid_proxy_requests() {
        let cases = [
            (
                Method::GET,
                "/",
                Version::HTTP_11,
                vec![("Host", "localhost")],
            ),
            (
                Method::OPTIONS,
                "*",
                Version::HTTP_11,
                vec![("Host", "localhost")],
            ),
            (
                Method::CONNECT,
                "http://localhost:443/",
                Version::HTTP_11,
                vec![("Host", "localhost:443")],
            ),
            (
                Method::GET,
                "https://localhost/",
                Version::HTTP_11,
                vec![("Host", "localhost")],
            ),
            (Method::GET, "http://localhost/", Version::HTTP_11, vec![]),
            (
                Method::GET,
                "http://localhost/",
                Version::HTTP_11,
                vec![("Host", "a"), ("Host", "b")],
            ),
            (
                Method::GET,
                "http://localhost/",
                Version::HTTP_11,
                vec![("Host", "bad host")],
            ),
            (
                Method::GET,
                "http://user@localhost/",
                Version::HTTP_11,
                vec![("Host", "localhost")],
            ),
            (
                Method::GET,
                "http://localhost:0/",
                Version::HTTP_11,
                vec![("Host", "localhost:0")],
            ),
            (
                Method::GET,
                "http://localhost:/",
                Version::HTTP_11,
                vec![("Host", "localhost")],
            ),
            (
                Method::GET,
                "http://[fe80::1%25en0]:80/",
                Version::HTTP_11,
                vec![("Host", "[fe80::1]")],
            ),
        ];
        for (method, uri, version, headers) in cases {
            let mut r = req(method, uri, version, &headers);
            assert_eq!(
                prepare(&mut r),
                Err(StatusCode::BAD_REQUEST),
                "expected 400 for {uri}"
            );
        }
    }
}
