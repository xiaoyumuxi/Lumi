use std::net::SocketAddr;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

async fn head(stream: &mut BufReader<TcpStream>) -> String {
    let mut out = String::new();
    while !out.ends_with("\r\n\r\n") {
        assert!(
            stream.read_line(&mut out).await.unwrap() > 0,
            "short head: {out}"
        );
    }
    out
}

async fn read_chunked(stream: &mut BufReader<TcpStream>) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut line = String::new();
        assert!(stream.read_line(&mut line).await.unwrap() > 0);
        let size = usize::from_str_radix(line.trim().split(';').next().unwrap(), 16).unwrap();
        if size == 0 {
            let mut trailer = String::new();
            while trailer != "\r\n" {
                trailer.clear();
                assert!(stream.read_line(&mut trailer).await.unwrap() > 0);
            }
            break;
        }
        let start = out.len();
        out.resize(start + size, 0);
        stream.read_exact(&mut out[start..]).await.unwrap();
        let mut crlf = [0; 2];
        stream.read_exact(&mut crlf).await.unwrap();
        assert_eq!(&crlf, b"\r\n");
    }
    out
}

pub async fn round_trip(proxy: SocketAddr) {
    let mut client = BufReader::new(TcpStream::connect(proxy).await.unwrap());
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for (method, origin, payload) in [("GET", first, ""), ("POST", second, "payload")] {
        let addr = origin.local_addr().unwrap();
        let request = format!(
            "{method} http://{addr}/v1/responses?a=%2F&b=2 HTTP/1.1\r\n\
             Host: old.invalid\r\n\
             Connection: keep-alive, X-Local\r\n\
             X-Local: drop\r\n\
             Proxy-Connection: keep-alive\r\n\
             Proxy-Authorization: test\r\n\
             X-End: keep\r\n\
             Content-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut server = BufReader::new(origin.accept().await.unwrap().0);
        let headers = head(&mut server).await;
        assert!(
            headers.starts_with(&format!("{method} /v1/responses?a=%2F&b=2 HTTP/1.1\r\n")),
            "unexpected upstream request: {headers}"
        );
        let headers = headers.to_ascii_lowercase();
        assert!(headers.contains(&format!("\r\nhost: {addr}\r\n")));
        assert!(headers.contains("x-end: keep"));
        assert!(!headers.contains("proxy-") && !headers.contains("x-local"));
        let mut data = vec![0; payload.len()];
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(data, payload.as_bytes());
        server
            .write_all(
                b"HTTP/1.1 200 OK\r\n\
                  Connection: close, X-Private\r\n\
                  X-Private: drop\r\n\
                  Content-Length: 2\r\n\r\nok",
            )
            .await
            .unwrap();
        let response = head(&mut client).await;
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(!response.to_ascii_lowercase().contains("x-private"));
        let mut data = [0; 2];
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"ok");
    }
}

pub async fn streaming_and_chunked(proxy: SocketAddr) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let (got_first_tx, got_first_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let mut server = BufReader::new(origin.accept().await.unwrap().0);
        let headers = head(&mut server).await;
        assert!(
            headers.starts_with("POST /v1/responses HTTP/1.1\r\n"),
            "unexpected head: {headers}"
        );
        let body = if headers
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            read_chunked(&mut server).await
        } else {
            let len: usize = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap();
            let mut buf = vec![0; len];
            server.read_exact(&mut buf).await.unwrap();
            buf
        };
        assert_eq!(body, b"chunk-one+chunk-two");

        // Send SSE headers + first chunk, then wait until client actually receives
        // it before sending the second chunk (proves streaming without buffering).
        server
            .write_all(
                b"HTTP/1.1 200 OK\r\n\
                  Content-Type: text/event-stream\r\n\
                  Transfer-Encoding: chunked\r\n\r\n\
                  d\r\ndata: first\n\n\r\n",
            )
            .await
            .unwrap();
        server.flush().await.unwrap();

        got_first_rx.await.unwrap();
        server
            .write_all(b"e\r\ndata: second\n\n\r\n0\r\n\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();
    });

    let mut client = BufReader::new(TcpStream::connect(proxy).await.unwrap());
    let req = format!(
        "POST http://{addr}/v1/responses HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Transfer-Encoding: chunked\r\n\r\n\
         9\r\nchunk-one\r\n\
         a\r\n+chunk-two\r\n\
         0\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.unwrap();

    let resp_head = head(&mut client).await;
    assert!(resp_head.starts_with("HTTP/1.1 200 "));
    assert!(
        resp_head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
    );

    // Read first chunk before releasing server to send the second chunk.
    let mut size_line = String::new();
    client.read_line(&mut size_line).await.unwrap();
    let n1 = usize::from_str_radix(size_line.trim(), 16).unwrap();
    let mut first_buf = vec![0; n1];
    client.read_exact(&mut first_buf).await.unwrap();
    let mut crlf = [0; 2];
    client.read_exact(&mut crlf).await.unwrap();
    assert_eq!(first_buf, b"data: first\n\n");
    got_first_tx.send(()).unwrap();

    let mut rest = Vec::new();
    loop {
        size_line.clear();
        client.read_line(&mut size_line).await.unwrap();
        let n = usize::from_str_radix(size_line.trim(), 16).unwrap();
        if n == 0 {
            let mut end = String::new();
            client.read_line(&mut end).await.unwrap();
            break;
        }
        let start = rest.len();
        rest.resize(start + n, 0);
        client.read_exact(&mut rest[start..]).await.unwrap();
        client.read_exact(&mut crlf).await.unwrap();
    }
    assert_eq!(rest, b"data: second\n\n");
    server_task.await.unwrap();
}

pub async fn http10_head_expect_and_ipv6(proxy: SocketAddr) {
    // 1. HTTP/1.0 with empty path, no Host header, and close-delimited response body.
    {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = origin.local_addr().unwrap();
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client
            .write_all(format!("GET http://{addr} HTTP/1.0\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut server = BufReader::new(origin.accept().await.unwrap().0);
        let headers = head(&mut server).await;
        assert!(headers.starts_with("GET / HTTP/1.1\r\n"));
        assert!(
            headers
                .to_ascii_lowercase()
                .contains(&format!("\r\nhost: {addr}\r\n"))
        );
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nclose-delimited")
            .await
            .unwrap();
        drop(server);
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.0 200 "));
        assert!(resp.ends_with("\r\n\r\nclose-delimited"));
    }

    // 2. HEAD followed by Expect: 100-continue POST on the same keep-alive connection.
    {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = origin.local_addr().unwrap();
        let mut client = BufReader::new(TcpStream::connect(proxy).await.unwrap());

        client
            .write_all(
                format!("HEAD http://{addr}/meta HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut s1 = BufReader::new(origin.accept().await.unwrap().0);
        let h1 = head(&mut s1).await;
        assert!(h1.starts_with("HEAD /meta HTTP/1.1\r\n"));
        s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n")
            .await
            .unwrap();
        let r1 = head(&mut client).await;
        assert!(r1.starts_with("HTTP/1.1 200 "));
        assert!(r1.to_ascii_lowercase().contains("content-length: 999"));

        client
            .write_all(
                format!(
                    "POST http://{addr}/upload HTTP/1.1\r\n\
                     Host: {addr}\r\n\
                     Expect: 100-continue\r\n\
                     Content-Length: 11\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut s2 = BufReader::new(origin.accept().await.unwrap().0);
        let h2 = head(&mut s2).await;
        assert!(h2.starts_with("POST /upload HTTP/1.1\r\n"));
        assert!(!h2.to_ascii_lowercase().contains("expect:"));

        let interim = head(&mut client).await;
        assert!(interim.starts_with("HTTP/1.1 100 "));
        client.write_all(b"hello-world").await.unwrap();
        let mut body = [0; 11];
        s2.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"hello-world");
        s2.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        let r2 = head(&mut client).await;
        assert!(r2.starts_with("HTTP/1.1 204 "));
    }

    // 3. IPv6 loopback target if available.
    if let Ok(origin) = TcpListener::bind("[::1]:0").await {
        let addr = origin.local_addr().unwrap();
        let mut client = BufReader::new(TcpStream::connect(proxy).await.unwrap());
        client
            .write_all(
                format!(
                    "GET http://{addr}/v6 HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut server = BufReader::new(origin.accept().await.unwrap().0);
        let headers = head(&mut server).await;
        assert!(headers.starts_with("GET /v6 HTTP/1.1\r\n"));
        assert!(
            headers
                .to_ascii_lowercase()
                .contains(&format!("\r\nhost: {addr}\r\n"))
        );
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nv6")
            .await
            .unwrap();
        let resp = head(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 200 "));
        let mut body = [0; 2];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"v6");
    }
}

pub async fn upgrade_tunnel(proxy: SocketAddr) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut server = BufReader::new(origin.accept().await.unwrap().0);
        let headers = head(&mut server).await;
        assert!(headers.starts_with("GET /ws HTTP/1.1\r\n"));
        let lower = headers.to_ascii_lowercase();
        assert!(lower.contains("upgrade: echo"));
        assert!(lower.contains("connection: upgrade"));
        assert!(!lower.contains("proxy-"));
        server
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\n\
                  Connection: Upgrade\r\n\
                  Upgrade: echo\r\n\r\n",
            )
            .await
            .unwrap();
        server.flush().await.unwrap();

        let mut msg = [0; 4];
        server.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"ping");
        server.write_all(b"pong").await.unwrap();
        server.flush().await.unwrap();
    });

    let mut client = BufReader::new(TcpStream::connect(proxy).await.unwrap());
    client
        .write_all(
            format!(
                "GET http://{addr}/ws HTTP/1.1\r\n\
                 Host: {addr}\r\n\
                 Connection: keep-alive, Upgrade\r\n\
                 Upgrade: echo\r\n\
                 Proxy-Authorization: secret\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let resp = head(&mut client).await;
    assert!(resp.starts_with("HTTP/1.1 101 "), "unexpected resp: {resp}");
    client.write_all(b"ping").await.unwrap();
    client.flush().await.unwrap();
    let mut reply = [0; 4];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    server_task.await.unwrap();
}
