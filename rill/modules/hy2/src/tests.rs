use super::*;
use std::{
    io::Read,
    net::{TcpListener, UdpSocket},
    ptr,
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(5);

fn pair() -> (TcpStream, i64) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    host.set_read_timeout(Some(LIMIT)).unwrap();
    let (pipe, _) = listener.accept().unwrap();
    pipe.set_nonblocking(true).unwrap();
    #[cfg(unix)]
    let raw = std::os::fd::IntoRawFd::into_raw_fd(pipe) as i64;
    #[cfg(windows)]
    let raw = std::os::windows::io::IntoRawSocket::into_raw_socket(pipe) as i64;
    (host, raw)
}

#[tokio::test]
async fn handshake_reports_success_and_observes_pipe_close() {
    let (mut host, raw) = pair();
    let mut pipe = tokio::net::TcpStream::from_std(unsafe { take_pipe(raw).unwrap() }).unwrap();
    relay::establish(&mut pipe, async { Ok(()) }).await.unwrap();
    let mut status = [255];
    host.read_exact(&mut status).unwrap();
    assert_eq!(status, [0]);
    drop(host);
    let pending = relay::establish::<()>(&mut pipe, std::future::pending());
    let err = tokio::time::timeout(LIMIT, pending)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
}

#[test]
fn rejected_open_consumes_socket() {
    let descriptor = unsafe { &*rill_module_v3() };
    assert_eq!(descriptor.abi, rill_sdk::ABI);
    assert_eq!(descriptor.kind, rill_sdk::KIND_SESSION);
    assert_eq!(
        unsafe { std::slice::from_raw_parts(descriptor.id_ptr, descriptor.id_len) },
        b"outbound.hy2"
    );
    let api = unsafe { &*(descriptor.api as *const Hy2Api) };
    assert_eq!(api.abi, 3);
    let (mut host, raw) = pair();
    unsafe {
        assert_eq!((api.create)(b"{}".as_ptr(), 2), 0);
        assert_eq!((api.open)(0, raw, ptr::null(), 0, 2), -1);
    }
    assert_eq!(host.read(&mut [0]).unwrap(), 0);
}

#[test]
fn destroy_interrupts_handshake_and_waiters() {
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    sink.set_read_timeout(Some(LIMIT)).unwrap();
    let json = serde_json::json!({
        "server_addr": sink.local_addr().unwrap().to_string(), "server_name": "localhost",
        "buffer_kib": 16, "buffer_max_kib": 64,
        "auth": "test", "ca_pem": "", "tx_bps": 0, "rx_bps": 0,
    })
    .to_string();
    let ctx = unsafe { create(json.as_ptr(), json.len()) };
    assert_ne!(ctx, 0);
    let (mut udp, raw) = pair();
    assert_eq!(unsafe { open(ctx, raw, ptr::null(), 0, 2) }, 0);
    let received = sink.recv_from(&mut [0; 2048]);
    let (mut tcp, raw) = pair();
    let target = b"example.test:443";
    assert_eq!(
        unsafe { open(ctx, raw, target.as_ptr(), target.len(), 1) },
        0
    );
    let (done, joined) = std::sync::mpsc::channel();
    thread::spawn(move || {
        unsafe { destroy(ctx) };
        let _ = done.send(());
    });
    joined.recv_timeout(LIMIT).unwrap();
    received.unwrap();
    for host in [&mut udp, &mut tcp] {
        assert_eq!(host.read(&mut [0]).unwrap(), 0);
    }
}

#[tokio::test]
async fn datagrams_preserve_wire_order_boundaries_and_targets() {
    let mut wire = Vec::new();
    relay::write_frame(&mut wire, "a:1", &[0, 255])
        .await
        .unwrap();
    relay::write_frame(&mut wire, "[::1]:2", &[]).await.unwrap();
    assert_eq!(wire, b"\x00\x03\x00\x02a:1\x00\xff\x00\x07\x00\x00[::1]:2");
    let mut input = wire.as_slice();
    assert_eq!(
        relay::read_frame(&mut input).await.unwrap(),
        ("a:1".into(), vec![0, 255])
    );
    assert_eq!(
        relay::read_frame(&mut input).await.unwrap(),
        ("[::1]:2".into(), vec![])
    );
    assert!(input.is_empty());
    assert!(relay::read_frame(&mut &wire[..8]).await.is_err());
    assert!(
        relay::read_frame(&mut &[0, 1, 0, 0, 255][..])
            .await
            .is_err()
    );
}
