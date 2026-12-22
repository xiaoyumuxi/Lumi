//! Run `cargo test --frozen -p rill --lib wireguard_throughput -- --ignored --nocapture`.
//! For a 1e2240b baseline apply only this file and the test-only hunks in
//! wireguard.rs. Both peers use the same vendored stack in a given run.
use super::*;
use std::collections::VecDeque;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket as Relay,
    time::sleep_until,
};
use tokio_wireguard::{TcpListener, interface::Options as InterfaceOptions};

// Timestamp encrypted datagrams on arrival. A single FIFO preserves order and
// pipelines both directions; sleeping once per packet would throttle the link.
async fn forward(relay: Relay, peer: SocketAddr) {
    let mut client = None;
    let mut buf = [0; 2048];
    let mut queue = VecDeque::new();
    loop {
        let next = queue.front().map(|&(at, _, _)| at);
        tokio::select! {
            biased;
            _ = async { sleep_until(next.unwrap()).await }, if next.is_some() => {
                let (_, data, dest): (_, Vec<u8>, SocketAddr) = queue.pop_front().unwrap();
                assert_eq!(relay.send_to(&data, dest).await.unwrap(), data.len());
            }
            packet = relay.recv_from(&mut buf) => {
                let (len, src) = packet.unwrap();
                assert!(src.ip().is_loopback() && len < buf.len());
                let dest = if src == peer {
                    client.unwrap()
                } else {
                    assert_eq!(*client.get_or_insert(src), src);
                    peer
                };
                assert!(queue.len() < 4096);
                queue.push_back((Instant::now() + Duration::from_millis(130), buf[..len].to_vec(), dest));
            }
        }
    }
}

async fn measure(download: bool, flows: usize, bytes: usize) {
    let mut options = InterfaceOptions::default();
    options.tcp.backlog = flows;
    // Keep the *peer* fixed and out of the way of either client window.
    options.tcp.send_buffer_size = 256 * 1024;
    options.tcp.recv_buffer_size = 256 * 1024;
    let (mut driver, peer) = tests::loopback_with(options);
    let relay = Relay::bind("127.0.0.1:0").await.unwrap();
    let server = &mut Arc::get_mut(&mut driver.0).unwrap().server;
    let endpoint = SocketAddr::from(([127, 0, 0, 1], server.port));
    server.port = relay.local_addr().unwrap().port();
    let run = async {
        let addr = "10.12.0.1:8000".parse::<SocketAddr>().unwrap();
        let listener = TcpListener::bind(addr, &peer).await.unwrap();
        let mut transfers = Vec::new();
        for id in 0..flows {
            let client = driver.open(&Target::from(addr)).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            let (mut tx, mut rx) = if download {
                (server, client)
            } else {
                (client, server)
            };
            let payload: Vec<_> = (0..bytes)
                .map(|i| (i ^ (i >> 8) ^ (i >> 16) ^ id) as u8)
                .collect();
            transfers.push(async move {
                let mut received = Vec::with_capacity(bytes);
                let send = async {
                    tx.write_all(&payload).await.unwrap();
                    tx.shutdown().await.unwrap();
                };
                let ((), count) = tokio::join!(send, rx.read_to_end(&mut received));
                assert_eq!(count.unwrap(), bytes);
                assert!(received == payload, "corrupt stream {id}");
            });
        }
        let tcp = &driver.0.interface().await.unwrap().options().tcp;
        let start = Instant::now();
        futures_util::future::join_all(transfers).await;
        let elapsed = start.elapsed().as_secs_f64();
        eprintln!(
            "rx_limit={} tx_limit={} {} {flows}x{bytes} verified {elapsed:.6}s {:.4} Mbit/s",
            tcp.recv_buffer_size,
            tcp.send_buffer_size,
            if download { "down" } else { "up" },
            (flows * bytes * 8) as f64 / elapsed / 1e6
        );
    };
    tokio::select! {
        _ = forward(relay, endpoint) => unreachable!(),
        result = timeout(Duration::from_secs(30), run) => result.expect("transfer stalled"),
    }
}

#[tokio::test]
#[ignore = "wall-clock throughput over a 260 ms RTT loopback relay"]
async fn wireguard_throughput() {
    for (download, flows, kib) in [
        (true, 1, 1024),
        (false, 1, 384),
        (true, 4, 384),
        (false, 4, 192),
    ] {
        measure(download, flows, kib * 1024).await;
    }
}
