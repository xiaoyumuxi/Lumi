//! Real WG loopback; no external configuration or nodes.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_wireguard::{TcpListener, TcpStream, interface::Options, tcp::BufferBudget};

const BASE: (usize, usize) = (16 * 1024, 4 * 1024);
const FIXED: (usize, usize) = (96 * 1024, 32 * 1024);
const MAX: (usize, usize) = (192 * 1024, 64 * 1024);
const ADDR: &str = "10.12.0.1:8000";

fn loopback() -> (WireGuard, Interface) {
    let mut options = Options::default();
    options.tcp.backlog = 1;
    tests::loopback_with(options)
}

// A separate interface with the same loopback fixture for fixed-size controls
// and deterministic exhaustion, without resetting the production global.
fn fixture(budget: Option<Arc<BufferBudget>>) -> (Interface, Interface) {
    let (driver, peer) = loopback();
    let mut tunnel = Arc::try_unwrap(driver.0).ok().unwrap();
    tunnel.config.peers[0].endpoint = Some(SocketAddr::from(([127, 0, 0, 1], tunnel.server.port)));
    let mut options = Options::default();
    options.tcp.client_budget = budget;
    (options.tcp.recv_buffer_size, options.tcp.send_buffer_size) =
        if options.tcp.client_budget.is_some() {
            MAX
        } else {
            FIXED
        };
    (Interface::new_with(tunnel.config, options).unwrap(), peer)
}

async fn transfer(tx: &mut TcpStream, rx: &mut TcpStream, size: usize) {
    let data: Vec<_> = (0..size)
        .map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8)
        .collect();
    let mut out = vec![0; size];
    tokio::try_join!(tx.write_all(&data), rx.read_exact(&mut out)).unwrap();
    assert!(out == data);
}

#[tokio::test]
async fn wireguard_small_then_bulk() {
    timeout(Duration::from_secs(12), async {
        let (fixed, control) = fixture(None);
        let (driver, peer) = loopback();
        let client = driver.0.interface().await.unwrap();
        let (another, _) = loopback();
        let other = another.0.interface().await.unwrap();
        assert!(Arc::ptr_eq(
            client.options().tcp.client_budget.as_ref().unwrap(),
            other.options().tcp.client_budget.as_ref().unwrap(),
        ));
        for (iface, remote, initial) in [(&fixed, &control, FIXED), (client, &peer, BASE)] {
            let listener = TcpListener::bind(ADDR, remote).await.unwrap();
            let mut stream = TcpStream::connect(ADDR, iface).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            assert_eq!(stream.buffer_capacities().unwrap(), initial);
            transfer(&mut stream, &mut server, 512).await;
            transfer(&mut server, &mut stream, 2048).await;
            let (rx, tx) = stream.buffer_capacities().unwrap();
            eprintln!(
                "512 B request / 2048 B response: RX={rx} TX={tx} total={} B",
                rx + tx
            );
            assert_eq!((rx, tx), initial);
            if initial == FIXED {
                continue;
            }
            transfer(&mut server, &mut stream, 256 * 1024 + 13).await;
            assert_eq!(stream.buffer_capacities().unwrap(), (MAX.0, BASE.1));
            transfer(&mut stream, &mut server, 256 * 1024 + 19).await;
            assert_eq!(stream.buffer_capacities().unwrap(), MAX);
            while stream.buffer_capacities().unwrap().1 != BASE.1 {
                sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(stream.buffer_capacities().unwrap(), (MAX.0, BASE.1));
            // Re-grow after idle, send FIN with data outstanding, then keep reading.
            transfer(&mut stream, &mut server, 64 * 1024 + 1).await;
            assert_eq!(stream.buffer_capacities().unwrap(), MAX);
            stream.shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            transfer(&mut server, &mut stream, 128 * 1024 + 7).await;
            server.shutdown().await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await
    .expect("WG growth/idle/FIN stalled");
}

#[tokio::test]
async fn wireguard_shared_budget_and_cancel() {
    timeout(Duration::from_secs(8), async {
        let extra = MAX.1 - BASE.1;
        let budget = Arc::new(BufferBudget::new(extra));
        let (left, peer) = fixture(Some(budget.clone()));
        let (right, second) = fixture(Some(budget.clone()));
        let a = TcpListener::bind(ADDR, &peer).await.unwrap();
        let b = TcpListener::bind(ADDR, &second).await.unwrap();
        let mut first = TcpStream::connect(ADDR, &left).await.unwrap();
        let (_blocked, _) = a.accept().await.unwrap();
        let mut next = TcpStream::connect(ADDR, &right).await.unwrap();
        let (mut server, _) = b.accept().await.unwrap();
        // Cancel a backpressured upload, leaving sent but unacknowledged data.
        assert!(
            timeout(
                Duration::from_millis(150),
                first.write_all(&vec![5; 512 * 1024])
            )
            .await
            .is_err()
        );
        assert_eq!(first.buffer_capacities().unwrap(), (BASE.0, MAX.1));
        assert_eq!(budget.used(), extra);
        transfer(&mut next, &mut server, 48 * 1024 + 1).await;
        transfer(&mut server, &mut next, 48 * 1024 + 3).await;
        assert_eq!(next.buffer_capacities().unwrap(), BASE);
        let (read, write) = first.into_split();
        drop(write);
        assert_eq!(budget.used(), extra);
        drop(read);
        while budget.used() != 0 {
            sleep(Duration::from_millis(10)).await;
        }
        transfer(&mut next, &mut server, 64 * 1024 + 5).await;
        assert_eq!(next.buffer_capacities().unwrap(), (BASE.0, MAX.1));
        assert_eq!(budget.used(), extra);
        right.close();
        right.closed().await;
        assert_eq!(budget.used(), 0);
    })
    .await
    .expect("WG budget was not released");
}
