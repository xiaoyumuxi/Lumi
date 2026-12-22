//! Downstream crate example: a new driver with its own fields and no UDP.
use rill::{
    Target,
    dispatch::{Driver, handle},
};
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream},
    time::timeout,
};

struct Greeting {
    message: &'static [u8],
}
impl Driver for Greeting {
    type Connection = DuplexStream;
    async fn open(&self, target: &Target) -> io::Result<DuplexStream> {
        assert_eq!(target.address(), "127.0.0.1:80");
        let (stream, mut peer) = tokio::io::duplex(64);
        peer.write_all(self.message).await?;
        Ok(stream)
    }
}

#[tokio::test]
async fn external_extension_uses_shared_dispatch_without_builtin_registration() {
    let proxy = Greeting { message: b"hello" };
    let limit = Duration::from_secs(3);
    timeout(limit, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (cmd, reply) in [(1, 0), (3, 7)] {
            let mut user = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            let run = handle(socket, &proxy, limit);
            let check = async {
                user.write_all(&[5, 1, 0, 5, cmd, 0, 1, 127, 0, 0, 1, 0, 80])
                    .await
                    .unwrap();
                user.shutdown().await.unwrap();
                let mut data = vec![];
                user.read_to_end(&mut data).await.unwrap();
                assert_eq!(&data[..5], &[5, 0, 5, reply, 0]);
                assert_eq!(
                    &data[12..],
                    if cmd == 1 { b"hello".as_slice() } else { &[] }
                );
            };
            tokio::join!(run, check).0.unwrap();
        }
    })
    .await
    .unwrap();
}
