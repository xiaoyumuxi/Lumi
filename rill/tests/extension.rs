//! Downstream crate example: a new protocol with its own fields and no UDP.
use rill::{
    Target,
    dispatch::{Driver, handle},
    model::{Node, Protocol, Route, Server, Tls},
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
impl Protocol for Greeting {
    fn name(&self) -> &'static str {
        "greeting"
    }
    fn validate(&self, _: &Server, _: Option<&Tls>) -> Result<(), &'static str> {
        if self.message.is_empty() {
            Err("missing greeting")
        } else {
            Ok(())
        }
    }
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
    let node = Node {
        name: "sample".into(),
        timeout: Duration::from_secs(3),
        route: Route::Remote {
            server: "127.0.0.1:1234".parse().unwrap(),
            tls: None,
            proxy: Greeting { message: b"hello" },
        },
    };
    node.validate().unwrap();
    assert_eq!(node.protocol(), "greeting");
    let Route::Remote { proxy, .. } = node.route else {
        panic!()
    };
    timeout(node.timeout, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (cmd, reply) in [(1, 0), (3, 7)] {
            let mut user = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            let run = handle(socket, &proxy, node.timeout);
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
