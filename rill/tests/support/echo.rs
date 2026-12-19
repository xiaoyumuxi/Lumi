use serde_json::{Value, json};
use std::net::SocketAddr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

pub const UUID: &str = "11111111-1111-1111-1111-111111111111";

// Use the always-available loopback SOCKS5 driver on module-only builds.
pub fn args(addr: SocketAddr) -> Vec<String> {
    if cfg!(feature = "static-vless") {
        vec![
            "vless".into(),
            "--server".into(),
            addr.to_string(),
            "--plain".into(),
        ]
    } else {
        vec!["socks5".into(), "--server".into(), addr.to_string()]
    }
}

pub fn node(name: &str, addr: SocketAddr) -> Value {
    let mut node = json!({"name": name, "args": args(addr)});
    if cfg!(feature = "static-vless") {
        node["env"] = json!([["RILL_VLESS_UUID", UUID]]);
    }
    node
}

pub async fn spawn() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                if !cfg!(feature = "static-vless") {
                    if let Ok(rill::socks::Request::Connect(_)) =
                        rill::socks::handshake(&mut stream).await
                    {
                        rill::socks::reply(&mut stream, 0).await.unwrap();
                        let (mut reader, mut writer) = stream.split();
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    }
                    return;
                }
                let mut head = [0u8; 17];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut addons_len = [0u8; 1];
                if stream.read_exact(&mut addons_len).await.is_err() {
                    return;
                }
                if addons_len[0] > 0 {
                    let mut skip = vec![0u8; addons_len[0] as usize];
                    if stream.read_exact(&mut skip).await.is_err() {
                        return;
                    }
                }
                let mut fixed = [0u8; 4];
                if stream.read_exact(&mut fixed).await.is_err() {
                    return;
                }
                match fixed[3] {
                    1 => {
                        let mut b = [0u8; 4];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                    }
                    2 => {
                        let mut len = [0u8; 1];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut domain = vec![0u8; len[0] as usize];
                        if stream.read_exact(&mut domain).await.is_err() {
                            return;
                        }
                    }
                    3 => {
                        let mut b = [0u8; 16];
                        if stream.read_exact(&mut b).await.is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
                if stream.write_all(&[0, 0]).await.is_err() {
                    return;
                }
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}
