use tokio::{
    process::Command,
    time::{Duration, timeout},
};

#[tokio::test]
async fn invalid_limits_fail_before_listening() {
    for flags in [
        "--buffer-kib 0",
        "--buffer-kib 257",
        "--buffer-kib 8 --buffer-max-kib 7",
        "--buffer-max-kib 257",
        "--buffer-max-kib 0",
        "--buffer-kib -1",
        "--max-connections 0",
        "--max-connections 65536",
        "--buffer-kib 8 --buffer-kib 16",
    ] {
        let run = Command::new(env!("CARGO_BIN_EXE_rill"))
            .kill_on_drop(true)
            .args(["--listen", "127.0.0.1:0"])
            .args(flags.split_whitespace())
            .arg("direct")
            .output();
        let output = timeout(Duration::from_secs(5), run).await.unwrap().unwrap();
        assert_eq!(output.status.code(), Some(2), "{flags}");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("listening on"));
    }
}

#[cfg(feature = "static-direct")]
#[tokio::test]
async fn reaching_limit_pauses_accept_until_a_slot_returns() {
    use std::process::Stdio;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpStream,
    };
    timeout(Duration::from_secs(8), async {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rill"))
            .kill_on_drop(true)
            .args([
                "--listen",
                "127.0.0.1:0",
                "--max-connections",
                "1",
                "--buffer-kib",
                "1",
                "--buffer-max-kib",
                "256",
                "--preset",
                "presets/socks5-direct.json",
            ])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stderr.take().unwrap())
            .read_line(&mut line)
            .await
            .unwrap();
        let address = line.trim().strip_prefix("SOCKS5 listening on ").unwrap();
        let mut first = TcpStream::connect(address).await.unwrap();
        first.write_all(&[5, 1, 0]).await.unwrap();
        assert_eq!(first.read_u16().await.unwrap(), 0x0500);
        let mut second = TcpStream::connect(address).await.unwrap();
        second.write_all(&[5, 1, 0]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), second.readable())
                .await
                .is_err()
        );
        drop(first);
        assert_eq!(second.read_u16().await.unwrap(), 0x0500);
        child.kill().await.unwrap();
    })
    .await
    .unwrap();
}
