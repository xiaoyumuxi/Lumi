use std::{io::Write, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    time::timeout,
};

fn command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rill"));
    cmd.kill_on_drop(true)
        .args(["--listen", "127.0.0.1:0", "--preset"])
        .env_remove("RILL_HY2_AUTH")
        .env_remove("RILL_VLESS_UUID");
    cmd
}

#[cfg_attr(
    not(all(feature = "static-hy2", feature = "static-vless")),
    ignore = "run via tools/check_native.py with signed fixtures"
)]
#[tokio::test]
async fn packaged_presets_select_real_inbounds() {
    for (file, label) in [
        #[cfg(feature = "static-direct")]
        ("socks5-direct", "SOCKS5"),
        #[cfg(feature = "static-direct")]
        ("http-direct", "HTTP CONNECT"),
        ("socks5-hy2", "SOCKS5"),
        ("http-vless", "HTTP CONNECT"),
    ] {
        let mut cmd = command();
        cmd.arg(format!("presets/{file}.json"));
        if !file.ends_with("-direct") {
            cmd.args(["--server", "127.0.0.1:443"])
                .env("RILL_HY2_AUTH", "synthetic")
                .env("RILL_VLESS_UUID", uuid::Uuid::from_u128(1).to_string());
        }
        if let Some(dir) = std::env::var_os("RILL_TEST_MODULES") {
            cmd.arg("--module-dir").arg(dir);
        }
        let mut child = cmd.stderr(Stdio::piped()).spawn().unwrap();
        let mut line = String::new();
        timeout(
            Duration::from_secs(5),
            BufReader::new(child.stderr.take().unwrap()).read_line(&mut line),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            line.starts_with(&format!("{label} listening on 127.0.0.1:")),
            "{file}: {line}"
        );
        child.kill().await.unwrap();
    }
}

#[tokio::test]
async fn no_unknown_modules_or_ambiguous_configuration() {
    for body in [
        r#"{"name":"test","modules":["inbound.http","outbound.unknown"]}"#,
        r#"{"name":"test","modules":["inbound.unknown","outbound.direct"]}"#,
        r#"{"name":"test","modules":["inbound.http","inbound.http"]}"#,
        r#"{"name":"test","modules":["inbound.http","outbound.direct"],"url":"not-allowed"}"#,
        r#"{"name":"test","modules":["inbound.http","outbound.--help"]}"#,
    ] {
        let mut preset = tempfile::NamedTempFile::new().unwrap();
        preset.write_all(body.as_bytes()).unwrap();
        let out = timeout(
            Duration::from_secs(5),
            command().arg(preset.path()).output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("listening on"));
    }
}
