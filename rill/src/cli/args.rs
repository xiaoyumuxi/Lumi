use rill::{
    builtin::{Outbound, Registry},
    model::DEFAULT_TIMEOUT,
};
use std::{net::SocketAddr, time::Duration};
pub const USAGE: &str = "rill [--listen IP:PORT] [--name NAME] [--timeout-ms MS] MODE
  direct (only with static-direct)
  native-direct | native-vless | native-hy2 | native-ss --module-dir DIR (signed; add protocol options below)
  vless --server HOST:PORT [--sni NAME] [--ca PEM_FILE | --insecure] [--plain | --ws-host HOST (--ws-path PATH | --ws-path-env)]
    [--reality-pbk BASE64URL [--reality-sid HEX]] [--flow xtls-rprx-vision]
    WSS requires TLS, TCP only. --ws-path-env reads RILL_WS_PATH.
    REALITY requires --sni and excludes --plain/--ca/WebSocket.
  hy2 | hysteria2 --server HOST:PORT [--sni NAME] [--ca PEM_FILE | --insecure] [--obfs salamander]
    [--up-mbps N] [--down-mbps N]
    --obfs salamander reads its password only from RILL_HY2_OBFS_PASSWORD.
  ss | shadowsocks --server HOST:PORT --cipher aes-256-gcm|aes-128-gcm|chacha20-poly1305
    Password is read only from RILL_SS_PASSWORD. TCP and UDP supported.
  trojan --server HOST:PORT [--sni NAME] [--ca PEM_FILE | --insecure] [--ws-host HOST (--ws-path PATH | --ws-path-env)]
    Password is read only from RILL_TROJAN_PASSWORD. TCP and UDP over TLS; UDP is disabled over WebSocket.
  vmess --server HOST:PORT [--tls [--sni NAME] [--ca PEM_FILE | --insecure]] [--cipher auto|aes-128-gcm|chacha20-poly1305|none]
    [--ws-host HOST (--ws-path PATH | --ws-path-env)]
    UUID is read only from RILL_VMESS_UUID. AEAD only; TCP and UDP (UDP is disabled over WebSocket).
  socks5 | tailscale --server LOOPBACK_IP:PORT
    Loopback SOCKS5 proxy only (no authentication), for local Tailscale/tsnet links. TCP only.
Loopback only (default 127.0.0.1:1080). Timeout: 1..86400000 ms (default 15000).
Set RILL_VLESS_UUID, RILL_HY2_AUTH, RILL_SS_PASSWORD, RILL_TROJAN_PASSWORD or RILL_VMESS_UUID.
Rates are positive integer Mbit/s. --plain requires a loopback server IP and excludes --ca and --sni.
--insecure skips certificate verification only when explicitly given and excludes --ca.";

#[allow(dead_code)]
pub fn parse(
    args: pico_args::Arguments,
) -> Result<(SocketAddr, Outbound, Duration, super::lumi::Protocol), &'static str> {
    parse_with_lan(args, &Registry::builtins(), false)
}

pub fn parse_lan(
    args: pico_args::Arguments,
    allow_lan: bool,
) -> Result<(SocketAddr, Outbound, Duration, super::lumi::Protocol), &'static str> {
    parse_with_lan(args, &Registry::builtins(), allow_lan)
}

#[allow(dead_code)]
pub fn parse_with(
    args: pico_args::Arguments,
    registry: &Registry,
) -> Result<(SocketAddr, Outbound, Duration, super::lumi::Protocol), &'static str> {
    parse_with_lan(args, registry, false)
}

pub fn parse_with_lan(
    mut args: pico_args::Arguments,
    registry: &Registry,
    allow_lan: bool,
) -> Result<(SocketAddr, Outbound, Duration, super::lumi::Protocol), &'static str> {
    let invalid = "invalid arguments";
    // pico-args otherwise accepts the next flag as a missing string value.
    for pair in args.clone().finish().windows(2) {
        if pair[0].to_str().is_some_and(|s| s == "--name")
            && pair[1].to_str().is_some_and(|s| s.starts_with("--"))
        {
            return Err(invalid);
        }
    }
    let listen: SocketAddr = args
        .opt_value_from_str("--listen")
        .map_err(|_| invalid)?
        .unwrap_or(([127, 0, 0, 1], 1080).into());
    if !rill::bind_ip_allowed(listen.ip(), allow_lan) {
        return Err(if allow_lan {
            "listen IP must be loopback or private LAN"
        } else {
            "listen IP must be loopback"
        });
    }
    let name = args.opt_value_from_str("--name").map_err(|_| invalid)?;
    let timeout = args
        .opt_value_from_str("--timeout-ms")
        .map_err(|_| invalid)?
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_TIMEOUT);
    let mode = args.subcommand().map_err(|_| invalid)?.ok_or(invalid)?;
    let protocol = match mode.as_str() {
        "vless" | "native-vless" => super::lumi::Protocol {
            name: "VLESS",
            udp: !args.clone().contains("--ws-host"),
        },
        "hysteria2" | "hy2" | "native-hy2" => super::lumi::Protocol {
            name: "Hysteria2",
            udp: true,
        },
        "ss" | "shadowsocks" | "native-ss" => super::lumi::Protocol {
            name: "Shadowsocks",
            udp: true,
        },
        "wireguard" => super::lumi::Protocol {
            name: "WireGuard",
            udp: true,
        },
        "trojan" => super::lumi::Protocol {
            name: "Trojan",
            udp: !args.clone().contains("--ws-host"),
        },
        "vmess" => super::lumi::Protocol {
            name: "VMess",
            udp: !args.clone().contains("--ws-host"),
        },
        "socks5" | "tailscale" => super::lumi::Protocol {
            name: "Tailscale",
            udp: false,
        },
        "direct" | "native-direct" => super::lumi::Protocol {
            name: "Other",
            udp: true,
        },
        _ => super::lumi::Protocol {
            name: "Other",
            udp: false,
        },
    };
    let driver = registry.build(&mode, name, timeout, args)?;
    Ok((listen, driver, timeout, protocol))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rill::{Target, builtin::Parameters, dispatch::Driver};
    use tokio::{
        io::{self, AsyncReadExt, AsyncWriteExt, DuplexStream},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    struct Synthetic(u8);
    impl Driver for Synthetic {
        type Connection = DuplexStream;
        async fn open(&self, _: &Target) -> io::Result<DuplexStream> {
            let (mut peer, stream) = io::duplex(1);
            peer.write_u8(self.0).await?;
            Ok(stream)
        }
        async fn relay(&self, mut local: TcpStream, mut remote: DuplexStream) -> io::Result<()> {
            local.write_u8(remote.read_u8().await? + 1).await
        }
    }
    fn factory(p: &mut Parameters) -> Result<Outbound, &'static str> {
        assert_eq!(p.name, "synthetic");
        let byte = p
            .args
            .value_from_str("--byte")
            .map_err(|_| "invalid byte")?;
        Ok(Outbound::new(Synthetic(byte)))
    }
    fn args(s: &str) -> pico_args::Arguments {
        pico_args::Arguments::from_vec(s.split_whitespace().map(Into::into).collect())
    }

    #[tokio::test]
    async fn registered_alias_uses_custom_open_and_relay() {
        let mut registry = Registry::builtins();
        assert!(
            registry
                .register("synthetic", &["syn", "hysteria2"], factory)
                .is_err()
        );
        registry.register("synthetic", &["syn"], factory).unwrap();
        assert!(parse_with(args("synthetic --byte 1 --extra"), &registry).is_err());
        assert!(parse_with(args("syn --timeout-ms 0 --byte 1"), &registry).is_err());
        let (_, driver, limit, _) =
            parse_with(args("syn --timeout-ms 3000 --byte 41"), &registry).unwrap();
        assert_eq!(limit, Duration::from_secs(3));
        timeout(limit, async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            let mut peer = TcpStream::connect(target).await.unwrap();
            let (local, _) = listener.accept().await.unwrap();
            let remote = driver.open(&Target::from(target)).await.unwrap();
            driver.relay(local, remote).await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), 42);
        })
        .await
        .unwrap();
    }
}
