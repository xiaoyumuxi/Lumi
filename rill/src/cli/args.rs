//! The command line is one way to write a [`NodeConfig`]; nothing past this
//! file knows about flags or credential environment variables.
use pico_args::Arguments;
use rill::model::{
    DEFAULT_TIMEOUT, NodeConfig, Reality, Secret, Server, Tls, Transport, VmessCipher,
    validate_common,
};
use std::{net::SocketAddr, path::PathBuf, str::FromStr, time::Duration};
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
    Loopback SOCKS5 proxy only (no authentication), for local Tailscale/tsnet links. UDP requires a compatible local helper.
Loopback only (default 127.0.0.1:1080). Timeout: 1..86400000 ms (default 15000).
Set RILL_VLESS_UUID, RILL_HY2_AUTH, RILL_SS_PASSWORD, RILL_TROJAN_PASSWORD or RILL_VMESS_UUID.
Rates are positive integer Mbit/s. --plain requires a loopback server IP and excludes --ca and --sni.
--insecure skips certificate verification only when explicitly given and excludes --ca.";

const INVALID: &str = "invalid arguments";

pub struct Parsed {
    pub listen: SocketAddr,
    pub timeout: Duration,
    pub node: Option<NodeConfig>,
}

/// `with_node` is false when the nodes arrive through `--lumi-pool-stdin`;
/// describing one here as well is then an error.
pub fn parse(
    mut args: Arguments,
    allow_lan: bool,
    with_node: bool,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Parsed, &'static str> {
    reject_flags_as_values(&args)?;
    let listen: SocketAddr =
        option(&mut args, "--listen")?.unwrap_or(([127, 0, 0, 1], 1080).into());
    if !rill::bind_ip_allowed(listen.ip(), allow_lan) {
        return Err(if allow_lan {
            "listen IP must be loopback or private LAN"
        } else {
            "listen IP must be loopback"
        });
    }
    let name: Option<String> = option(&mut args, "--name")?;
    let timeout = option(&mut args, "--timeout-ms")?
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_TIMEOUT);
    validate_common(name.as_deref().unwrap_or("default"), timeout)?;
    let node = if with_node {
        let mode = args.subcommand().map_err(|_| INVALID)?.ok_or(INVALID)?;
        Some(node(&mode, &mut args, env)?)
    } else {
        None
    };
    if !args.finish().is_empty() {
        return Err(INVALID);
    }
    Ok(Parsed {
        listen,
        timeout,
        node,
    })
}

/// pico-args otherwise accepts the next flag as a missing value.
fn reject_flags_as_values(args: &Arguments) -> Result<(), &'static str> {
    const WITH_VALUE: [&str; 18] = [
        "--name",
        "--module-dir",
        "--server",
        "--sni",
        "--ca",
        "--ws-host",
        "--ws-path",
        "--grpc-service",
        "--grpc-authority",
        "--reality-pbk",
        "--reality-sid",
        "--flow",
        "--obfs",
        "--up-mbps",
        "--down-mbps",
        "--cipher",
        "--listen",
        "--timeout-ms",
    ];
    if args.clone().finish().windows(2).any(|pair| {
        pair[0].to_str().is_some_and(|s| WITH_VALUE.contains(&s))
            && pair[1].as_encoded_bytes().starts_with(b"--")
    }) {
        return Err(INVALID);
    }
    Ok(())
}

fn option<T: FromStr>(args: &mut Arguments, key: &'static str) -> Result<Option<T>, &'static str> {
    match args
        .opt_value_from_str::<_, String>(key)
        .map_err(|_| INVALID)?
    {
        None => Ok(None),
        Some(raw) => raw.parse().map(Some).map_err(|_| INVALID),
    }
}

fn tls(args: &mut Arguments) -> Result<Tls, &'static str> {
    Ok(Tls {
        insecure: args.contains("--insecure"),
        sni: option(args, "--sni")?,
        ca: option(args, "--ca")?,
    })
}

fn transport(
    args: &mut Arguments,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<Transport>, &'static str> {
    let from_env = args.contains("--ws-path-env");
    let host: Option<String> = option(args, "--ws-host")?;
    let path: Option<String> = option(args, "--ws-path")?;
    let service: Option<String> = option(args, "--grpc-service")?;
    let authority: Option<String> = option(args, "--grpc-authority")?;
    let path = match (path, from_env) {
        (None, false) if host.is_none() => None,
        (Some(path), false) => Some(path),
        (None, true) => Some(env("RILL_WS_PATH").ok_or("missing or invalid RILL_WS_PATH")?),
        _ => return Err("provide exactly one of --ws-path or --ws-path-env"),
    };
    match (path, service) {
        (Some(_), Some(_)) => Err("WS conflicts with gRPC"),
        (Some(path), None) => Ok(Some(Transport::Ws {
            host: host.ok_or("WSS requires --ws-host")?,
            path: Secret::new(path),
        })),
        (None, Some(service)) => Ok(Some(Transport::Grpc { service, authority })),
        (None, None) if authority.is_some() => Err("gRPC authority requires --grpc-service"),
        (None, None) => Ok(None),
    }
}

/// `native-*` loads a signed module. So can the plain name, in a build that
/// does not link the driver.
fn module_dir(
    args: &mut Arguments,
    native: bool,
    linked: bool,
) -> Result<Option<PathBuf>, &'static str> {
    if !native && linked {
        return Ok(None);
    }
    match option::<PathBuf>(args, "--module-dir")? {
        Some(dir) if dir.as_os_str().is_empty() => Err(INVALID),
        None if native => Err(INVALID),
        dir => Ok(dir),
    }
}

fn node(
    mode: &str,
    args: &mut Arguments,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<NodeConfig, &'static str> {
    let (protocol, native) = match mode.strip_prefix("native-") {
        Some(name @ ("direct" | "vless" | "hy2" | "ss")) => (name, true),
        Some(_) => return Err("unsupported protocol"),
        None => (mode, false),
    };
    if protocol == "direct" {
        if !native && !cfg!(feature = "static-direct") {
            return Err("unsupported protocol");
        }
        return Ok(NodeConfig::Direct {
            module_dir: module_dir(args, native, true)?,
        });
    }
    let server = |args: &mut Arguments| option::<Server>(args, "--server")?.ok_or(INVALID);
    let uuid = |key: &str| env(key).and_then(|v| v.parse().ok()).map(Secret::new);
    match protocol {
        "vless" => {
            let module_dir = module_dir(args, native, cfg!(feature = "static-vless"))?;
            let tls = if args.contains("--plain") {
                None
            } else {
                Some(tls(args)?)
            };
            let key: Option<String> = option(args, "--reality-pbk")?;
            let short_id: Option<String> = option(args, "--reality-sid")?;
            let reality = match (key, short_id) {
                (Some(key), id) => Some(Reality::parse(&key, id.as_deref().unwrap_or(""))?),
                (None, Some(_)) => return Err("reality-sid requires reality-pbk"),
                (None, None) => None,
            };
            Ok(NodeConfig::Vless {
                server: server(args)?,
                uuid: uuid("RILL_VLESS_UUID").ok_or("missing or invalid RILL_VLESS_UUID")?,
                tls,
                reality,
                flow: option(args, "--flow")?,
                transport: transport(args, env)?,
                module_dir,
            })
        }
        "hy2" | "hysteria2" => Ok(NodeConfig::Hysteria2 {
            module_dir: module_dir(args, native, cfg!(feature = "static-hy2"))?,
            server: server(args)?,
            tls: tls(args)?,
            auth: env("RILL_HY2_AUTH")
                .map(Secret::new)
                .ok_or("missing or invalid RILL_HY2_AUTH")?,
            obfs: match option::<String>(args, "--obfs")?.as_deref() {
                None => None,
                Some("salamander") => Some(
                    env("RILL_HY2_OBFS_PASSWORD")
                        .map(Secret::new)
                        .ok_or("missing or invalid RILL_HY2_OBFS_PASSWORD")?,
                ),
                Some(_) => return Err("unsupported HY2 obfuscation"),
            },
            up_mbps: option(args, "--up-mbps")?,
            down_mbps: option(args, "--down-mbps")?,
        }),
        "ss" | "shadowsocks" => Ok(NodeConfig::Shadowsocks {
            module_dir: module_dir(args, native, cfg!(feature = "static-ss"))?,
            server: server(args)?,
            cipher: option::<String>(args, "--cipher")?
                .ok_or(INVALID)?
                .parse()?,
            password: env("RILL_SS_PASSWORD")
                .map(Secret::new)
                .ok_or("missing or invalid RILL_SS_PASSWORD")?,
        }),
        "trojan" => Ok(NodeConfig::Trojan {
            server: server(args)?,
            tls: tls(args)?,
            password: env("RILL_TROJAN_PASSWORD")
                .map(Secret::new)
                .ok_or("missing or invalid RILL_TROJAN_PASSWORD")?,
            transport: transport(args, env)?,
        }),
        "vmess" => Ok(NodeConfig::Vmess {
            server: server(args)?,
            // Without --tls the TLS options stay behind and are rejected.
            tls: if args.contains("--tls") {
                Some(tls(args)?)
            } else {
                None
            },
            uuid: uuid("RILL_VMESS_UUID").ok_or("missing or invalid RILL_VMESS_UUID")?,
            cipher: match option::<String>(args, "--cipher")? {
                Some(raw) => raw.parse()?,
                None => VmessCipher::Auto,
            },
            transport: transport(args, env)?,
        }),
        "wireguard" => Ok(NodeConfig::Wireguard {
            server: server(args)?,
            options: env("RILL_WG_CONFIG")
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .ok_or("invalid WireGuard configuration")?,
        }),
        "socks5" | "tailscale" => Ok(NodeConfig::Socks5 {
            server: server(args)?,
        }),
        _ => Err("unsupported protocol"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const ID: &str = "11111111-2222-4333-8444-555555555555";

    fn run(line: &str, with_node: bool) -> Result<Parsed, &'static str> {
        let args = Arguments::from_vec(line.split_whitespace().map(Into::into).collect());
        parse(args, false, with_node, &|key| match key {
            "RILL_VLESS_UUID" | "RILL_VMESS_UUID" => Some(ID.into()),
            "RILL_WS_PATH" => Some("/private".into()),
            "RILL_TROJAN_PASSWORD" | "RILL_SS_PASSWORD" | "RILL_HY2_AUTH" => Some("secret".into()),
            _ => None,
        })
    }

    fn config(line: &str) -> Value {
        serde_json::to_value(run(line, true).unwrap().node.unwrap()).unwrap()
    }

    #[test]
    fn arguments_become_the_same_config_as_the_pool_document() {
        assert_eq!(
            config(
                "trojan --server edge.example:443 --sni a.example --ws-host b.example --ws-path-env"
            ),
            json!({"type":"trojan","server":"edge.example:443","password":"secret",
                "tls":{"sni":"a.example"},"transport":{"type":"ws","host":"b.example","path":"/private"}})
        );
        assert_eq!(
            config("vmess --server edge.example:80 --grpc-service gun"),
            json!({"type":"vmess","server":"edge.example:80","uuid":ID,"cipher":"auto",
                "transport":{"type":"grpc","service":"gun"}})
        );
        assert_eq!(
            config("tailscale --server 127.0.0.1:1055"),
            json!({"type":"socks5","server":"127.0.0.1:1055"})
        );
        for (mode, kind) in [
            ("vless", "vless"),
            ("hy2", "hysteria2"),
            ("ss", "shadowsocks"),
        ] {
            let cipher = if mode == "ss" {
                "--cipher aes-256-gcm"
            } else {
                ""
            };
            let config = config(&format!(
                "native-{mode} --module-dir /modules --server 127.0.0.1:443 {cipher}"
            ));
            assert_eq!(
                (&config["type"], &config["moduleDir"]),
                (&json!(kind), &json!("/modules"))
            );
        }
    }

    #[test]
    fn malformed_arguments_are_rejected() {
        for bad in [
            "",
            "unknown",
            "native-trojan --module-dir /modules --server 127.0.0.1:443",
            "native-direct",
            "native-direct --module-dir",
            "native-direct --module-dir --other",
            "native-direct --module-dir /modules extra",
            "native-direct --module-dir /modules --module-dir /modules",
            "trojan --server --sni a.example",
            "trojan --server 127.0.0.1:443 --sni --insecure",
            "trojan --server 127.0.0.1:443 --ws-host a.example",
            "trojan --server 127.0.0.1:443 --grpc-authority a.example",
            "trojan --server 127.0.0.1:443 --ws-host a --ws-path / --grpc-service gun",
            "vmess --server 127.0.0.1:443 --sni a.example",
            "vmess --server 127.0.0.1:443 --insecure",
            "socks5 --server 127.0.0.1:443 --sni a.example",
            "--timeout-ms 0 socks5 --server 127.0.0.1:443",
            "--listen 0.0.0.0:1080 socks5 --server 127.0.0.1:443",
            "wireguard --server 127.0.0.1:443",
        ] {
            assert!(run(bad, true).is_err(), "{bad}");
        }
        assert!(run("--listen 127.0.0.1:0", false).unwrap().node.is_none());
        assert!(run("socks5 --server 127.0.0.1:443", false).is_err());
    }
}
