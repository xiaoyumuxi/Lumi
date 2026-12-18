use rill::{Host, Target, dispatch::Driver};
use std::{
    io::{self, ErrorKind},
    net::Ipv4Addr,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

pub(super) struct Socks(pub(super) u16);

impl Driver for Socks {
    type Connection = TcpStream;

    // Attempt bounds the entire connect + negotiation with one deadline.
    async fn open(&self, target: &Target) -> io::Result<TcpStream> {
        if target.port == 0
            || matches!(&target.host, Host::Domain(name) if !(1..=255).contains(&name.len()))
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.0)).await?;
        stream.write_all(&[5, 1, 0]).await?;
        let mut method = [0; 2];
        stream.read_exact(&mut method).await?;
        match method {
            [5, 0] => (),
            [5, _] => return Err(ErrorKind::PermissionDenied.into()),
            _ => return Err(ErrorKind::InvalidData.into()),
        }
        stream.write_all(&target.packet([5, 1, 0], &[])).await?;
        let mut header = [0; 4];
        stream.read_exact(&mut header).await?;
        let [5, status, 0, atyp] = header else {
            return Err(ErrorKind::InvalidData.into());
        };
        if status != 0 {
            return Err(match status {
                1 => ErrorKind::Other,
                2 => ErrorKind::PermissionDenied,
                3 => ErrorKind::NetworkUnreachable,
                4 => ErrorKind::HostUnreachable,
                5 => ErrorKind::ConnectionRefused,
                6 => ErrorKind::TimedOut,
                7 | 8 => ErrorKind::Unsupported,
                _ => ErrorKind::InvalidData,
            }
            .into());
        }
        // Consume exactly BND.ADDR and BND.PORT, leaving any early payload intact.
        let len = match atyp {
            1 => 4,
            4 => 16,
            3 => match stream.read_u8().await? {
                0 => return Err(ErrorKind::InvalidData.into()),
                n => n as usize,
            },
            _ => return Err(ErrorKind::InvalidData.into()),
        };
        let mut bound = [0; 257];
        stream.read_exact(&mut bound[..len + 2]).await?;
        if atyp == 3
            && !bound[..len]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(b))
        {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Attempt, Fallbacks, Plan, tests::Probe};
    use super::*;
    use rill::builtin::Outbound;
    use serde_json::json;
    use std::sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::{
        net::TcpListener,
        time::{Duration, timeout},
    };

    #[test]
    fn exit_only_requires_valid_rules() {
        let mut raw = json!({
            "autoSwitch":false,"directFallback":false,"backup":null,"direct":null
        });
        assert!(Plan::parse(&raw.to_string(), "A").is_err());
        for invalid in [
            json!(null),
            json!({}),
            json!({"port":0,"rules":["example.com"]}),
        ] {
            raw["exitRoute"] = invalid;
            assert!(Plan::parse(&raw.to_string(), "A").is_err());
        }
    }

    fn node_plan() -> serde_json::Value {
        json!({
            "autoSwitch":false,"directFallback":false,"backup":null,"direct":null,
            "exitRoute":[
                {"node":"B","rules":["example.org"]},
                {"port":1055,"rules":["example.org"]},
                {"node":"B","rules":["example.net"]}
            ],
            "routeNodes":[{"name":"B","args":["vless","--server","127.0.0.1:1234","--plain"],
                "env":[["RILL_VLESS_UUID","11111111-2222-4333-8444-555555555555"]]}]
        })
    }

    #[test]
    fn route_nodes_must_match_exactly() {
        let mut plan = node_plan();
        let node = plan["routeNodes"][0].clone();
        assert!(Plan::parse(&plan.to_string(), "B").is_ok());
        let mut with_backup = plan.clone();
        with_backup["autoSwitch"] = json!(true);
        with_backup["backup"] = node.clone();
        assert!(Plan::parse(&with_backup.to_string(), "B").is_err());
        assert!(Plan::parse(&with_backup.to_string(), "A").is_ok());
        plan.as_object_mut().unwrap().remove("routeNodes");
        assert!(Plan::parse(&plan.to_string(), "A").is_err());
        for nodes in [
            json!([]),
            json!([node, node]),
            json!([node,{"name":"C","args":["hy2"],"env":[]}]),
            json!([{"name":"b","args":["hy2"],"env":[]}]),
            json!([{"name":"B","args":["direct"],"env":[]}]),
            json!([{"name":"B","args":["native-direct"],"env":[]}]),
            json!([{"name":"B","args":["hy2"],"env":[],"extra":true}]),
        ] {
            plan["routeNodes"] = nodes;
            assert!(Plan::parse(&plan.to_string(), "A").is_err());
        }
    }

    #[cfg(feature = "static-vless")]
    #[tokio::test]
    async fn node_reuse_exclusive_failure_and_telemetry() {
        let build = |raw: serde_json::Value| {
            Plan::parse(&raw.to_string(), "A")
                .unwrap()
                .build(Duration::from_secs(1))
        };
        let mut invalid = node_plan();
        invalid["routeNodes"][0]["env"] = json!([]);
        assert!(build(invalid).is_err());
        let mut f = build(node_plan()).unwrap();
        assert!(f.drivers.is_empty());
        assert!(Arc::ptr_eq(&f.routes[0].1.driver, &f.routes[2].1.driver));
        let other = Arc::new(AtomicUsize::new(0));
        let primary = Arc::new(Outbound::new(Probe {
            failure: None,
            opens: other.clone(),
        }));
        f.routes[1].1.driver = primary.clone();
        f.routes[0].1.driver = Arc::new(Outbound::new(Probe {
            failure: Some(ErrorKind::ConnectionRefused),
            opens: Arc::default(),
        }));
        let attempt = || Attempt {
            primary: &primary,
            primary_name: "",
            fallbacks: &f,
            deadline: Duration::from_secs(1),
            opened: OnceLock::new(),
            track: None,
            guard: OnceLock::new(),
        };
        let target = Target::from_address("example.org:443").unwrap();
        assert_eq!(
            attempt().open(&target).await.err().unwrap().kind(),
            ErrorKind::ConnectionRefused
        );
        assert_eq!(f.last.name(), "");
        attempt().open(&target).await.unwrap();
        assert_eq!(f.last.name(), "B");
        assert_eq!(other.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "static-vless")]
    #[tokio::test]
    async fn pinned_primary_never_tries_the_fallback_chain() {
        let mut raw = node_plan();
        raw["autoSwitch"] = json!(true);
        raw["backup"] = raw["routeNodes"][0].clone();
        raw["backup"]["name"] = json!("C");
        let deadline = Duration::from_secs(1);
        let mut f = Plan::parse(&raw.to_string(), "B")
            .unwrap()
            .build(deadline)
            .unwrap();
        let opens = Arc::new(AtomicUsize::new(0));
        let primary = Arc::new(Outbound::new(Probe {
            failure: None,
            opens: opens.clone(),
        }));
        f.drivers[0] = primary.clone();
        f.routes[2].1.driver = Arc::new(Outbound::new(Probe {
            failure: Some(ErrorKind::ConnectionRefused),
            opens: Arc::default(),
        }));
        let attempt = Attempt {
            primary: &primary,
            primary_name: "",
            fallbacks: &f,
            deadline,
            opened: OnceLock::new(),
            track: None,
            guard: OnceLock::new(),
        };
        let target = Target::from_address("example.net:443").unwrap();
        assert_eq!(
            attempt.open(&target).await.err().unwrap().kind(),
            ErrorKind::ConnectionRefused
        );
        assert_eq!(opens.load(Ordering::Relaxed), 0);
        assert_eq!(f.last.name(), "");
    }

    fn routed(port: u16) -> Fallbacks {
        let raw = json!({
            "autoSwitch":false,"directFallback":false,"backup":null,"direct":null,
            "exitRoute":{"port":port,"rules":["example.com","192.0.2.0/24"]}
        });
        Plan::parse(&raw.to_string(), "A")
            .unwrap()
            .build(Duration::from_secs(1))
            .unwrap()
    }

    #[tokio::test]
    async fn matched_exit_is_exclusive_and_misses_skip_socks() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut fallbacks = routed(listener.local_addr().unwrap().port());
        assert!(fallbacks.drivers.is_empty());
        let opens = Arc::new(AtomicUsize::new(0));
        let probe = || {
            Outbound::new(Probe {
                failure: None,
                opens: opens.clone(),
            })
        };
        let primary = probe();
        fallbacks.drivers = vec![probe().into(), probe().into()];
        let attempt = || Attempt {
            primary: &primary,
            primary_name: "",
            fallbacks: &fallbacks,
            deadline: Duration::from_secs(1),
            opened: OnceLock::new(),
            track: None,
            guard: OnceLock::new(),
        };
        let serve = |request: &'static [u8], reply: &'static [u8]| {
            let listener = &listener;
            async move {
                let (mut peer, _) = listener.accept().await.unwrap();
                let mut greeting = [0; 3];
                peer.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                peer.write_all(&[5, 0]).await.unwrap();
                let mut packet = vec![0; request.len()];
                peer.read_exact(&mut packet).await.unwrap();
                assert_eq!(packet, request);
                peer.write_all(reply).await.unwrap();
            }
        };
        timeout(Duration::from_secs(4), async {
            let domain = Target::from_address("example.com:443").unwrap();
            let ip = Target::from_address("192.0.2.9:80").unwrap();
            let request = b"\x05\x01\x00\x03\x0bexample.com\x01\xbb";
            let first = attempt();
            let ((), result) = tokio::join!(
                serve(
                    &[5, 1, 0, 1, 192, 0, 2, 9, 0, 80],
                    &[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]
                ),
                first.open(&ip)
            );
            assert_eq!(result.err().unwrap().kind(), ErrorKind::ConnectionRefused);
            assert_eq!(fallbacks.last.name(), "");
            assert_eq!(opens.load(Ordering::Relaxed), 0);
            let second = attempt();
            let ((), result) = tokio::join!(
                serve(request, &[5, 0, 0, 3, 1, b'x', 0, 0, 42]),
                second.open(&domain)
            );
            assert_eq!(result.unwrap().read_u8().await.unwrap(), 42);
            assert_eq!(fallbacks.last.name(), "TAILSCALE");
            assert_eq!(opens.load(Ordering::Relaxed), 0);
            let miss = Target::from_address("example.org:443").unwrap();
            attempt().open(&miss).await.unwrap();
            assert_eq!(opens.load(Ordering::Relaxed), 1);
            assert_eq!(fallbacks.last.name(), "A");
            assert!(
                timeout(Duration::from_millis(30), listener.accept())
                    .await
                    .is_err()
            );

            let stalled = Attempt {
                deadline: Duration::from_millis(50),
                ..attempt()
            };
            assert_eq!(
                stalled.open(&domain).await.err().unwrap().kind(),
                ErrorKind::TimedOut
            );
            assert_eq!(opens.load(Ordering::Relaxed), 1);
            assert_eq!(fallbacks.last.name(), "A");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn exit_blocks_udp_even_for_unmatched_hint() {
        let fallbacks = routed(12345);
        let primary = Outbound::new(Probe {
            failure: None,
            opens: Arc::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = listener.accept().await.unwrap();
        client
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        fallbacks
            .handle(local, &primary, Duration::from_secs(1))
            .await
            .unwrap();
        let mut reply = [0; 12];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn ipv6_and_invalid_handshakes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let driver = Socks(listener.local_addr().unwrap().port());
        let target = Target::from_address("[::1]:443").unwrap();
        for reply in [
            &[4, 0][..],
            &[5, 255],
            &[5, 2],
            &[5, 0, 4, 0, 0, 1],
            &[5, 0, 5, 0, 1, 1],
            &[5, 0, 5, 0, 0, 2],
            &[5, 0, 5, 0, 0, 3, 0],
            &[5, 0, 5, 0, 0, 4, 0, 0],
            &[5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0],
        ] {
            let server = async {
                let (mut peer, _) = listener.accept().await.unwrap();
                let mut greeting = [0; 3];
                peer.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                peer.write_all(&reply[..2]).await.unwrap();
                if reply.len() > 2 {
                    let mut request = [0; 22];
                    peer.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request[..4], &[5, 1, 0, 4]);
                    assert_eq!(&request[4..20], &std::net::Ipv6Addr::LOCALHOST.octets());
                    assert_eq!(&request[20..], &443u16.to_be_bytes());
                    peer.write_all(&reply[2..]).await.unwrap();
                }
            };
            let ((), result) = timeout(Duration::from_secs(2), async {
                tokio::join!(server, driver.open(&target))
            })
            .await
            .unwrap();
            assert!(result.is_err());
        }
    }
}
