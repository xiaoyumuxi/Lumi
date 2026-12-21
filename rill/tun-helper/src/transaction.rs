//! Windows uses only a newly created, session-owned adapter. No global routes,
//! no physical interface edits, and no destructive "reset to DHCP" fallback.
use lumi_tun_helper::{StartParams, validate_fakeip_range};
use std::{io, net::Ipv4Addr};

#[derive(Clone, Copy, Debug)]
pub struct Plan {
    pub network: Ipv4Addr,
    pub prefix: u8,
    pub local: Ipv4Addr,
    pub dns: Ipv4Addr,
    pub mtu: u16,
}

impl Plan {
    // Default and broad uplink routes are expected; never shadow an existing
    // FakeIP prefix, including a single host exception inside our range.
    pub fn conflicts(self, destination: Ipv4Addr, prefix: u8) -> bool {
        let common = prefix.min(self.prefix);
        common >= 15 && (u32::from(destination) ^ u32::from(self.network)) >> (32 - common) == 0
    }

    pub fn new(p: &StartParams) -> Result<Self, String> {
        let (network, prefix) = validate_fakeip_range(&p.fake_ip_range)?;
        // Never let a control request capture LAN, public, or loopback routes.
        if prefix < 15 || u32::from(network) >> 17 != u32::from(Ipv4Addr::new(198, 18, 0, 0)) >> 17
        {
            return Err("Windows 仅支持 198.18.0.0/15 及其子网".into());
        }
        if p.mixed_port < 1024 || p.dns_port < 1024 {
            return Err("Windows TUN 要求非特权上游端口".into());
        }
        Ok(Self {
            network,
            prefix,
            local: (u32::from(network) + 1).into(),
            dns: (u32::from(network) + 2).into(),
            mtu: p.mtu,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Interface,
    Address,
    Route,
    Dns,
}

pub fn check_upstream(expected: u32, mixed: Option<u32>, dns: Option<u32>) -> io::Result<()> {
    if expected == 0 || mixed != Some(expected) || dns != Some(expected) {
        return Err(io::Error::other("Rill 上游端口已关闭或归属改变"));
    }
    Ok(())
}

pub trait Network {
    fn apply(&mut self, step: Step) -> io::Result<()>;
    fn verify_dns(&self) -> io::Result<()>;
    fn undo(&mut self, step: Step) -> io::Result<()>;
}

pub struct Transaction<N: Network> {
    backend: N,
    applied: Vec<Step>,
}

impl<N: Network> Transaction<N> {
    pub fn new(backend: N) -> Self {
        Self {
            backend,
            applied: Vec::with_capacity(4),
        }
    }

    pub async fn activate(
        &mut self,
        ready: io::Result<()>,
        verify: impl Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        let result = async {
            ready?;
            for step in [Step::Interface, Step::Address, Step::Route] {
                self.backend.apply(step)?;
                self.applied.push(step);
            }
            // Require a real round trip through the adapter before advertising DNS.
            verify.await?;
            self.backend.apply(Step::Dns)?;
            self.applied.push(Step::Dns);
            self.verify_dns()
        }
        .await;
        match result {
            Ok(()) => Ok(()),
            Err(e) => match self.rollback() {
                Ok(()) => Err(e),
                Err(rollback) => Err(io::Error::other(format!("{e}; 回滚失败: {rollback}"))),
            },
        }
    }

    pub fn verify_dns(&self) -> io::Result<()> {
        self.backend.verify_dns()
    }

    pub fn rollback(&mut self) -> io::Result<()> {
        let mut errors = Vec::new();
        while let Some(step) = self.applied.pop() {
            if let Err(e) = self.backend.undo(step) {
                errors.push(format!("{step:?}: {e}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(errors.join("; ")))
        }
    }
}

impl<N: Network> Drop for Transaction<N> {
    fn drop(&mut self) {
        let _ = self.rollback();
    }
}

#[cfg(test)]
mod tests {
    use super::{Step::*, *};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Mock {
        fail: Option<Step>,
        fail_cleanup: bool,
        fail_readback: bool,
        log: Arc<Mutex<Vec<(bool, Step)>>>,
    }
    impl Network for Mock {
        fn apply(&mut self, step: Step) -> io::Result<()> {
            self.log.lock().unwrap().push((true, step));
            if self.fail == Some(step) {
                Err(io::Error::other("apply"))
            } else {
                Ok(())
            }
        }
        fn verify_dns(&self) -> io::Result<()> {
            if self.fail_readback {
                Err(io::Error::other("DNS readback"))
            } else {
                Ok(())
            }
        }
        fn undo(&mut self, step: Step) -> io::Result<()> {
            self.log.lock().unwrap().push((false, step));
            if self.fail_cleanup && step == Route {
                Err(io::Error::other("undo"))
            } else {
                Ok(())
            }
        }
    }
    #[tokio::test]
    async fn no_plane_no_changes_and_failed_probe_never_changes_dns() {
        let mut tx = Transaction::new(Mock::default());
        assert!(
            tx.activate(Err(io::Error::other("no plane")), async { Ok(()) })
                .await
                .is_err()
        );
        assert!(tx.backend.log.lock().unwrap().is_empty());
        assert!(
            tx.activate(Ok(()), async { Err(io::Error::other("no response")) })
                .await
                .is_err()
        );
        assert_eq!(
            *tx.backend.log.lock().unwrap(),
            [
                (true, Interface),
                (true, Address),
                (true, Route),
                (false, Route),
                (false, Address),
                (false, Interface)
            ]
        );
    }
    #[tokio::test]
    async fn rollback_at_each_step_and_on_drop() {
        let order = [Interface, Address, Route, Dns];
        for i in 0..=order.len() {
            let mock = Mock {
                fail: order.get(i).copied(),
                ..Default::default()
            };
            let log = mock.log.clone();
            let mut tx = Transaction::new(mock);
            assert_eq!(tx.activate(Ok(()), async { Ok(()) }).await.is_ok(), i == 4);
            drop(tx);
            let expected: Vec<_> = order
                .iter()
                .take(i + 1)
                .map(|&s| (true, s))
                .chain(order[..i].iter().rev().map(|&s| (false, s)))
                .collect();
            assert_eq!(*log.lock().unwrap(), expected);
        }
    }
    #[tokio::test]
    async fn failed_dns_readback_restores_dns_first() {
        let mut tx = Transaction::new(Mock {
            fail_readback: true,
            ..Default::default()
        });
        assert!(tx.activate(Ok(()), async { Ok(()) }).await.is_err());
        assert_eq!(
            tx.backend.log.lock().unwrap()[4..],
            [
                (false, Dns),
                (false, Route),
                (false, Address),
                (false, Interface)
            ]
        );
    }
    #[tokio::test]
    async fn cleanup_continues_and_reports_both_errors() {
        let mut tx = Transaction::new(Mock {
            fail: Some(Dns),
            fail_cleanup: true,
            ..Default::default()
        });
        let err = tx
            .activate(Ok(()), async { Ok(()) })
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("apply") && err.contains("undo"));
        assert_eq!(
            tx.backend.log.lock().unwrap().last(),
            Some(&(false, Interface))
        );
        tx.rollback().unwrap();
    }
    #[tokio::test]
    async fn cancellation_during_probe_reverses_only_our_rows() {
        let mock = Mock::default();
        let log = mock.log.clone();
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let job = tokio::spawn(async move {
            let mut tx = Transaction::new(mock);
            tx.activate(Ok(()), async {
                let _ = entered.send(());
                std::future::pending().await
            })
            .await
        });
        waiting.await.unwrap();
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        assert_eq!(
            *log.lock().unwrap(),
            [
                (true, Interface),
                (true, Address),
                (true, Route),
                (false, Route),
                (false, Address),
                (false, Interface)
            ]
        );
    }
    #[tokio::test]
    async fn missing_or_replaced_upstream_blocks_activation_and_unwinds_live_session() {
        for (mixed, dns) in [
            (None, Some(5)),
            (Some(5), None),
            (Some(5), Some(6)),
            (Some(6), Some(6)),
        ] {
            let mut tx = Transaction::new(Mock::default());
            assert!(
                tx.activate(check_upstream(5, mixed, dns), async { Ok(()) })
                    .await
                    .is_err()
            );
            assert!(tx.backend.log.lock().unwrap().is_empty());
            tx.activate(check_upstream(5, Some(5), Some(5)), async { Ok(()) })
                .await
                .unwrap();
            assert!(check_upstream(5, mixed, dns).is_err());
            tx.rollback().unwrap();
            assert_eq!(
                tx.backend.log.lock().unwrap()[4..],
                [
                    (false, Dns),
                    (false, Route),
                    (false, Address),
                    (false, Interface)
                ]
            );
        }
    }
    #[test]
    fn scoped_normalized_range_and_reserved_peers() {
        let mut p = StartParams::from_json(
            r#"{"mixedPort":7890,"dnsPort":5353,"fakeIpRange":"198.19.9.123/24"}"#,
        )
        .unwrap();
        let plan = Plan::new(&p).unwrap();
        assert_eq!(
            (
                plan.network.octets(),
                plan.prefix,
                plan.local.octets(),
                plan.dns.octets(),
                plan.mtu
            ),
            ([198, 19, 9, 0], 24, [198, 19, 9, 1], [198, 19, 9, 2], 1500)
        );
        for (dst, prefix, conflict) in [
            ("0.0.0.0", 0, false),
            ("198.18.0.0", 15, true),
            ("198.19.9.0", 24, true),
            ("198.19.9.255", 32, true),
            ("198.19.8.0", 24, false),
            ("198.18.0.0", 16, false),
        ] {
            assert_eq!(plan.conflicts(dst.parse().unwrap(), prefix), conflict);
        }
        for range in [
            "198.18.0.0/14",
            "127.0.0.0/8",
            "10.0.0.0/8",
            "1.1.1.1/24",
            "198.18.0.0/30",
        ] {
            p.fake_ip_range = range.into();
            assert!(Plan::new(&p).is_err());
        }
    }
}
