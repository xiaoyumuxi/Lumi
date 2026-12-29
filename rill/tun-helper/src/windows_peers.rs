//! Exact, session-owned device routes. Never take the whole CGNAT block or
//! accept arbitrary network prefixes from the unprivileged client.
use lumi_tun_helper::windows_routes::{Route, routes};
use std::{
    collections::BTreeSet,
    io,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
};
use windows_sys::Win32::NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH};

#[derive(Default)]
struct State {
    requested: BTreeSet<Ipv4Addr>,
    installed: BTreeSet<Ipv4Addr>,
    skipped: usize,
    renewed: Option<std::time::Instant>,
}
#[derive(Clone, Default)]
pub(crate) struct Peers(Arc<Mutex<State>>);
impl Peers {
    pub fn request(&self, value: &serde_json::Value) -> Result<(), String> {
        let peers: Vec<Ipv4Addr> =
            serde_json::from_value(value.clone()).map_err(|_| "无效的组网地址")?;
        if peers.len() > 256
            || peers
                .iter()
                .any(|ip| !lumi_tun_helper::windows_routes::device(*ip))
        {
            return Err("仅支持最多 256 个 Tailscale IPv4 设备地址".into());
        }
        let mut s = self.0.lock().unwrap();
        s.requested = peers.into_iter().collect();
        s.renewed = Some(std::time::Instant::now());
        Ok(())
    }
    pub fn counts(&self) -> (usize, usize) {
        let s = self.0.lock().unwrap();
        (s.installed.len(), s.skipped)
    }
    #[cfg(test)]
    pub(crate) fn simulate_installed(&self, ip: Ipv4Addr) {
        assert!(lumi_tun_helper::windows_routes::device(ip));
        self.0.lock().unwrap().installed.insert(ip);
    }
    pub fn owns(&self, ip: Ipv4Addr) -> bool {
        self.0.lock().unwrap().installed.contains(&ip)
    }
}

fn occupied(routes: &[Route], own: u32, ip: Ipv4Addr) -> bool {
    routes
        .iter()
        .any(|r| r.index != own && r.prefix >= 10 && r.overlaps(ip, 32))
}

pub(super) struct DeviceRoutes {
    luid: NET_LUID_LH,
    index: u32,
    peers: Peers,
}
impl DeviceRoutes {
    pub fn new(luid: NET_LUID_LH, peers: Peers) -> io::Result<Self> {
        let mut index = 0;
        super::network::check(unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) })?;
        Ok(Self { luid, index, peers })
    }
    fn row(&self, ip: Ipv4Addr) -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = self.luid;
        row.DestinationPrefix.Prefix = super::network::addr(ip);
        row.DestinationPrefix.PrefixLength = 32;
        row.NextHop = super::network::addr(Ipv4Addr::UNSPECIFIED);
        row.Protocol = windows_sys::Win32::Networking::WinSock::MIB_IPPROTO_NETMGMT;
        row.Metric = 1;
        row
    }
    pub fn sync(&self) -> io::Result<()> {
        let mut s = self.peers.0.lock().unwrap();
        // A wedged manager must not leave obsolete device routes indefinitely.
        if s.renewed
            .is_none_or(|t| t.elapsed() > std::time::Duration::from_secs(30))
        {
            s.requested.clear();
        }
        if s.requested.is_empty() && s.installed.is_empty() {
            s.skipped = 0;
            return Ok(());
        }
        let rows = routes()?;
        let wanted: BTreeSet<_> = s
            .requested
            .iter()
            .copied()
            .filter(|ip| !occupied(&rows, self.index, *ip))
            .collect();
        // Only remove rows this session created. Recheck foreign routes on
        // every heartbeat so starting the official client also relinquishes IPs.
        for ip in s.installed.difference(&wanted).copied().collect::<Vec<_>>() {
            if rows
                .iter()
                .any(|r| r.index == self.index && r.prefix == 32 && r.ip == ip)
            {
                super::network::check(unsafe { DeleteIpForwardEntry2(&self.row(ip)) })?;
            }
            s.installed.remove(&ip);
        }
        s.installed.retain(|ip| {
            rows.iter()
                .any(|r| r.index == self.index && r.prefix == 32 && r.ip == *ip)
        });
        for ip in wanted.difference(&s.installed).copied().collect::<Vec<_>>() {
            if unsafe { CreateIpForwardEntry2(&self.row(ip)) } == 0 {
                s.installed.insert(ip);
            }
        }
        s.skipped = s.requested.len() - s.installed.len();
        Ok(())
    }
}
impl Drop for DeviceRoutes {
    fn drop(&mut self) {
        let mut s = self.peers.0.lock().unwrap();
        for ip in std::mem::take(&mut s.installed) {
            // Last-resort cleanup is destruction of the session's Wintun adapter.
            unsafe {
                DeleteIpForwardEntry2(&self.row(ip));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn scoped_peer_list_and_official_client_precedence() {
        let p = Peers::default();
        for bad in [
            "0.0.0.0",
            "100.100.100.100",
            "100.64.0.0/10",
            "127.0.0.1",
            "100.128.0.1",
            "10.0.0.1",
        ] {
            assert!(p.request(&json!([bad])).is_err());
        }
        assert!(p.request(&json!(vec!["100.70.0.1"; 257])).is_err());
        p.request(&json!(["100.70.0.1"])).unwrap();
        let ip = Ipv4Addr::new(100, 70, 0, 1);
        assert!(!p.owns(ip));
        let rows = [Route {
            ip,
            prefix: 32,
            index: 7,
        }];
        assert!(occupied(&rows, 9, ip));
        assert!(!occupied(&rows, 7, ip));
        assert!(!occupied(&rows, 9, Ipv4Addr::new(100, 70, 0, 2)));
    }
}
