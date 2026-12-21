//! IP Helper changes are keyed by the new Wintun LUID/GUID, never an alias or
//! a global prefix. No shell, registry edits, persistent routes or uplink DNS.
use crate::transaction::{Network, Plan, Step};
use std::{io, net::Ipv4Addr};
use windows_sys::{
    Win32::{
        NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
        Networking::WinSock::*,
    },
    core::GUID,
};

fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn addr(ip: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            ..Default::default()
        },
    }
}

/// Reject existing FakeIP routes (including more-specific exceptions) before
/// even creating an adapter. Never send the probe to an unrelated uplink.
pub fn check_routes(plan: Plan) -> io::Result<()> {
    let mut table = std::ptr::null_mut();
    // SAFETY: GetIpForwardTable2 returns a counted array allocated by IP Helper.
    unsafe {
        check(GetIpForwardTable2(AF_INET, &mut table))?;
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        let conflict = rows.iter().any(|row| {
            let dest = row.DestinationPrefix;
            let ip = Ipv4Addr::from(dest.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            plan.conflicts(ip, dest.PrefixLength)
        });
        FreeMibTable(table.cast());
        if conflict {
            return Err(io::Error::other("FakeIP 网段已有路由，拒绝覆盖"));
        }
    }
    Ok(())
}

pub fn check_path(luid: NET_LUID_LH, plan: Plan) -> io::Result<()> {
    let mut best = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    unsafe {
        let dst = addr(plan.dns);
        let mut index = 0;
        check(GetBestInterfaceEx((&raw const dst).cast(), &mut index))?;
        check(GetBestRoute2(
            &luid,
            0,
            std::ptr::null(),
            &dst,
            0,
            &mut best,
            &mut source,
        ))?;
        if best.InterfaceIndex != index {
            return Err(io::Error::other("FakeIP 最优路由已改变"));
        }
        if best.InterfaceLuid.Value != luid.Value
            || source.si_family != AF_INET
            || source.Ipv4.sin_addr.S_un.S_addr != u32::from_ne_bytes(plan.local.octets())
        {
            return Err(io::Error::other("FakeIP 路由未指向会话网卡"));
        }
    }
    Ok(())
}

pub struct Adapter {
    guid: GUID,
    plan: Plan,
    original: MIB_IPINTERFACE_ROW,
    address: MIB_UNICASTIPADDRESS_ROW,
    route: MIB_IPFORWARD_ROW2,
}

impl Adapter {
    pub fn snapshot(luid: NET_LUID_LH, plan: Plan) -> io::Result<Self> {
        let mut guid = GUID::default();
        let mut original = MIB_IPINTERFACE_ROW {
            InterfaceLuid: luid,
            Family: AF_INET,
            ..Default::default()
        };
        let mut address = MIB_UNICASTIPADDRESS_ROW::default();
        let mut route = MIB_IPFORWARD_ROW2::default();
        // SAFETY: all API rows are initialized and the caller holds the session.
        unsafe {
            check(ConvertInterfaceLuidToGuid(&luid, &mut guid))?;
            check(GetIpInterfaceEntry(&mut original))?;
            InitializeUnicastIpAddressEntry(&mut address);
            InitializeIpForwardEntry(&mut route);
        }
        // SetIpInterfaceEntry requires this field to be zero for IPv4.
        original.SitePrefixLength = 0;
        address.InterfaceLuid = luid;
        address.Address = addr(plan.local);
        address.OnLinkPrefixLength = 32;
        address.DadState = IpDadStatePreferred;
        route.InterfaceLuid = luid;
        route.DestinationPrefix.Prefix = addr(plan.network);
        route.DestinationPrefix.PrefixLength = plan.prefix;
        route.NextHop = addr(Ipv4Addr::UNSPECIFIED);
        route.Protocol = MIB_IPPROTO_NETMGMT;
        route.Metric = 1;
        let adapter = Self {
            guid,
            plan,
            original,
            address,
            route,
        };
        if !adapter.dns_matches("")? {
            return Err(io::Error::other("新建网卡已有 DNS 设置，拒绝覆盖"));
        }
        Ok(adapter)
    }
    fn dns_matches(&self, expected: &str) -> io::Result<bool> {
        let mut settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            ..Default::default()
        };
        // SAFETY: returned strings are NUL terminated and valid until Free.
        unsafe {
            check(GetInterfaceDnsSettings(self.guid, &mut settings))?;
            let server = settings.NameServer;
            let matches = if server.is_null() {
                expected.is_empty()
            } else {
                super::wide(expected)
                    .iter()
                    .enumerate()
                    .all(|(i, word)| *server.add(i) == *word)
            } && (settings.ProfileNameServer.is_null()
                || *settings.ProfileNameServer == 0);
            FreeInterfaceDnsSettings(&mut settings);
            Ok(matches)
        }
    }
    fn set_dns(&self, server: &str) -> io::Result<()> {
        let mut wide = super::wide(server);
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: DNS_SETTING_NAMESERVER as u64,
            NameServer: wide.as_mut_ptr(),
            ..Default::default()
        };
        unsafe { check(SetInterfaceDnsSettings(self.guid, &settings)) }
    }
}

impl Network for Adapter {
    fn apply(&mut self, step: Step) -> io::Result<()> {
        // Rows are retained verbatim for scoped inverse operations. Create,
        // rather than Set, prevents us taking ownership of an existing entry.
        unsafe {
            match step {
                Step::Interface => {
                    let mut row = self.original;
                    row.NlMtu = self.plan.mtu.into();
                    row.UseAutomaticMetric = false;
                    row.Metric = 1;
                    row.DadTransmits = 0;
                    check(SetIpInterfaceEntry(&mut row))
                }
                Step::Address => check(CreateUnicastIpAddressEntry(&self.address)),
                Step::Route => check(CreateIpForwardEntry2(&self.route)),
                Step::Dns => {
                    if !self.dns_matches("")? {
                        return Err(io::Error::other("会话 DNS 已改变"));
                    }
                    self.set_dns(&self.plan.dns.to_string())
                }
            }
        }
        .map_err(|e| io::Error::other(format!("配置 {step:?}: {e}")))
    }
    fn verify_dns(&self) -> io::Result<()> {
        if !self.dns_matches(&self.plan.dns.to_string())? {
            return Err(io::Error::other("会话 DNS 未生效"));
        }
        Ok(())
    }
    fn undo(&mut self, step: Step) -> io::Result<()> {
        unsafe {
            match step {
                Step::Dns => {
                    self.set_dns("")?;
                    if !self.dns_matches("")? {
                        return Err(io::Error::other("会话 DNS 未还原"));
                    }
                    Ok(())
                }
                Step::Route => check(DeleteIpForwardEntry2(&self.route)),
                Step::Address => check(DeleteUnicastIpAddressEntry(&self.address)),
                Step::Interface => check(SetIpInterfaceEntry(&mut self.original)),
            }
        }
    }
}
