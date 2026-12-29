//! Read-only IP Helper inventory shared by the unprivileged UI preflight and
//! the service. Never mutate another adapter, even if its route is stale.
use std::{io, net::Ipv4Addr};
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::AF_INET};

pub fn device(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [100, 64..=127, _, _])
        && !matches!(
            ip.octets(),
            [100, 100, 100, 100] | [100, 64, 0, 0] | [100, 127, 255, 255]
        )
}

pub struct Route {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub index: u32,
}

pub fn routes() -> io::Result<Vec<Route>> {
    let mut table = std::ptr::null_mut();
    // SAFETY: GetIpForwardTable2 returns a counted contiguous table. Copy the
    // fields before freeing it and read only the requested IPv4 union arm.
    unsafe {
        let code = GetIpForwardTable2(AF_INET, &mut table);
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        let result = rows
            .iter()
            .map(|row| {
                let dest = row.DestinationPrefix;
                Route {
                    ip: Ipv4Addr::from(dest.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                    prefix: dest.PrefixLength,
                    index: row.InterfaceIndex,
                }
            })
            .collect();
        FreeMibTable(table.cast());
        Ok(result)
    }
}

impl Route {
    pub fn overlaps(&self, ip: Ipv4Addr, prefix: u8) -> bool {
        let common = self.prefix.min(prefix);
        common > 0 && common <= 32 && (u32::from(ip) ^ u32::from(self.ip)) >> (32 - common) == 0
    }
}

fn check(range: &str, rows: &[Route]) -> io::Result<()> {
    let (network, prefix) = crate::validate_fakeip_range(range).map_err(io::Error::other)?;
    if prefix < 15 || !matches!(network.octets(), [198, 18 | 19, _, _]) {
        return Err(io::Error::other(
            "Windows TUN 仅支持 198.18.0.0/15 及其子网，请检查 DNS 设置",
        ));
    }
    if let Some(r) = rows
        .iter()
        .find(|r| r.prefix >= 15 && r.overlaps(network, prefix))
    {
        return Err(io::Error::other(format!(
            "FakeIP {network}/{prefix} 与接口 {} 的 {}/{} 冲突。请先关闭 Clash Verge 等工具的 TUN，或选择不重叠的 FakeIP 子网后重试。未覆盖现有路由。",
            r.index, r.ip, r.prefix
        )));
    }
    Ok(())
}

pub fn preflight(range: &str) -> io::Result<()> {
    check(range, &routes()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn migration_conflicts_are_actionable_and_scoped() {
        let route = |ip: &str, prefix| Route {
            ip: ip.parse().unwrap(),
            prefix,
            index: 7,
        };
        let rows = [
            route("0.0.0.0", 0),
            route("198.18.0.0", 30),
            route("198.18.0.1", 32),
        ];
        let error = check(crate::DEFAULT_FAKEIP_RANGE, &rows)
            .unwrap_err()
            .to_string();
        assert!(error.contains("198.18.0.0/30") && error.contains("Clash Verge"));
        assert!(check("198.19.0.0/16", &rows).is_ok());
        assert!(check("10.0.0.0/8", &[]).is_err());
        assert!(check("198.18.0.0/15", &rows[2..]).is_err());
    }

    #[test]
    #[ignore = "reads live Windows routes, never changes them"]
    fn local_inventory() {
        let rows = routes().unwrap();
        println!("Default: {:?}", check(crate::DEFAULT_FAKEIP_RANGE, &rows));
        println!(
            "198.19.0.0/16 available: {}",
            check("198.19.0.0/16", &rows).is_ok()
        );
    }
}
