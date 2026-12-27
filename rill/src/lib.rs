//! Lumi's network host. Preserve the original public module paths for callers.
mod inbound {
    pub mod http;
    pub mod mixed;
    pub mod socks;
}
mod forward {
    pub mod dispatch;
    pub(crate) mod udp;
}
pub mod diagnostics;
pub mod dns;
pub mod exit_route;
pub mod fdlimit;
pub mod flow;
pub mod network_health;
pub mod outbound;
pub mod pool;
pub mod reactor;
pub mod router;
pub mod tracker;
pub mod tun;

pub use forward::dispatch;
use forward::udp;
pub use inbound::{http, mixed, socks};
#[cfg(test)]
use outbound::vless;
pub use outbound::{self as builtin, model};
pub use rill_core as core;
pub use socks::{Host, Target};

use std::net::IpAddr;

/// Private, link-local and CGNAT ranges permitted when LAN sharing is enabled.
pub fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
                || (octets[0] == 169 && octets[1] == 254)
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_lan_ip(IpAddr::V4(v4));
            }
            let segments = v6.segments();
            (segments[0] & 0xFE00) == 0xFC00 || (segments[0] & 0xFFC0) == 0xFE80
        }
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Client address policy for every inbound. Loopback is always accepted; with
/// `allow_lan` only private LAN ranges are added, public addresses stay denied.
pub fn is_allowed_client(ip: IpAddr, allow_lan: bool) -> bool {
    if is_loopback_ip(ip) {
        return true;
    }
    allow_lan && is_private_lan_ip(ip)
}

/// Validate an inbound or DNS listener bind address.
pub fn bind_ip_allowed(ip: IpAddr, allow_lan: bool) -> bool {
    if is_loopback_ip(ip) {
        return true;
    }
    if !allow_lan {
        return false;
    }
    ip.is_unspecified() || is_private_lan_ip(ip)
}
