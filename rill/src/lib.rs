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
pub mod exit_route;
pub mod outbound;
pub mod pool;
pub mod reactor;
pub mod router;
pub mod tracker;

pub use forward::dispatch;
use forward::udp;
pub use inbound::{http, mixed, socks};
#[cfg(test)]
use outbound::vless;
pub use outbound::{self as builtin, build_outbound, model};
pub use rill_core as core;
pub use socks::{Host, Target};
