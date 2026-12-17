//! Reusable outbound configuration, independent of CLI and environment variables.
pub mod builtin;
mod udp;
mod vless;
pub use builtin::build_outbound;
pub use rill_core as core;
pub mod dispatch;
pub mod http;
pub mod model;
pub mod socks;
pub use socks::{Host, Target};
