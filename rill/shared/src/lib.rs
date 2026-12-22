//! Shared Lumi profile, subscription, node and routing logic.
//! This library does not own a process, a JNI session or a VPN device.
pub mod config;
pub mod subscription;

pub mod rulesets;

pub mod backup;
pub mod runtime;
pub mod state;
pub mod tailscale;
