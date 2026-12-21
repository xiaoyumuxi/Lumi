# tokio-wireguard

In-process WireGuard for Tokio

[![crates.io](https://img.shields.io/crates/v/tokio-wireguard.svg)](https://crates.io/crates/tokio-wireguard)
[![Documentation](https://docs.rs/tokio-wireguard/badge.svg)](https://docs.rs/tokio-wireguard)

Lumi vendors crates.io tokio-wireguard 0.1.3 (Raphaël Thériault, MIT OR Apache-2.0). Changes: wait for TCP establishment rather than spinning during SYN; return errors on closed connections; register write wakers correctly; pass optional peer PSKs to boringtun without deriving Debug on Peer.
