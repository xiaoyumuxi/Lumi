# tokio-wireguard

In-process WireGuard for Tokio

[![crates.io](https://img.shields.io/crates/v/tokio-wireguard.svg)](https://crates.io/crates/tokio-wireguard)
[![Documentation](https://docs.rs/tokio-wireguard/badge.svg)](https://docs.rs/tokio-wireguard)

Lumi vendors crates.io tokio-wireguard 0.1.3 (Raphaël Thériault, MIT OR Apache-2.0). Changes: wait for TCP establishment rather than spinning during SYN; return errors on closed connections; register write wakers correctly; pass optional peer PSKs to boringtun without deriving Debug on Peer.

### Rill active-open TCP buffers

Only clients with `tcp.client_budget` opt in. The SYN advertises actual free
space, negotiating scale for the RX ceiling once. Without peer scaling RX stops
at 65535. A burst of 6 KiB drained within one second grows RX (16 → 64 → 192
KiB); a write against a full TX ring grows TX (4 → 16 → 64 KiB). Allocation or
credit failure leaves normal TCP backpressure in place. Rill shares 16 MiB of
extra ring capacity across tunnels; this excludes base rings, metadata, packet
queues, allocator rounding and transient reallocation costs. This is not RSS.

Growth rotates the entire old ring, including holes and out-of-order bytes,
without changing assembler, sequence numbers or ACK/retransmission state.
RX's backing right edge never retreats: even an idle peer may use previously
advertised credit. Normal RFC 7323 window-field rounding is unchanged. Only
fully ACKed TX shrinks after two idle seconds. The socket owns the credit until
reclamation or retirement, not the stream halves. Preserve unread data and EOF
across the final ACK and, for demand sockets, TIME-WAIT expiry.

### Private smoltcp source slice

`smoltcp/` is from crates.io smoltcp **0.11.0**, whitequark and contributors,
0BSD (see `smoltcp/LICENSE-0BSD.txt`), original archive SHA-256
`5a1a996951e50b5971a2c8c0fa05a381480d70a933064245c4a223ddc87ccc97`.
0.11 has no public live ring resize or independent SYN scale ceiling. The
relative dependency here applies to desktop and mobile without workspace
patches, registry edits or build-time downloads. It does not replace 0.14.

Scope: upstream build script, library files from the original rustc dep-info for
this manifest's feature set, plus `src/tests.rs`. Only this std/IP/TCP/UDP/async
feature set is supported. Omitted examples, drivers, other protocols and
rstest-based interface/UDP tests; trimmed manifest and adjusted rustfmt traversal
for missing modules. Review `storage/ring_buffer.rs`, `socket/tcp.rs` and its
`tcp/demand*.rs` children for the adaptation. From Rill, with dependencies cached:

```
cargo test --frozen -p rill --lib wireguard -- --nocapture
cargo test --frozen -p rill --lib wireguard_throughput -- --ignored --nocapture
cargo test --offline --manifest-path vendor/tokio-wireguard/smoltcp/Cargo.toml --lib
```
