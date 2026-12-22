# ADR-0013: smoltcp for client-side TCP termination

- Status: accepted; UDP relay added separately by ADR-0018
- Date: 2026-12-15
- Supersedes: blocked dependency decision for task 3cac (smoltcp TCP termination)
- Related: task CL-04, daemon flow loop (tsk_c082), ADR-0018

## Context

The client TUN receives raw IP packets for arbitrary destinations. Stream protocols
(VLESS, Trojan, Shadowsocks) carry byte streams, so the core must terminate TCP in user
space and bridge each accepted connection to the outbound connector. Writing a TCP state
machine by hand is high-risk; the architecture dossier names smoltcp for this role.

`smoltcp` 0.14 requires Rust 1.91, above the workspace MSRV 1.87. `smoltcp` 0.12.0
supports Rust 1.80 and is dual-licensed under 0BSD, which is not yet on the `deny.toml`
allowlist. It is pure Rust with `medium-ip` support for TUN devices.

## Decision

- Depend on `smoltcp = { version = "0.12.0", default-features = false, features = ["std", "medium-ip", "proto-ipv4", "proto-ipv6", "socket-tcp"] }`.
- Add `0BSD` to the `deny.toml` licence allowlist; it is a permissive public-domain-equivalent
  licence compatible with AGPL-3.0-or-later.
- Keep the glue inside `ordonnanz-client-core::netstack` rather than adding a new crate:
  one engine owns the smoltcp `Interface`, `SocketSet`, flow table and outbound channels,
  uses `any_ip` and a configurable client subnet, and bridges each accepted TCP flow to a
  `FlowDialer` (the real implementation wraps `connect_vless_outbound`).
- Use bounded channels for upload/download backpressure; half-close maps remote FIN to the
  outbound writer shutdown and outbound EOF to TCP FIN; abortive dial failures reset the
  connection and release the flow. The flow loop is async over `TunDevice`; tests drive the
  engine over loopback/mock devices and prove accounting and teardown.

## Consequences

- The Linux client can terminate TCP flows with a small, auditable engine while the
  protocol/transport stack stays in separate crates.
- 0BSD is added to the supply-chain licence policy and must remain in `cargo deny`.
- IPv6 TCP termination uses the same smoltcp interface with a configured IPv6 address,
  prefix and default route. UDP termination is implemented separately by ADR-0018.
  IPv4/IPv6 packet fragmentation, IPv6 extension headers and multi-queue TUN batching remain
  later work; the engine fails closed on unparsed packets and does not claim those paths.