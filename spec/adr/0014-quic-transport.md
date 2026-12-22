# ADR-0014: QUIC transport via quinn and rustls with the ring provider

- Status: accepted
- Date: 2026-12-16
- Supersedes: none; scopes ADR-0012 for the QUIC transport only
- Related: ADR-0006, ADR-0012, task T-06

## Context

T-06 requires a QUIC transport with an explicit 0-RTT policy, stream and datagram
plumbing, connection migration assumptions, and handshake/loss tests. The dependency
selection already names `quinn` 0.11.12, which requires `rustls` for TLS 1.3.

ADR-0012 committed the workspace to a custom pure-Rust client TLS stack for
VLESS/REALITY and warned against adding `rustls` or a C-backed provider without a new
decision. The custom stack exists because REALITY needs direct ClientHello and
certificate-verification hooks; QUIC needs a quinn-compatible TLS 1.3 handshake with
QUIC transport parameters and does not use REALITY.

## Decision

Use `quinn` 0.11.12 with `rustls` 0.23.49 and the `ring` crypto provider **only** for the
QUIC transport in `ordonnanz-transport::quic`:

- `quinn` is built with `default-features = false` and `runtime-tokio`,
  `rustls-ring`, `log`; no platform verifier or aws-lc provider is linked.
- `rustls` is built with `default-features = false` and `ring`, `std`.
- The existing `ordonnanz-transport::tls` stack remains unchanged for VLESS/REALITY and
  all custom ClientHello work.
- 0-RTT defaults to `Disabled`; `Opportunistic` requires a resumption ticket and falls
  back to a full handshake; `Required` fails closed when early data is unavailable or
  rejected.
- Idle timeout, keepalive, stream concurrency, datagram buffer and initial MTU are
  explicit validated settings. Servers reject peer address migration unless
  `allow_migration` is enabled.
- The QUIC module documents that `ring` is a C/asm cryptographic provider: the
  `cargo xtask check` gate runs on the host, while cross-target checks for musl, Android
  and Windows still need a toolchain that can compile `ring` (the same cross-compile
  caveat ADR-0007/0012 recorded).

## Consequences

- T-06 can ship a real QUIC handshake, stream/datagram echo, deterministic packet-loss
  recovery and 0-RTT policy tests without forking quinn or implementing RFC 9000.
- The workspace now carries two TLS configurations: the custom fingerprint-capable stack
  for REALITY and rustls/quinn for QUIC. Protocol code must not route REALITY handshakes
  through rustls.
- musl/Android/Windows builds require a working C/asm toolchain for `ring`; host macOS
  and Linux builds are verified by `cargo xtask check --strict`.