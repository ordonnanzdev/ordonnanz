# ADR-0007: TLS waits for a provider that cross-compiles

- **Status:** superseded by ADR-0012 (pure-Rust TLS 1.3 client)
- **Date:** 2026-12-14
- **Deciders:** project maintainers
- **Related:** `14-dependency-selection.md`, `spec/adr/0006-crypto-provider.md`, task T-01

## Context

Every stream protocol in the v1 scope sits inside TLS, and REALITY needs a ClientHello we
build ourselves. The specification named `rustls`, which is the right TLS implementation.
The blocker is its crypto provider: `rustls` 0.23 ships with `aws-lc-rs` or `ring` as the
provider, and both are C and assembly builds that need a per-target C toolchain and
assembler. The musl and Android cross jobs have neither, and adding one turns a hermetic
`cargo xtask check` into a machine-setup problem for every contributor.

A pure-Rust provider exists (`rustls-rustcrypto`), but it has no stable release and its
maintenance signal is weaker than the rest of the crypto surface.

## Decision

Ship the transport seam and the protocols above it now; do not ship TLS yet.

- `ordonnanz-transport` provides TCP dialing with a connect timeout and `TCP_NODELAY`, which
  is what every outbound needs before TLS exists.
- Trojan, and every stream protocol after it, is written against `AsyncRead + AsyncWrite`, so
  adding TLS is a wrapper, not a rewrite.
- The cross job keeps proving musl and Android with no C toolchain.

T-01's TLS half is a tracked task; the TCP half is done.

## Consequences

- Nothing in the product can speak TLS yet, so no real server is reachable. This is a
  stated gap, not a hidden one: `ordonnanzd` still refuses to start a tunnel.
- When TLS lands it must satisfy the same gate as everything else: musl and Android compile
  with the pinned toolchain, and a loopback TLS handshake with SNI and ALPN passes.
- If `rustls-rustcrypto` reaches a stable release with an audit trail, it is the natural
  choice: it matches ADR-0006 and needs no C toolchain.
- The alternative, installing cross C toolchains in CI, remains available if a provider with
  a long audit history is required for REALITY parity.