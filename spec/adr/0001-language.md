# ADR-0001: Rust is the implementation language

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** project maintainers
- **Related:** `10-language-choice.md`, `20-architecture.md`, task F-01

## Context

The core must build for macOS, Windows, Linux, Android, iOS and OpenWrt from one
repository, carry a data plane where per-packet allocation and a stray blocking call are
bugs, and parse untrusted bytes on the same threads that hold key material. The candidate
languages were Rust and Go.

Go's runtime is the argument against it here: garbage collection on the packet path makes
tail latency a tuning exercise, and the ecosystem pushes protocol work into `net.Conn` and
goroutine designs that allocate per packet. Rust's ownership model gives the parser
boundaries, the zero-copy framing and the `ArcSwap` snapshot pattern the architecture
depends on without a lint culture built by hand. Go remains valuable as a *conformance
oracle* because the reference implementations are written in it.

## Decision

Rust, edition 2024, one Cargo workspace. Go appears only in the conformance test crate as a
pinned reference binary; it is never on the shipping path.

## Consequences

- Crypto and TLS come from audited crates (`rustls`, `aws-lc-rs`, RustCrypto) instead of
  being written; the protocol layer only composes primitives.
- `unsafe` is a reviewed exception with a `// SAFETY:` block, not a normal tool.
- Compile times are the price; the mitigation is fewer, thicker crates rather than more
  crates.
- Mobile delivery costs a UniFFI layer that Go would have needed as cgo.