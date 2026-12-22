# ADR-0012: Pure-Rust TLS 1.3 client with custom ClientHello

- Status: accepted
- Date: 2026-12-15
- Supersedes: ADR-0007 (deferral)
- Related: ADR-0006 (RustCrypto provider), task T-01, T-09, T-10

## Context

ADR-0007 deferred TLS because `rustls` ships only with `aws-lc-rs` or `ring`, which need a
per-target C toolchain, and `rustls-rustcrypto` had no stable release. That left the product
unable to connect to any real server and blocked the REALITY+XHTTP goal.

The goal profile needs more than record encryption: REALITY puts authenticated data in the
TLS 1.3 ClientHello session ID (offset 39), and the reference client uses a browser-shaped
ClientHello. `rustls` does not expose the ClientHello bytes or the session ID to a caller, so a
custom REALITY handshake cannot be built on top of it without a fork. Recent REALITY servers
(v26.9.9+) also require the hybrid `X25519MLKEM768` key share (group `0x11ec`) before the
optional X25519 share; a classical-only ClientHello is rejected.

`ml-kem` 0.3.7 (RustCrypto, Apache-2.0 OR MIT, MSRV 1.87, pure Rust) provides FIPS 203
ML-KEM-768 with no C toolchain. The rest of the TLS primitives already exist in the
workspace's RustCrypto stack (SHA-256/384, HMAC, HKDF, AES-GCM, ChaCha20-Poly1305, X25519),
and Ed25519 verification is available from `ed25519-dalek` (BSD-3-Clause, pure Rust).

## Decision

Implement a client-only TLS 1.3 stack in `ordonnanz-transport::tls` instead of adding a C
crypto provider:

- Build the ClientHello ourselves for three fingerprint profiles (Chrome, Firefox, Safari),
  including the hybrid `X25519MLKEM768` and optional `X25519` key shares, and support a
  REALITY session-id sealing step before the record is written.
- Implement the RFC 8446 client key schedule and record layer for
  `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and
  `TLS_CHACHA20_POLY1305_SHA256`, with one pluggable certificate verification hook so REALITY
  can verify the HMAC-SHA512 certificate signature and optional ML-DSA-65 extension while the
  generic path can pin or validate certificates.
- Add `ml-kem = { version = "0.3.7", default-features = false, features = ["alloc"] }`,
  `ed25519-dalek = { version = "3.0.0" }` and `p256 = "0.14.0"` as pure-Rust dependencies.
- Parse the small X.509 surface we need (Ed25519/P-256 SubjectPublicKeyInfo, signature and
  the OID 0.0 extension) with a bounds-checked DER reader instead of adding `x509-parser`:
  its `time` advisory fix requires Rust 1.88 and would break the workspace MSRV 1.87.

The stack is client-only. A server side is a separate later task (T-01 accept) and is not
required to reach the REALITY server in the goal profile.

## Consequences

- No C toolchain is required for musl or Android; `cargo deny` keeps the RustCrypto/dalek
  licences within the allowlist.
- ClientHello bytes are ours to shape and test against uTLS/Xray profiles. Exact parity with
  uTLS extension bodies (for example Chrome's Trust Anchors extension) is tracked as a
  conformance gap and does not block connectivity; a byte diff is recorded before any parity
  claim.
- Certificate validation on the generic path must fail closed; REALITY verification requires
  the HMAC certificate signature and, when `pqv` is configured, the ML-DSA-65 extension
  signature (ADR-0011).
- Verified on 2026-12-15 by OpenSSL 3.6 loopback handshakes for all three profiles and a
  manual oracle run against the pinned `github.com/xtls/reality` reference server (synthetic
  keys, hybrid X25519MLKEM768, ML-DSA-65 `pqv` enabled) completing the handshake and an
  HTTP exchange over TLS. This is reference-server validation, not a committed oracle test
  or an Xray byte-parity report; the stack remains client-only and security-sensitive.