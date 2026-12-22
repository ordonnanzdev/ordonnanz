# ADR-0006: RustCrypto is the crypto provider

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** project maintainers
- **Related:** `14-dependency-selection.md`, tasks K-01…K-04

## Context

The core composes AEADs, hashes and KDFs in every protocol, on every target: macOS, Windows,
Linux (glibc and musl), Android and iOS. The specification named `aws-lc-rs` as the provider,
with `rustls` on the TLS side. `aws-lc-rs` is a C and assembly build: it needs CMake, a
working C toolchain and a per-target assembler, which is exactly what the musl and Android
cross jobs do not have by default, and what an OpenWrt build server often lacks.

The primitive set in scope is small and fully specified: AES-GCM, ChaCha20-Poly1305,
XChaCha20-Poly1305, SHA-2, BLAKE2, BLAKE3 and HKDF-SHA256.

## Decision

Use the RustCrypto crates (`aes-gcm`, `chacha20poly1305`, `sha2`, `blake2`, `blake3`, `hkdf`,
`hmac`, `subtle`, `zeroize`) behind one API in `ordonnanz-core::crypto`. Protocol code never
names a crate; it asks for an `AeadAlgorithm` or a `HashAlgorithm`.

TLS stays with `rustls`; its provider choice is a separate decision when the transport crate
lands (`T-01`), and nothing in this ADR prevents `aws-lc-rs` there.

## Consequences

- Every target in the build matrix compiles with no C toolchain, which the Android and musl
  jobs verify on every commit. `blake3` runs with its `pure` feature for the same reason:
  its NEON path wants a cross C compiler on aarch64, and a build that needs one is a build
  an OpenWrt or Android job cannot run.
- Published vectors are the gate: FIPS 180-4 for SHA-2, the BLAKE reference digests, RFC 5869
  case 1 for HKDF, NIST GCM case 1 for AES-GCM and RFC 8439 §2.8.2 for ChaCha20-Poly1305.
- Pure-Rust AES is slower than hardware AES unless the CPU feature is detected; the crate
  does runtime detection, and the hot path is measured before it is tuned.
- If a primitive needs hardware acceleration or FIPS validation later, it is replaced behind
  the same API, not sprinkled through the protocol code.