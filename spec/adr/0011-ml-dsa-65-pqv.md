# ADR-0011: ML-DSA-65 verification for REALITY `pqv`

- Status: accepted
- Date: 2026-12-15

## Context

REALITY profiles can carry `mldsa65Verify` (share-link `pqv`), a 1952-byte ML-DSA-65
public key. A server using it signs the HMAC-SHA512 transcript over its Ed25519 certificate
public key, the ClientHello and the ServerHello; the client must verify that signature in
addition to the Ed25519 HMAC or it silently weakens the post-quantum check. The goal profile
(`connect-reality-xhttp`) carries a 2603-character `pqv` and says the parameter must be
carried, not ignored. Implementing ML-DSA-65 by hand is not acceptable.

## Decision

Use the RustCrypto `ml-dsa` crate `0.1.3` with `default-features = false, features = ["alloc"]`.

- Licence: `Apache-2.0 OR MIT` (both on the deny allowlist).
- MSRV 1.87, matching the workspace MSRV.
- Pure Rust (`no_std` with `alloc`), no C toolchain or assembler, so the musl and Android
  cross builds stay free of extra toolchains.
- Only the verification path is used; we do not generate server keys in the core.

The transcript layout matches the pinned Xray REALITY code: HMAC-SHA512 under the REALITY
auth key over `ed25519_public_key || ClientHello.Raw || ServerHello.Raw`, verified against the
certificate extension signature with the `pqv` key.

## Consequences

- The dependency graph gains `ml-dsa` and its RustCrypto transitive crates
  (`hybrid-array`, `module-lattice`, `shake`, etc.); `cargo deny` must stay green.
- REALITY certificate verification can now require `pqv` instead of ignoring it; a profile
  with `pqv` and no extension signature is refused.
- Servers without `pqv` keep the Ed25519 HMAC-only path unchanged.