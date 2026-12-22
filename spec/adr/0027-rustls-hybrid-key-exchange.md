# ADR-0027 — Hybrid key exchange for rustls

- Status: accepted
- Date: 2026-12-20
- Related: ADR-0006, ADR-0012, ADR-0014, ADR-0026, PQ-03, PQ-04

## Context

QUIC and the daemon's HTTPS clients use rustls for standard TLS. Their current ring
provider has classical groups. The custom TLS stack serves profiles with custom
ClientHello and authentication requirements under ADR-0012.

## Decision

Keep the ring provider's existing cipher suites, randomness and signature verification.
Add a TLS 1.3 `X25519MLKEM768` group using the public rustls `SupportedKxGroup` and
`ActiveKeyExchange` interfaces. Use the existing RustCrypto ML-KEM adapter and
`x25519-dalek`. The client sends the ML-KEM public key followed by its X25519 share.
The server sends the ML-KEM ciphertext followed by its X25519 share. The combined
secret follows the same component order. Refuse incorrectly sized shares and
noncontributory X25519 inputs. The provider handles ML-KEM implicit rejection and
TLS authenticates the transcript. Use a provider attached to each TLS configuration.

For `warn`, put the hybrid group first and retain the classical groups. A classical
TLS 1.3 peer can request a classical share with HelloRetryRequest. For `require`,
configure TLS 1.3 with the hybrid group alone. Keep the existing certificate trust,
ALPN, and default of no early data. Strict policy must also avoid early data and
resumption state shared with a more permissive configuration. Separate authentication
from the key exchange result in status.

## Integration constraints

- Quinn accepts explicit rustls client and server configurations. Its standard
  handshake metadata exposes ALPN and server name. The Ordonnanz session wrapper
  observes the group completed by rustls during that session and exposes the
  observation after authentication in `QuicHandshakeData`.
- Reqwest 0.13.4 accepts a preconfigured rustls client with platform certificate
  verification. A connector layer scopes group observation to the future running
  that request's TLS handshake. Downloads use one client per request, with no
  redirects and no idle pooling. A fetch with multiple connector attempts reports an
  unknown group. In strict mode each connector must verify the hybrid group before
  it releases the stream.
- The new group adds no native dependency. Existing `ring` C/assembly requirements
  still apply to musl, Android and Windows. PQ-03 verifies the adapter without
  changing production client and server defaults.

## Alternatives

Using AWS-LC for the entire rustls provider also supplies the hybrid group.
It brings a different native build and runtime dependency, which falls outside
the provider selection in ADR-0014. Keeping ring and adding the group through
rustls's public API preserves the existing build and certificate trust paths.
Moving the custom TLS stack into Quinn would require QUIC TLS state and transport
parameter integration that Quinn already supplies.

## References

- [rustls key-exchange provider API](https://docs.rs/rustls/latest/rustls/crypto/trait.SupportedKxGroup.html)
- [reqwest TLS configuration API](https://docs.rs/reqwest/0.13.4/reqwest/struct.ClientBuilder.html#method.tls_backend_preconfigured)
