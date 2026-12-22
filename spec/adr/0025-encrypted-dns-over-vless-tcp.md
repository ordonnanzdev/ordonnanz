# ADR-0025: Encrypted DNS (DoT/DoH) over VLESS TCP with rustls and system roots

- Status: accepted
- Date: 2026-12-19
- Related: ADR-0012, ADR-0014, `crates/ordonnanz-client-core/src/dns_server.rs`,
  `crates/ordonnanz-dns/src/lib.rs`

## Context

TUN DNS resolution sends proxied names through the tunneled DNS upstream. When the profile
outbound uses VLESS `xtls-rprx-vision`, the VLESS UDP association path is unavailable
(Vision is a TCP-only flow), so plain `udp://` resolvers and DNS-over-VLESS-UDP fail with
`VLESS Vision flow is only supported for TCP profiles`. The DNS pipeline still needs a
tunneled resolver that works for those profiles without leaking queries onto the physical
link.

ADR-0012 keeps the custom `ordonnanz-transport::tls` stack for VLESS/REALITY because it
must control the ClientHello and REALITY certificate verification. That stack has no WebPKI
chain validation for public TLS servers. ADR-0014 already admits `rustls` 0.23 with the
`ring` provider for QUIC, and the workspace lockfile already carries
`rustls-native-certs`, `tokio-rustls` and `rustls-platform-verifier` through the daemon HTTP
client.

## Decision

Support `tls://` (DNS-over-TLS, default port 853) and `https://` (DNS-over-HTTPS, default
port 443, HTTP/1.1 POST `application/dns-message`) resolver addresses in the tunneled DNS
upstream:

- The TCP stream to the resolver host is opened through `connect_vless_outbound`, so it
  traverses the active VLESS TCP transport (including Vision) and never bypasses the tunnel.
- The inner TLS 1.3/1.2 connection to the public resolver uses `rustls` with the `ring`
  provider and `tokio-rustls`, validated against the operating system trust store loaded by
  `rustls-native-certs`. Certificate and hostname verification fail closed; there is no
  insecure switch.
- DoH offers ALPN `http/1.1` and accepts only HTTP 200 `application/dns-message` bodies
  (content-length, chunked or bounded close-delimited). DoT uses RFC 7858 two-byte length
  framing.
- `ordonnanz-dns` exposes the public provider catalog (Cloudflare, Quad9, Google) with both
  DoH and DoT endpoints. Vision profiles without an encrypted resolver automatically receive
  the public encrypted resolvers as tunneled fallbacks; the pipeline remembers the last
  successful resolver and deprioritizes recently failed ones so fallback does not add a
  timeout to every query.
- The existing custom TLS/REALITY transport stack remains unchanged and no REALITY handshake
  is routed through rustls.

## Consequences

- Vision profiles resolve names through DoH/DoT over the VLESS TCP tunnel while plain UDP
  remains unsupported for those profiles; the daemon DNS status and probe endpoint report
  which public resolver answers.
- The workspace carries a second non-REALITY TLS client use of rustls (before QUIC) with
  system root certificates. Builds still rely on the `ring` crate for both DoT/DoH and QUIC.
- Encrypted DNS endpoints require the VPN server to resolve the resolver hostname (for
  `dns.google`, `cloudflare-dns.com`, `dns.quad9.net`) or accept an IP-literal target; the
  certificate is still verified against the configured hostname.
- Resolver availability can differ per exit; the automatic fallback checks Cloudflare,
  Quad9 and Google in order and the probe endpoint exposes per-endpoint results.

## Alternatives considered

- **Plain DNS-over-TCP port 53 through VLESS TCP.** Works for Vision profiles but provides
  no transport encryption or server authentication; rejected as the default because public
  DoH/DoT is available on the same TCP-tunnel path.
- **Allowing VLESS UDP associations for Vision profiles.** Vision is TCP-only in the
  protocol and server behavior for UDP associations is not guaranteed; encrypted DNS over
  TCP removes that dependency for DNS and keeps UDP refusal explicit.
- **Using the custom REALITY TLS stack with a pinned certificate verifier for public
  resolvers.** That stack has no X.509 chain/WebPKI validation and only Ed25519/P-256 leaf
  handling; pinning public certificates would break on rotation and is not general WebPKI.
- **Adding a new TLS crate such as `native-tls`/OpenSSL.** Adds a C-backed TLS provider and
  platform-specific behavior while `rustls` with native roots is already in the dependency
  graph.
