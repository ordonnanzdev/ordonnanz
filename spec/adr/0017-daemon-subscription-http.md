# ADR-0017: Daemon subscription HTTP client via reqwest and rustls ring

- Status: accepted
- Date: 2026-12-16
- Supersedes: none; scopes ADR-0012 and ADR-0014 for daemon subscription fetching only
- Related: ADR-0012, ADR-0014, task UI-06

## Context

The desktop subscriptions API must fetch provider feeds over HTTP/HTTPS with bounded time
and response size, conditional ETag requests, cancellation, and rejection of private or
local destinations unless a subscription explicitly allows them. Tunnel protocol traffic
continues to use the custom pure-Rust TLS stack from ADR-0012; QUIC uses quinn/rustls with
ring from ADR-0014.

## Decision

Use `reqwest` 0.13.4 (pinned) with `default-features = false` and
`features = ["rustls-no-provider"]` in `ordonnanz-daemon` only, with the workspace
`rustls` 0.23.49 `ring` provider installed once before building clients.

- The daemon resolves the subscription host itself, rejects non-public addresses unless
  `allow_private` is set, and pins the validated addresses with reqwest's
  `resolve_to_addrs`.
- Redirects are disabled, requests carry a total timeout and private ETag header, and
  response bodies are capped at 2 MiB.
- The URL (which may contain a token) is kept in the `0600` daemon state file only and is
  never returned by the API, logged, or included in error messages.
- Tunnel and protocol crates do not depend on reqwest or rustls; ADR-0012 remains the rule
  for VLESS/REALITY TLS and ADR-0014 for QUIC.

## Consequences

- Subscription updates work for HTTPS providers with system/platform certificate
  verification and conditional requests without introducing OpenSSL or native-tls.
- The daemon binary links rustls/ring and reqwest (and its transitive HTTP stack), so musl
  and cross-target builds need the same C/asm toolchain caveat already recorded for ring.
