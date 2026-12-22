# ADR-0026 — Hybrid key exchange policy and separate authentication status

- **Status:** accepted
- **Date:** 2026-12-19
- **Deciders:** Ordonnanz maintainers
- **Related:** [PQ-01 and follow-on work](../../docs/task/post-quantum-cryptography/tasks.md#pq-01--post-quantum-threat-model-crypto-inventory-and-policy-adr), [PQ-R01](../../docs/specs/post-quantum-cryptography/specs.md#5-requirements-and-acceptance-criteria), [ADR-0011](0011-ml-dsa-65-pqv.md), [ADR-0012](0012-pure-rust-tls-client.md), [ADR-0014](0014-quic-transport.md)

## Context

A passive observer can keep encrypted traffic today for a future attempt to recover its
session keys. Hybrid key exchange uses a classical and a post-quantum component to
establish those keys. Identity is a separate concern. A connection can use hybrid key
exchange while authenticating its peer with an existing classical credential. A similar
distinction applies to artifacts. The signature on a rule set or a DNS audit root protects
origin and integrity, which are separate from transport confidentiality.

The migration covers data in motion on Ordonnanz-managed connections and the trust of
artifacts Ordonnanz verifies itself. Credentials on disk, compromised endpoints, explicit
direct routes, and communication beyond the tunnel peer have their own protection and
trust boundaries. The cryptographic standards distinguish the two public-key functions
in [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) and
[FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final).

## Decision

### Connection policy

Use the optional JSONC configuration field `security.post_quantum_policy` and the
daemon settings field `security.post_quantum_policy`. A configured profile value takes
precedence over the daemon default except that `require` in either source wins. Both
absent means `warn`. Clients without daemon settings use their configuration and the
same default. A malformed value is a configuration or settings error.

- `warn` prefers a supported hybrid exchange and continues to accept existing profiles
  and peers with their existing authentication requirements. Preserve separate reporting
  for classical negotiation, shared-key operation, direct traffic and unknown results.
- `require` blocks a managed encrypted connection unless the actual key establishment is
  verified as hybrid. Evaluate the policy before releasing application data or sending
  early data at that layer. Refuse known unsupported paths before dialing, and close a
  connection whose handshake returns a classical or unknown result. Retry and fallback
  obey the same policy. Every managed encrypted hop in a chain must pass.
- Explicit direct routing remains a separate routing decision. A policy refusal cannot
  create a direct route. A resolver or HTTPS fetcher owns its own TLS layer even when
  reached through a hybrid tunnel. Apply its policy at the dialer covered by the rollout
  and report each layer independently.
- Keep existing peer verification mandatory. Any requirement for post-quantum
  authentication is a separate control. A verified hybrid exchange alone satisfies the
  key-exchange policy. Change protocol or artifact wire formats only through a documented
  version or mode with explicit compatibility and verification rules.

### Status and capabilities

Add an optional `post_quantum` object to active daemon connection status. Use
`key_exchange` with values `hybrid`, `classical`, `symmetric_psk`, `none`, and
`unknown`, and `authentication` with values `post_quantum`, `classical`,
`symmetric_psk`, `none`, and `unknown`. `none` means the protocol or path supplies
no such operation. `unknown` means evidence is unavailable or cannot be summarized.
Use `protocol` for the canonical protocol identifier, or null if there is no single
protocol. `downgraded` is a boolean only when the handshake records whether a hybrid
offer resolved to a classical choice. Otherwise use null. It reports the negotiation
outcome. `policy` reports the effective `warn` or `require`.

Leave the object absent when idle. Before negotiation completes, retain `unknown` for
unobserved properties. Scope evidence to its connection generation and hop. A summary
can report `hybrid` only with evidence for every managed encrypted hop it summarizes.
Use `unknown` for mixed results and retain per-hop values where details are available.
Clear stale evidence on reconnect. Status contains no credentials, keys, or certificate
verification inputs.

Use the existing capability shape (`key`, `supported`, `detail`) with these keys.
A capability describes what the build and platform implement. Negotiation evidence
determines the status of an individual connection.

- `security.post_quantum_kex`
- `security.post_quantum_auth`
- `security.vless_encryption`
- `security.quic_pq_kex`

### Tips and settings

Use three stable tip IDs for the initial desktop sections.

| Section | ID | Trigger in `warn` |
| --- | --- | --- |
| Connection | `connection.post_quantum_key_exchange` | An active managed connection has a known non-hybrid result. |
| Profile editor | `profiles.post_quantum_key_exchange` | The effective configuration includes a managed hop known to lack hybrid support. |
| Outbound editor | `outbounds.post_quantum_key_exchange` | The selected managed outbound is known to lack hybrid support. |

Show an unverified status for unknown results. In `require`, show a policy error when
the connection is refused. CLI status can report the same evidence without changing
desktop tip preferences.

Persist an empty-by-default set of IDs as a JSON string array at
`settings.security.dismissed_tips` in the daemon settings response. The portable
configuration contains the policy only. **Don't show this again** adds the current ID,
and **Show this tip again** removes that ID from the dismissed list in Settings.
Preserve unrecognized IDs on round-trip so older versions can carry newer preferences.
New IDs are visible by default. Include the set in the sectioned security backup and
reset. A legacy backup that predates the security section leaves current security
settings intact on restore. Dismissal only changes tip visibility.

## Implementation inventory and target posture

The current column describes source paths. The target column names the planned
change or the boundary that applies. Protocol codecs alone do not establish which
runtime paths are shipped or verified.

| Surface | Current source and trust | Target posture |
| --- | --- | --- |
| Custom TLS 1.3 | [Client handshake](../../crates/ordonnanz-transport/src/tls/handshake.rs) and [key shares](../../crates/ordonnanz-transport/src/tls/hello.rs) offer X25519MLKEM768 with X25519 fallback. This path is client-only and has no WebPKI CA validation. | Report actual choice and gate it in PQ-05. Generic client trust, ML-DSA authentication and server acceptance are tracked by PQ-06 through PQ-08. |
| REALITY, VLESS and Vision | [REALITY](../../crates/ordonnanz-protocols/src/reality.rs) checks the configured trust data and optional ML-DSA-65 `pqv`. [The outbound dialer](../../crates/ordonnanz-client-core/src/outbound.rs) composes TLS and VLESS, including its framing transports. VLESS Encryption is unsupported on the runtime path. | Report hybrid key exchange and verified `pqv` independently. Server signing is PQ-09. VLESS Encryption is PQ-10. |
| QUIC, Hysteria 2 and TUIC | [QUIC](../../crates/ordonnanz-transport/src/quic.rs) uses Quinn and the rustls ring provider. [Protocol codecs](../../crates/ordonnanz-protocols/src/lib.rs) supply application authentication. | PQ-03 and PQ-04 own provider choice and measured negotiation. PQ-11 classifies application paths. |
| Daemon HTTPS and resolver TLS | [Daemon fetchers](../../apps/ordonnanz-daemon/src/control.rs) and [resolver TLS](../../crates/ordonnanz-client-core/src/dns_server.rs) use separate TLS configurations. Resolver trust uses the configured system trust path. Plain DNS has no TLS. | Record the TLS layer's own trust and negotiation. Cover each dialer explicitly in PQ-04 and record remaining gaps in PQ-16. |
| WireGuard | [Noise IK codec](../../crates/ordonnanz-protocols/src/wireguard.rs) uses X25519, BLAKE2s and ChaCha20-Poly1305. | Classical key exchange. PQ-11 reports it. PQ-12 owns any separately negotiated companion decision. |
| Shadowsocks 2022 and VMess AEAD | [Shadowsocks 2022](../../crates/ordonnanz-protocols/src/ss2022.rs) derives keys from shared key material with BLAKE3 and uses AEAD. [VMess](../../crates/ordonnanz-protocols/src/vmess.rs) uses shared UUID-derived material and AEAD. | Report shared-key operation separately from hybrid exchange. PQ-11 owns warning and refusal. |
| Trojan, AnyTLS, SOCKS and HTTP CONNECT | [Trojan](../../crates/ordonnanz-protocols/src/trojan.rs) and [AnyTLS](../../crates/ordonnanz-protocols/src/anytls.rs) encode application credentials. SOCKS and HTTP CONNECT are upstream kinds in the [config model](../../crates/ordonnanz-config/src/model.rs). An actual wrapping transport supplies any negotiated key exchange. | Classify the transport actually used. Cleartext and direct paths provide no Ordonnanz key exchange. An unsupported wrapping path cannot satisfy `require`. |
| Symmetric primitives and protocol derivations | [Core RustCrypto facade](../../crates/ordonnanz-core/src/crypto.rs) provides AES-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, SHA-2, BLAKE2, BLAKE3 and shared KDF/MAC and secret handling. Individual protocol modules still own their wire-specific derivations. | Preserve wire behavior. PQ-02 introduces shared ML-KEM/ML-DSA wrappers with published vectors and secret-handling tests. |
| Rule-set and DNS audit signatures | [ORDR](../../crates/ordonnanz-route/src/ruleset.rs) uses Ed25519 and SHA-256. [DNS audit roots](../../crates/ordonnanz-dns/src/audit.rs) use Ed25519. | PQ-13 and PQ-14 keep v1 readable and identify it as legacy. V2 requires verification of both signatures. |
| Control plane, local agent and privileged IPC | [Control authentication](../../crates/ordonnanz-control/src/auth.rs) uses hashed bearer tokens and cookie-session/CSRF checks. [Agent HTTP](../../crates/ordonnanz-agent/src/http.rs) verifies a dedicated token. [Control transport](../../crates/ordonnanz-control/src/transport.rs) and [Linux helper](../../apps/ordonnanz-helper/src/linux.rs) use OS endpoint permissions and peer identity. Native privileged paths also rely on their OS authorization and signing boundaries. | The control API delegates TLS to its trusted reverse proxy. Local IPC security is owned by OS credentials, permissions and allowed operations. None can inherit tunnel negotiation status. |
| Settings backups, server backups and local profile secrets | [Settings backup](../../crates/ordonnanz-control/src/backup_crypto.rs) offers passphrase encryption with PBKDF2-HMAC-SHA-256 and ChaCha20-Poly1305. [Daemon state](../../apps/ordonnanz-daemon/src/control.rs) and server database backups rely on their file access controls. | Keep optional secret export explicit. Treat local state and unencrypted backups as sensitive. The connection policy cannot protect data at rest. |
| Updates and platform signing | The [desktop updater](../../apps/ordonnanz-desktop/src/updater.rs) checks a pinned Ed25519 release signature and SHA-256 artifact digest. Package signing, notarization and store validation depend on platform trust. | Record these as separate trust systems in delivery evidence. The tunnel migration adds no release or package signature coverage. |

## Consequences

Existing profiles continue to load with the default policy. Users who require hybrid
key exchange need a supported peer and transport on each covered hop. The policy,
status and tip contracts ship with their owning tasks and generated schemas. The ADR
alone introduces no runtime capability. PQ-16 records verification, interop coverage
and external boundaries before any release claim.

## Alternatives considered

Making `require` the default would interrupt existing deployments whose peers cannot
negotiate a hybrid exchange. A single status flag would hide the difference between
key exchange and authentication. Global tip dismissal would prevent users from
choosing which sections still show guidance.
