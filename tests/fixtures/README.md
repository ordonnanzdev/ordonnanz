# Fixtures

Fixtures are the specification of the checker: `tests/fixtures/configs/<valid|invalid>/<case>.json`
plus the codes the case must produce. They are checked in and immutable — a fixture is
changed only when the behaviour it describes is deliberately changed, and the change is
reviewed as a behaviour change.

| Fixture | Expected |
| --- | --- |
| `configs/valid/minimal.json` | no diagnostics |
| `configs/valid/bypass-iran.json` | no diagnostics |
| `configs/valid/handwritten.ordn` | no diagnostics (comments, block comments, trailing commas) |
| `configs/invalid/dangling-outbound.json` | `ORD3105` |
| `configs/invalid/unsupported-version.json` | `ORD2003` |
| `configs/invalid/unknown-field.json` | `ORD2001` (warning) |
| `configs/invalid/wrong-type.json` | `ORD2007` |
| `configs/invalid/detour-cycle.json` | `ORD3108` |
| `configs/invalid/duplicate-key.ordn` | `ORD1002` with fixes |
| `configs/invalid/unterminated-string.ordn` | `ORD1005` with a fix |
| `configs/invalid/shadowed-rule.json` | `ORD4102` |
| `configs/invalid/unsatisfiable-rule.json` | `ORD4104` |
| `configs/invalid/invalid-route-matchers.json` | `ORD3104` for invalid `domain_regex` and `ip_cidr` |

`tests/fixtures/rulesets/` holds the text rule-sets that `geosite.<tag>.txt` and
`geoip.<tag>.txt` tags resolve to in the `explain` tests, plus `bypass-probes.json`, the
route probes for the audited bypass profile (private/LAN, Iranian domain, Iranian address,
ad/tracker reject and foreign fallback). `freshness/` holds rule-set text and
`<tag>.meta.json` sidecars covering fresh, stale, unsigned and missing metadata.

`tests/fixtures/share-links/vless-reality-xhttp.json` is a synthetic goal-shaped VLESS +
REALITY + XHTTP link with its expected loss report, fed to the importer and CLI import
tests. `tests/fixtures/share-links/schemes.json` holds synthetic trojan, SIP002 ss, vmess and
hysteria2 links with their structured loss snapshots for the fixed-point compatibility tests.

`tests/fixtures/vless/headers.json` holds the golden VLESS v0 request/response header
bytes (domain, IPv4, IPv6, Mux, Rvs, Vision addons) and UDP framing fixtures.

`tests/fixtures/vless/vision.json` pins Vision block bytes for first-prefixed and
continuation blocks, long/short padding, clamping, End/Direct TLS application-data blocks,
and the raw tails passed through after End or Direct.

`tests/fixtures/tls/reality-cert-mldsa65.der` and `reality-cert-ed25519.der` are synthetic
self-signed Ed25519 certificates shaped like the reference REALITY server certificate
(with and without the 0.0 ML-DSA-65 extension); tests replace the signature/extension
bytes with dynamic HMAC and ML-DSA values.

`tests/fixtures/tls/clienthello.json` holds deterministic TLS 1.3 ClientHello bytes for
Chrome/Firefox/Safari profiles and the REALITY-sealed hello (synthetic keys; hybrid
X25519MLKEM768 key share before X25519, session id sealed at offset 39).

`tests/fixtures/xhttp/stream-one.json` holds the golden XHTTP stream-one request and
response heads (Referer `x_padding`, Chrome fetch headers, SSE response, `X-Padding`) and
the upload chunk split used by the transport framing tests.

`tests/fixtures/transports/grpc.json` pins Xray gRPC service-path normalization cases,
`Hunk`/`MultiHunk` protobuf and gRPC frame bytes, and default message/buffer limits.

`tests/fixtures/audit/policy-log.json` is the golden hash-chained policy audit log
(SHA-256 over canonical CBOR) used to pin the chain format.

`tests/fixtures/blocklists/` holds a mixed Hosts/Adblock/domain source with its golden
native artifact (`mixed.txt`, `mixed.native`) and the decision-ladder cases with their policy
(`decisions.json`). `profiles.json` holds acceptance cases for the built-in ads-trackers,
telemetry and opt-in adult profiles, including label-boundary false positives.

`tests/fixtures/dns/cases.json` holds resolver cases (hosts, FakeIP, split rules, empty
fallback, `reject_private`, type filtering and errors) run by `ordonnanz-dns`'s integration
test against a scripted upstream.

`tests/fixtures/dns/doh-bypass.json` holds DoH/DoT bypass policy cases (REFUSED bootstrap
names, DDR probe, enterprise allowlist and opt-in port-443 address blocking).

`tests/fixtures/dns/scoring.json` holds resolver scoring observations, the expected
deterministic ranking and a hysteresis timeline proving no flap before three 15-minute-spaced
wins.

`tests/fixtures/dns/policy-table.json` pins the destination-class table (route action,
resolver class, firewall state and verification) for the split policy engine.

`tests/fixtures/dns/measurement.json` pins the resolver measurement report (samples,
failure rate, nearest-rank p50/p95 RTT, answer consistency, DNSSEC and identity/ECS evidence).
`tests/fixtures/dns/consistency.json` pins DNS exit parity cases (clean, country mismatch,
egress mismatch, identity mismatch and missing-evidence inconclusive).

`tests/fixtures/dns/discovery.json` holds DHCPv4 option 6, DHCPv6 option 23/25 and
resolv.conf discovery inputs with their expected normalized addresses.

`tests/fixtures/accounting/samples.json` holds per-user traffic samples and their expected
raw, hourly and daily accounting export series.
`tests/fixtures/dns/catalog-seed.json` is the resolver catalog seed fixture matching the
bundled seed under `crates/ordonnanz-control/seeds/`.

`tests/fixtures/mkcp/packets.json` pins mKCP Data/ACK/Ping segments, single and
multi-segment FNV-checked packets, and the FNV-1a reference vector.

`tests/fixtures/mux/mux-cool.json` pins Mux.Cool New/Keep/End/KeepAlive frames and XUDP
New/Keep packet layouts.

`tests/fixtures/anytls/protocol.json` pins the default padding scheme and MD5 fingerprint,
the client authentication blob and every AnyTLS v2 session frame (settings, SYN, PSH, FIN,
alert, waste, padding update, SYNACK, heartbeat and server settings).

`tests/fixtures/hysteria2/protocol.json` pins QUIC varint boundary encodings, TCP
request/response frames, UDP datagrams (single- and multi-byte address length), UDP
fragment splits, HTTP/3 authentication headers and status, deterministic padding ranges,
and the Salamander BLAKE2b-256 key/packet vector.

`tests/fixtures/tuic/protocol.json` pins TUIC v5 Authenticate, Connect (domain, IPv4 and
IPv6), Packet (single and both fragments with None address), Dissociate and Heartbeat
commands plus UDP fragment payload splits.

`tests/fixtures/rulesets/binary/` holds synthetically generated binary rule-set fixtures:
`sample.srs` (zlib SRS v5 with succinct domain matcher, keyword list and IPv4/IPv6
ipset), `unsupported.srs`, `bad_version.srs`, Xray protobuf `geosite.dat` and `geoip.dat`
(tags `ir` and `cn`, domain attributes), the Ed25519-signed native `sample.ordr`
container, and `manifest.json` with the expected tags, attributes, CIDRs and public key.

`tests/fixtures/vmess/aead.json` pins the nested-HMAC KDF, auth ID and sealed
request/response header vectors for VMess AEAD.

`tests/fixtures/transports/httpupgrade.json` pins the HTTPUpgrade key/accept vector and
early-write fixture used by its transport tests.

`tests/fixtures/transports/ws-handshake.json` pins the RFC 6455 key/accept vector, SHA-1
test vector and early-data base64url header used by the WebSocket transport tests.

`tests/fixtures/agentic/evaluation.json` holds the scripted selector/evidence scenarios
scored by `ordennanz-mcp --eval`.

`tests/fixtures/agentic/mcp-tools.json` pins the MCP `tools/list` schemas for
`profile.plan`, `profile.validate`, `profile.apply` and `verify.run`.

`tests/fixtures/cli/help.txt` and `tests/fixtures/cli/version.txt` pin the CLI command
tree and version output snapshots.

`tests/fixtures/daemon/control-api.json` pins the daemon control socket endpoint schema,
socket mode and error envelope; `ordonnanz-control` tests keep it in sync with `ENDPOINTS`.

Daemon hot-reload coverage lives in `apps/ordonnanz-daemon/src/reload.rs` unit tests and
the Linux end-to-end `profile_file_hot_reload_swaps_and_rolls_back_live` helper test, using
synthetic profiles only.

The server routing policy integration test drives `/api/v1/routing` JSON documents in
`apps/ordonnanz-server/tests/routing.rs`; synthetic policies use only `direct`, `reject` and
named egresses with no credentials.

`tests/fixtures/agentic/kb-seed.json` mirrors the bundled agent knowledge-base seed;
its provenance, uniqueness and FTS index behaviour are asserted by control-crate tests.

`tests/fixtures/compat/canonical.json` is the compatibility canonical-model round-trip
fixture (Xray-style endpoint, REALITY/XHTTP security/transport, DNS and loss report).
`tests/fixtures/compat/singbox.json`, `xray.json` and `wg-quick.conf` are synthetic
compatibility importer fixtures with their expected losses and inert-hook handling.

`tests/fixtures/profiles/trojan.json` is a subscription profile that round-trips through
`ordonnanz-client-core`'s profile model.

`tests/fixtures/subscriptions/provider.json` is a provider body whose profiles are
reconciled by the subscription group tests against a scripted conditional provider.

`tests/fixtures/logs/redaction.json` holds synthetic log lines with UUIDs, credential
fields, headers, long token material and expected redacted output for the redaction pass.

`tests/fixtures/events/stream.jsonl` is a monitoring event stream that round-trips through
`ordonnanz-observe` and exercises every counter. `tests/fixtures/events/spans.json` holds
per-flow tracing spans and their milestone steps for deterministic NDJSON export.

`tests/fixtures/traces/` holds the byte-for-byte expected output of `ordonnanz explain`
for `configs/valid/routing.json`: `routing-domain.json` (exact domain hit) and
`routing-ip.json` (address-stage hit).

The corpus runner is `crates/ordonnanz-config/tests/corpus.rs`. When the lossless JSONC
parser lands (`C-02`), each valid fixture also becomes a round-trip fixture: parse, print and
compare bytes.

Never put real user traffic, real keys or real hostnames in a fixture. Captures are synthetic
or redacted.