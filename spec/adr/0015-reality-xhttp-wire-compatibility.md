# ADR-0015: REALITY/XHTTP client wire compatibility with Xray

- Status: accepted
- Date: 2026-12-16
- Supersedes: none
- Related: ADR-0011, ADR-0012, goal `connect-reality-xhttp`

## Context

The VLESS/REALITY/XHTTP client had loopback mock coverage but no interop run against the
pinned Xray-core reference (commit `919d0ae`, Xray 26.11.9, with the pinned REALITY fork).
Connecting the provided REALITY+XHTTP profile and diffing a captured Xray client ClientHello
exposed wire-level mismatches that mocks could not see:

1. Xray selects **HTTP/2** for XHTTP stream-one whenever REALITY (or default TLS) is in use;
   its HTTP/1.1 path is for plaintext only. Our stream-one dialer used HTTP/1.1 chunked
   bodies with REALITY, which the reference server did not dispatch.
2. Our ClientHello `compress_certificate` extension wrote the number of algorithms (1)
   where RFC 8879 writes the **byte length** of the scheme list (2), which Go's TLS stack
   rejected with a decode_error alert.
3. Our VLESS/Mux.Cool/XUDP address codec reused SOCKS5 type bytes (3=domain, 4=IPv6).
   Xray's protocol address types are 1=IPv4, **2=domain, 3=IPv6**. IPv4 accidentally
   matched, hiding the bug; domain targets were rejected as invalid request addresses.
4. Xray's VLESS server buffers its response header and flushes it with the first response
   payload. Waiting for the response header before sending uplink data deadlocks; the
   client must send the request header/body first and read the response header lazily.

Separately, `LinuxTun` wrapped the non-seekable TUN fd in `tokio::fs::File`, whose
buffered write path calls `seek` and failed with `ESPIPE` once packets had been read;
real TUN I/O now uses nonblocking `AsyncFd` readiness plus raw `read`/`write`.

## Decision

Adopt these Xray-compatible wire behaviors as the client contract:

- **XHTTP over REALITY/TLS uses HTTP/2 stream-one** (`open_h2_stream_one`): `:method POST`,
  normalized path, `:authority` from explicit host override or TLS/REALITY `server_name`
  (matching Xray's default), Chrome-shaped headers including the `Referer` `x_padding`
  query, and bidirectional `h2` DATA streams with flow-control-driven writes and capacity
  release on reads. TLS ALPN offers `h2`, `http/1.1` as in the default fingerprint.
  Plaintext non-TLS XHTTP keeps the HTTP/1.1 chunked implementation for local codec tests
  and explicit mode `stream-one`.
- **VLESS/Mux/XUDP address framing** uses type 1 IPv4, 2 domain, 3 IPv6 in
  `address::encode_port_then_address`/`decode_port_then_address`; SOCKS5 framing for
  Shadowsocks/Trojan stays 1/3/4. Pinned VLESS and Mux fixtures were corrected to the
  reference bytes.
- **VLESS response headers are read lazily** on the first read of
  `VlessClientStream`, so writes (request payload, STUN datagram) can precede the response
  header as with Xray's outbound.
- **ClientHello structure** keeps the browser-shaped TLS 1.3 fields validated against
  Xray: cipher suites, supported groups with `X25519MLKEM768` before optional `X25519`,
  key-share order, signature schemes including ML-DSA-65, SNI, ALPN, and corrected
  `compress_certificate`.

### Accepted byte differences

Our handshake bytes are **not byte-identical** to the captured Xray/uTLS Chrome
ClientHello for this profile. The differences are accepted and recorded here:

- Per-connection randomness, ML-KEM-768 encapsulation key, X25519 key shares and the
  sealed REALITY session ID necessarily differ on every connection.
- Pinned uTLS Chrome also sends an ECH/encrypted-client-hello extension (0xfe0d), extra
  GREASE/internal extensions (including 0xca34/0xaaaa), and its own randomized extension
  order. Our profile omits those optional extensions and uses its deterministic Chrome
  extension shuffle. In one capture the reference hello was 1921 bytes and ours 1547 bytes.
- These differences do not affect the fields REALITY authentication and the TLS 1.3
  handshake rely on; the pinned Xray server accepted our hello, logged matching client
  version/short id/time, completed TLS 1.3 with ML-DSA-65 certificate verification, and
  carried VLESS/XHTTP TCP and UDP traffic. The conformance gate therefore records
  structural parity and live interop rather than byte equality; claiming uTLS byte parity
  would require implementing ECH/Trust-Anchors-shaped extension bodies.

## Consequences

- The client interoperates with Xray 26.11.9 for REALITY/XHTTP stream-one over TCP and UDP
  (STUN, DNS-over-VLESS-UDP, and TCP flows), and the daemon can satisfy all leak invariants
  against the provided profile. Live evidence is in `docs/goals/connect-reality-xhttp.md`.
- Two address codecs coexist deliberately: SOCKS5 in `address::encode/decode` and
  VLESS-style in `encode_port_then_address`/`decode_port_then_address`; tests assert the type
  bytes so they cannot be conflated again.
- XHTTP has both HTTP/2 and HTTP/1.1 codecs; only the HTTP/2 path is used with REALITY.
- No credentials or profile values are stored in fixtures, ADRs or device tests; the live
  run used the locally imported profile and local/probe endpoints only.
