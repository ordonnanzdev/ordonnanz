# ADR-0018: Userspace UDP relay for the client TUN

- Status: accepted
- Date: 2026-12-16
- Related: CL-03, CL-04, CL-09, ADR-0013

## Context

The TUN device receives raw IP packets for arbitrary destinations. ADR-0013 introduced
`smoltcp` for stream TCP termination, while leaving UDP termination open. VLESS UDP
associations already exist in the outbound connector (a length-prefixed datagram carried
over the same TCP/XHTTP stream), and the shared `UdpNat` table models bounded five-tuple
mappings, but the flow loop dropped every UDP packet. QUIC, VoIP, gaming and non-port-53
DNS therefore could not leave through the tunnel.

UDP has no handshake or half-close, so smoltcp sockets are unnecessary for a fail-closed
relay: the packet itself carries the complete datagram boundary. The tough parts are
bounded memory under spoofed or churning five-tuples, idle cleanup, checksummed reply
construction for IPv4 and IPv6, and avoiding blocking or unbounded channels in the async
flow loop.

## Decision

- Add `ordonnanz-client-core::datagrams` with a `DatagramTerminator` driven by the same
  `run_flow_loop` ticker as the TCP terminator.
- Parse direct IPv4 and IPv6 UDP packets only (no IP fragmentation, no IPv6 extension
  headers); malformed, fragmented or unsupported packets are dropped.
- Key one association per UDP five-tuple in a bounded map (`max_flows`, separately from
  TCP). Excess or expired mappings are aborted and evicted least-recently-seen first;
  failed dials mark the flow dead so the next packet can retry.
- Extend `FlowDialer` with a default `open_datagram` returning
  `OutboundError::Unsupported`, so existing dialers fail closed without leaking. The real
  `VlessDialer` opens one `connect_vless_udp` association per flow and splits it into
  independent writer/reader halves for concurrent send and receive.
- Bound upload channels (32 datagrams) and queued replies (256 packets); drop newest
  excess rather than growing memory. Replies larger than the configured MTU are dropped.
- Rebuild replies with swapped endpoints, correct IP/UDP lengths and IPv4 header/UDP
  checksums (IPv6 UDP checksums are mandatory) and hash-checked unit tests.
- Expose `udp_idle_secs` on `NetstackConfig` (default 60 seconds); zero is rejected at
  loop startup. Teardown aborts every UDP task and clears queued packets.

## Consequences

- General IPv4/IPv6 UDP flows (including QUIC, gaming and arbitrary DNS) can traverse the
  tunnel on Linux and macOS Network Extension paths through the cached VLESS connector.
- Memory and task count stay bounded under UDP churn; one VLESS association per active
  five-tuple adds transport overhead compared with muxing, which a future mux can amortize.
- IPv4/IPv6 packet fragmentation, IPv6 extension-header walking and multi-queue TUN
  batching remain open; IPv6 TCP termination is handled by the IPv6-enabled smoltcp TCP
  terminator. The engine still fails closed on unsupported shapes instead of leaking them
  outside the tunnel.
