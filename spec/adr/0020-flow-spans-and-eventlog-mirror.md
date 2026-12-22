# ADR-0020: Bounded flow-span observation and daemon EventLog mirroring

- Status: accepted
- Date: 2026-12-16
- Related: O-02, O-04, O-05

## Context

The observation crate already defined deterministic per-flow `FlowSpan` records,
`SpanRecorder` bounds and an `EventLog`, but neither was connected to the daemon flow path
or control socket. The client flow loop knew only its own dialers and had no dependency on
`ordonnanz-observe`, while the daemon kept a simple `EventEntry` window for `/v1/events`
and a separate `EventLog` used only for state transitions.

## Decision

- Add `FlowObserver` to `ordonnanz-client-core` with only `opened` and `closed` lifecycle
  callbacks (flow id, five-tuple, byte counters, short reason). The flow loop calls it from
  `TcpTerminator` and `DatagramTerminator` only; no payload, URL or credential is exposed.
- Namespace span ids in one flow loop by transport: TCP uses the raw `FlowId`, UDP sets the
  high bit and allocates monotonically so TCP and UDP spans cannot collide.
- Add daemon `SpanStore` with a 512-completed-span `SpanRecorder`; active spans are bounded
  by the flow table limits. Observers record `SpanMetadata.resolved_target` and a `Dial`
  milestone on open and `Close` with bytes/reason on close/teardown.
- Wire observers through the Network Extension session and Linux help/TUN session, then
  expose bounded bounded data through `GET /v1/spans` and snapshot NDJSON
  `GET /v1/stream/spans` (bounded `interval_ms` and `limit`, no retention across restart).
- Extend `ordonnanz_observe::Event` with `daemon { kind, detail }` and a cumulative
  `daemon_events` counter (serde-defaulted for old persisted state). Every daemon
  `push_event` simultaneously appends `EventEntry` to the existing UI window and a
  matching `Event::Daemon` record to the persisted `EventLog` with the same timestamp, so
  `/v1/events`, `/v1/stream/events` and monitoring counters observe the same daemon events.
- Keep payloads and credentials out of all spans/events; only the destination endpoint and
  redacted control details are recorded.

## Consequences

- Operators can query bounded active/completed flow spans from the control socket and
  stream snapshots; the UI event feed remains wire-compatible while EventLog now mirrors
  daemon events.
- Span data is in-memory and clears on daemon restart; complete payload-level tracing and
  server-engine span emission beyond existing flow/event seams remain future work.
- Monitoring event schema is regenerated with the daemon variant; old persisted event logs
  deserialize with zero `daemon_events`.
