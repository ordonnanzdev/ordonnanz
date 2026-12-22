# ADR-0019: Server outbound registry and egress enforcement

- Status: accepted
- Date: 2026-12-16
- Related: R-07, S-06, ADR-0004

## Context

The server routing policy already modelled per-user rules, egresses (source address,
interface, mark), balancers and named outbound tags, and the control API stored and compiled
the policy into a hot-swappable `ServerRouter`. The engine, however, passed only a source
address to an outbound dialer, ignored the egress interface and mark fields, registered only
a single static `direct` dialer at startup, and could not hot-reload named outbounds after
`PUT /api/v1/routing`.

## Decision

- Extend the persisted routing policy with an `outbounds` array of named direct outbounds:
  `tag`, `kind: "direct"`, and optional fixed `source`, `interface` and `mark`. The tag
  `direct` is reserved and cannot be redefined; duplicate tags, unknown rule/balancer
  references, invalid addresses, invalid interface names and unsupported kinds fail policy
  validation before storage changes.
- Replace the static outbound map on `InboundConfig` with a shared `OutboundRegistry`
  (read-mostly map behind an `RwLock`), looked up per authenticated flow. `serve` builds the
  registry from the stored policy and updates it through a routing hook after a successful
  API save, alongside swapping `HotServerRouter`.
- Change `OutboundDialer::dial` to receive the selected `Egress` value. `DirectDialer` can
  hold fixed egress options for a named outbound and merges per-flow `Egress` overrides field
  by field. The engine treats an unknown direct outbound as fail-closed except for the
  built-in `direct` tag; a missing egress target also rejects.
- Extend transport `TcpOptions` with an interface name. The direct dialer applies source
  bind, interface and mark together on one socket: Linux uses `SO_MARK` and
  `SO_BINDTODEVICE`; macOS uses `IP_BOUND_IF`/`IPV6_BOUND_IF` and rejects marks as
  unsupported; other platforms reject interface/mark. Any option failure closes the dial
  instead of falling back to an unbound socket.
- Keep non-direct proxy outbound kinds out of this change: the control schema accepts only
  `direct` today, and future protocol outbounds can implement the same `OutboundDialer`
  seam via a new ADR.

## Consequences

- Named server outbounds and egress source/interface/mark settings affect real dials, and
  routing updates swap both policy and outbound dialers atomically for new flows.
- Server processes need the platform capability for the requested egress option (for example
  Linux `CAP_NET_RAW`/`CAP_NET_ADMIN`); otherwise dials fail closed with an OS error.
- Interface names and marks are persisted in policy and validated syntactically; their OS
  availability and privilege remain runtime checks.
