# ADR-0009: `ordonnanz-config` depends on `ordonnanz-route` for analysis

- **Status:** accepted
- **Date:** 2026-12-15
- **Deciders:** project maintainers
- **Related:** `67-config-checker-and-lsp.md`, `66-routing-and-rule-sets.md`, task C-12

## Context

The checker's most valuable diagnostics are routing and leak findings (`ORD4xxx`,
`ORD5xxx`). Producing them means evaluating the same routing rules the engine will evaluate:
"this rule sends `.ir` direct, and the resolver for `.ir` leaves through the tunnel" is a
leak only if the matcher agrees with the data plane. A second, simplified matcher inside
`ordonnanz-config` would drift, and the drift would show up exactly when a user is debugging
a leak.

The repository rule said `ordonnanz-config` must not depend on `ordonnanz-route`, because
configuration conceptually sits above the engines. That rule was written to stop policy from
leaking into codecs, not to forbid analysis reusing the matcher.

## Decision

`ordonnanz-config` may depend on `ordonnanz-route`. `ordonnanz-route` still may not depend on
`ordonnanz-config`, and no other edge changes: the matcher stays free of configuration,
schema and diagnostics types.

## Consequences

- The checker imports the actual compiled matcher, so `check`, `explain` and the future data
  plane answer with one implementation.
- The layering check gains one allowed edge and keeps every inversion forbidden.
- `ordonnanz-route` must stay free of `ordnanz-config` types, otherwise the cycle appears and
  the layering check fails.