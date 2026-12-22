# ADR-0002: One workspace, six layers, thin apps

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** project maintainers
- **Related:** `12-repository-layout.md`, task F-01

## Context

The product splits into a client and a server, but shared code — frame parsing, identifiers,
the rule model, DNS policy — has no home in a four-folder layout (`client/`, `server/`,
`client-core/`, `server-core/`). Copying shared code into both cores produces two dialects
of one protocol. A second problem is privilege: the CLI, the daemon, the privileged helper
and the server have different lifecycles and must ship separately, and the CLI must build
without a GUI toolkit.

## Decision

One Cargo workspace with dependency arrows pointing at `ordonnanz-core`:
`core <- protocols <- transport`, with `route`, `dns`, `client-core`, `server-core`,
`config`, `control`, `observe`, `ipc` and `platform` layered above, and `apps/*` as the only
composition roots. Codecs never depend on routing; the client and server cores never depend
on each other; only apps choose a concrete platform.

The rules are enforced by `cargo xtask check`, which reads `cargo metadata` and scans
`crates/` for environment reads.

## Consequences

- A codec cannot absorb routing policy, because the build refuses the edge.
- Tests stay hermetic: crate code cannot read the environment, so configuration is always
  passed in.
- Cross-core changes go through a lower crate, which is slower to write and impossible to
  get subtly wrong.
- `cargo metadata` cannot see module-level violations; review still enforces those.