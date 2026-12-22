# ADR-0005: SQLite is the server control-plane store

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** project maintainers
- **Related:** `60-server-control-plane.md`, tasks CP-01…CP-13

## Context

The server must match a 3x-ui-class panel: inbounds, typed clients, quotas, statistics,
certificates, subscriptions, routing and backups, operated by one person on one host. A
network database adds an operational dependency and a failure mode for a workload of
thousands of rows. Backup correctness, not query throughput, is the constraint that matters.

## Decision

One SQLite database in WAL mode, accessed through `rusqlite` with `refinery` migrations.
Configuration is materialised as immutable *generations*: a mutation writes a new generation,
validates it, and only then makes it current, so every action has a one-command rollback.
Every mutating action appends to an audit log. Backups use `VACUUM INTO` followed by an
integrity check, and a restore drill is a release gate, not a runbook suggestion.

## Consequences

- Backup and restore are provable with SQLite's own primitives.
- A generation rollback is a pointer change, not a re-render of history.
- Horizontal scale-out is out of scope; the server is one host by design.
- Migrations are forward-only with fixtures per step, and the API contract is generated
  from handlers so the panel cannot drift from the server.