# ADR-0010: Bundled SQLite with an in-tree migration runner

- **Status:** accepted
- **Date:** 2026-12-15
- **Deciders:** project maintainers
- **Related:** `60-server-control-plane.md`, `spec/adr/0005-sqlite-control-plane.md`, task CP-01

## Context

ADR-0005 chose SQLite for the control plane. Two implementation details were still open:
where SQLite comes from, and how migrations run.

The dependency list named `rusqlite` with the `bundled` feature and `refinery` for
migrations. Bundling means the C amalgamation is compiled into the binary, which is the only
way to ship a self-contained server — but it also means a C compiler is required for every
target, including musl.

## Decision

- `rusqlite` with the `bundled` feature. The server binary carries its own SQLite.
- Migrations are a small in-tree runner: an ordered table of `(version, up, down)` steps
  recorded in `schema_migrations`, each applied in a transaction. `refinery` would add a
  dependency and a second migration format for one table of SQL.
- The store is excluded from the Android target with a target-gated dependency: the server is
  not an Android artifact, and the mobile build must not need a cross C toolchain.
- musl builds are verified with a C toolchain in the Linux container and in CI: `musl-gcc`
  for x86_64 and `cross` for aarch64.

## Consequences

- A release artifact has no SQLite dependency on the host; a packaging bug cannot change the
  database engine underneath a user's data.
- `cargo check --target *-musl` needs a C compiler on the host. That is stated in AGENTS.md
  and proved in the container and CI rather than assumed on a laptop.
- Rolling back a migration drops data. The runner reverts the newest step only, and the
  backup/restore gate (`CP-08`, `CP-09`) is the safety net, not the runner.
- If SQLite ever needs to be shared with another process (a panel daemon, a second server
  instance), the bundled build becomes a constraint; SQLite's WAL handles the common case of
  one writer and many readers.