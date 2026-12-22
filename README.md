# ordonnanz

A sovereign VPN client and server core, written from scratch in Rust: native protocol
codecs, one routing and DNS engine shared by both sides, a control plane on SQLite, a
configuration checker with a language server, and an MCP layer that can plan, validate,
apply and verify a profile without putting a model anywhere near the data plane.

**Status: working core across the workspace.** The repository contains the protocol
codecs and transports, routing/DNS engine, client flow loop (TCP plus bounded IPv4/IPv6 UDP
relay), helper/daemon, SQLite control plane and panel, Tauri/React desktop with native macOS
Network Extension bridge, mobile bindings/apps and MCP layer. `cargo xtask check --strict`
is the local gate; signed macOS release artifacts, store builds and reference-oracle
interop runs remain environment/credential gated and are tracked in `docs/book`.

The build plan is `examples/specs/full-core-spec/85-implementation-blueprint.md`; the
phase order is `84-roadmap.md` and the atomic tasks are `87-task-catalog.md`.

## Desktop setup

Choose a package on [Downloads](https://ordonnanzdev.github.io/download) and
[verify it before installing](docs/book/src/install.md). On Linux, run
`python3 packaging/linux/install.py --detect` from this checkout to identify
the package type offline. On [first launch](docs/book/src/first-session.md),
check which apps the suggested mode covers before accepting it. Setup leaves
the VPN disconnected.

Already running a desktop TUN? Check [Live Update](docs/book/src/desktop-distribution.md#live-update)
before opening a downloaded installer. A manual install cannot start the handoff.

For slow requests after connecting, check [connection reuse](docs/book/src/desktop.md#reusing-tunnel-connections)
and [service timings](docs/book/src/troubleshooting.md#slow-first-request-or-repeated-tls-setup).
[Optimizer](docs/book/src/gaming.md) explains how to compare one download endpoint
without changing the game's route.

[Supported games](docs/book/src/gaming.md#supported-games) and [supported applications](docs/book/src/gaming.md#supported-applications) show the catalogue and [icon sources](docs/book/src/gaming.md#icon-sources).
See [browser detection lists](docs/book/src/gaming.md#browser-detection-lists)
to interpret GeoSite matches and GeoIP estimates.

## Workspace checkout

Clone the workspace with its documentation, website and editor integrations. The
workspace contains the Rust core, apps, build tools and packaging.

```bash
git clone --recurse-submodules https://github.com/ordonnanzdev/ordonnanz.git
cd ordonnanz
```

After pulling, run `git submodule update --init --recursive` to match the workspace
revision.

## Build

```bash
cargo xtask check          # fmt + clippy + tests + generated-artifact drift + layering
cargo xtask check --strict # same, but fails when cargo-deny is not installed (CI)
cargo xtask build          # cargo build wrapped with automatic build-artifact cleanup
cargo xtask clean --dry-run # preview removal of target/ and regenerable build outputs
```

Requirements: the toolchain pinned in `rust-toolchain.toml` (1.98.0, components rustfmt
and clippy). MSRV is 1.87, raised from 1.85 by the fix for RUSTSEC-2026-0385 in a crypto
dependency. `Cargo.lock` is committed and CI builds with `--locked`.

## Use

```bash
cargo run -p ordonnanz-cli -- check spec/schema/examples/minimal.json
cargo run -p ordonnanz-cli -- check profile.json --format json
cargo run -p ordonnanz-cli -- check profile.json --format sarif
cargo run -p ordonnanz-cli -- template            # list the shipped profiles
cargo run -p ordonnanz-cli -- template bypass > profile.ordn
cargo run -p ordonnanz-cli -- fmt profile.ordn --check
cargo run -p ordonnanz-cli -- migrate profile.ordn --check
cargo run -p ordonnanz-cli -- explain profile.ordn --domain cdn.example.ir --port 443
cargo run -p ordonnanz-cli -- lsp                    # language server for editors
cargo run -p ordonnanz-cli -- version
```

`check` exits `0` when the profile has no error, `1` when it has at least one error, and
`2` when the file cannot be read. Diagnostics carry stable `ORD` codes, a JSON Pointer and
a severity; the JSON report is byte-identical across machines.

## Documentation

Start at [`docs/README.md`](docs/README.md). Key entry points:

- [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md) — implemented layers, components,
  entry points, paths, APIs and verification limits from infrastructure to UI
- [`docs/FLOWS.md`](docs/FLOWS.md) — end-to-end flows for startup, imports, connect/
  probes/teardown, routing, DNS, traffic visibility, server API and UI navigation
- [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) — why the core is owned Rust, why
  existing cores are not embedded, and what compatibility does and does not mean
- [`docs/DECISIONS.md`](docs/DECISIONS.md) — ADR digest, supersession map and open/deferred
  decisions
- [`docs/UI-MAP.md`](docs/UI-MAP.md) — desktop screens, hash routes, modals, APIs and tests
- [`docs/book/src/SUMMARY.md`](docs/book/src/SUMMARY.md) — operator and developer book
- [`website/README.md`](website/README.md) — Docusaurus documentation site with
  tutorials, blog, releases/downloads, `/agents` portal, generated `llms.txt` and the
  GitHub Pages deployment (`https://ordonnanzdev.github.io/`)

## Repository map

| Path | What lives there |
| --- | --- |
| `crates/` | Libraries: core vocabulary, config, protocols, transports, routing, DNS, client and server engines, control API, LSP, platform, IPC, observability, MCP, testkit |
| `apps/` | Composition roots: `ordonnanz` (CLI), `ordonnanzd` (daemon), `ordonnanz-helper`, `ordonnanz-server`, `ordonnanz-desktop` (Tauri 2 host), `ordonnanz-mcp` and `ordonnanz-bindgen` |
| `ui/` | Panel (`ui/panel`), desktop webview (`ui/desktop`), generated API types and design tokens |
| `bindings/` | Generated UniFFI Kotlin/Swift bindings and the Android (Compose) and iOS (SwiftUI) apps |
| `editors/` | VS Code thin client and Neovim LSP configuration |
| `tools/xtask/` | Codegen, checks, layering enforcement and release verification |
| `spec/` | Generated JSON Schemas, OpenAPI document and architecture decision records |
| `docs/book/` | Operator and developer guide (mdBook source) |
| `website/` | Docusaurus documentation site (GitHub Pages): landing, docs sync, tutorials, blog, releases, agents, `llms.txt` |
| `skills/` | Project agent procedure skill (`skills/ordonnanz-agent`) |
| `tests/` | Fixtures, network-namespace/Linux container scripts, conformance oracles (CI only) |
| `fuzz/` | cargo-fuzz targets for JSONC and protocol frames |
| `examples/specs/` | The research dossier this project is built from (read-only reference) |

Dependency arrows point inward: codecs and transports know nothing about routing, the
client and server cores never depend on each other, and only apps choose a platform
implementation. `cargo xtask check` enforces every edge it can prove from
`cargo metadata` and fails on an environment read inside `crates/`.

## Generated artifacts

`spec/schema/*.schema.json` (plus the committed example), `spec/openapi/openapi.json`,
`ui/tokens/dist/tokens.css` and `bindings/generated/*` are generated and committed. Change
the source, run `cargo xtask schema|openapi|tokens|bindings`, and commit the result; CI
fails on drift.

## Non-negotiables

1. No foreign core on the shipping path; reference binaries live only in the conformance
   test crate.
2. Fail closed: no verified tunnel means no traffic.
3. Configuration is data: validated into a typed value before it can be applied, with
   unknown fields preserved.
4. One engine, two dialects: client and server share codecs, routing and DNS.
5. Every generated artifact is committed and diffed in CI.
6. A protocol claim is sourced, either by a specification link or a pinned source path.
7. Every mutating control action is audited and reversible.
8. No secret in a log, an error message or a crash report.

## Licence

Copyright © 2026 Ordonnanz and contributors. Licensed under
[AGPL-3.0-or-later](LICENSE). The software comes without warranty to the
extent permitted by law. See [NOTICE](NOTICE) and sections 15–17 of the
license for details. Third-party terms still apply.
