# ADR-0003: Configuration is schema-first JSONC, and the schema is generated

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** project maintainers
- **Related:** `67-config-checker-and-lsp.md`, tasks C-01…C-10

## Context

Four producers write configuration (a human editor, the panel, an MCP agent, an importer)
and five consumers read it (core, CLI, LSP, GUI preview, playground). A bespoke DSL gives
the best diagnostics and costs a formatter plus a grammar per editor. YAML makes "what I
read" differ from "what the core parsed". Strict JSON loses the comments a human needs on a
routing rule.

## Decision

JSON with `//` and `/* */` comments and trailing commas (JSONC, extension `.ordn`) is the
one canonical format, parsed into a lossless concrete syntax tree so comments and unknown
fields survive a read-modify-write. The JSON Schema 2020-12 document is generated from the
Rust types with `schemars`, committed under `spec/schema/`, and is the single source for
editor completion, hover text and validation.

This milestone accepts **strict JSON only**; the lossless parser is task `C-02`. Config
values that cannot be validated into the typed model never reach a data plane.

## Consequences

- One schema serves five consumers; a field's doc comment is its documentation and its
  hover text.
- Unknown fields are preserved and reported, never silently dropped.
- JSONC is not a standard, so the project owns the grammar, publishes it and ships a
  conformance corpus.
- Deterministic diagnostics (no timestamps, no absolute paths) make snapshot tests
  possible.