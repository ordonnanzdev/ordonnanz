# ADR-0016: Tauri 2 + React 19 desktop client

- Status: accepted
- Date: 2026-12-16
- Related: UI-01, `docs/specs/desktop-client/specs.md`, ADR-0002

## Context

The desktop client needs a native tray/window shell, typed Rust bridge to the daemon Unix
socket, deep links, packaged updates and macOS Network Extension coordination without
turning the UI into another privileged core. Alternatives considered: Dioxus/Rust-native
UI (fewer languages but weaker webview/accessibility/ecosystem parity and less reuse of
`ui/panel` React conventions) and a plain webview/Electron-style shell (heavier runtime,
less typed Rust host). The repository already has a React 19 + TypeScript + Vite panel and
design tokens, and the daemon owns all tunnel state.

## Decision

Build `apps/ordonnanz-desktop` as **Tauri 2** (Rust host) plus **React 19 + TypeScript +
Vite** in `ui/desktop`, with least-privilege capabilities exposing only named bridge
commands, a strict CSP, no shell/filesystem/http plugins, and `ordonnanz-control::daemon::
DaemonClient` as the sole daemon transport. The webview never owns tunnel credentials or
privileged operations. macOS Network Extension/provider work stays in a signed extension
(UI-32..UI-34); Tauri communicates through the daemon/helper protocol. Every desktop
distribution embeds its runtime core beside the desktop host (macOS app bundle, Linux
distro package, and the future Windows installer) and installs/removes the runtime service
with the desktop package, rather than requiring a separately installed core.

## Consequences

- Reuses the existing React/Vite/TypeScript and token pipeline and gives a typed Rust
  boundary for validation/redaction.
- Adds Tauri/WebKit system build prerequisites (Linux webkit2gtk/gtk3; macOS WebKit) and
  requires host clippy/build checks to keep `cargo xtask check --strict` green.
- Desktop packaging/updating and OS system-proxy integration are separate reviewed cards;
  the UI must show honest capability flags for unimplemented platforms.
