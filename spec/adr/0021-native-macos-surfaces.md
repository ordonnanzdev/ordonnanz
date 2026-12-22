# ADR-0021: WidgetKit widgets, Control Center controls and App Intents for macOS

- **Status:** accepted
- **Date:** 2026-12-17
- **Deciders:** ordonnanz maintainers
- **Related:** UI-50..UI-55, ADR-0016, `docs/specs/desktop-client/specs.md`, `docs/book/src/desktop.md`

## Context

The desktop host is a Tauri 2 Rust binary with a React webview (`apps/ordonnanz-desktop`).
It already owns a tray icon and coordinates a user-space `ordonnanzd` through a typed bridge
(`apps/ordonnanz-desktop/src/bridge.rs`). Native macOS surfaces add two new UIKit/AppKit
style entry points outside the webview: WidgetKit widgets on the desktop and in Notification
Center, and WidgetKit controls in Control Center or as menu bar items (macOS 26+). Both use
App Intents for actions and share the macOS version compatibility requirement recorded on the
board (UI-50..UI-55).

Constraints from Apple's documentation and a local spike (macOS 27.2.1, Xcode 27.3, Swift
6.4.4, current SDK MacOSX27.3):

- App baseline in `tauri.conf.json` is `minimumSystemVersion = 12.0`.
- WidgetKit exists on macOS 11+, but desktop widgets and interactive widget buttons/toggles
  (`Button(intent:)`, `containerBackground`, App Intents) require macOS 14+.
- Control Center and menu bar controls use `ControlWidgetButton`, `ControlWidgetToggle`,
  `ControlCenter`, `StaticControlConfiguration` and `AppIntentControlConfiguration`, all
  annotated macOS 26.0+.
- App Intents framework itself is macOS 13+; `openAppWhenRun` is macOS 13+;
  `AppIntent.supportedModes` is macOS 26+; `allowedExecutionTargets` is macOS 27+. Support
  for macOS 14 must not depend on the macOS 26/27 properties.
- A widget extension is a sandboxed app extension (`com.apple.widgetkit-extension`) embedded
  under `Contents/PlugIns`. It must be launched once from an installed app before WidgetKit
  lists it in the gallery. Interactions run App Intents; App Intents metadata must be extracted
  into `Contents/Resources/Metadata.appintents` via `appintentsmetadataprocessor`.
- A local spike proved a single extension with deployment target macOS 14.0 can contain a
  `Widget` plus an `@available(macOS 26.0, *)` `ControlWidget` selected conditionally inside
  `WidgetBundle` (`if #available(macOS 26.0, *)`), and that direct `swiftc` compilation plus
  `appintentsmetadataprocessor` produces `extract.actionsdata` without an Xcode project.

## Decision

1. **One sandboxed WidgetKit extension** `OrdonnanzWidgets.appex` (bundle id
   `org.ordonnanz.desktop.widgets`, embedded at `Contents/PlugIns/OrdonnanzWidgets.appex`)
   with deployment target **macOS 14.0**. It exposes:
   - a WidgetKit connection widget for desktop and Notification Center (UI-53);
   - a Control Center / menu bar control guarded by `@available(macOS 26.0, *)` and included
     conditionally in `WidgetBundle` (UI-54).

   The app keeps its macOS 12.0 baseline. On macOS 12-13 users keep the window/tray/deep-link
   flows and the widget extension is not offered; the app bundle still launches. The extension
   itself is compiled with `-target <arch>-apple-macos14.0` and all newer APIs are guarded with
   `@available` / `if #available`. Host Swift code that uses WidgetKit is compiled for
   `<arch>-apple-macos12.0` with availability guards (WidgetKit is macOS 11+, ControlCenter
   calls require `if #available(macOS 26.0, *)`).

2. **Shared data transport:** until a provisioned App Group is wired into the release profile
   (tracked by UI-55/UI-48), the host writes a bounded JSON status snapshot and reads command
   files in the extension's data container:

   `~/Library/Containers/org.ordonnanz.desktop.widgets/Data/Library/Application Support/org.ordonnanz.desktop/native-surfaces/`

   The sandboxed extension resolves the same directory through its own `NSHomeDirectory()`.
   `ORDONNANZ_NATIVE_SURFACES_DIR` can override the host path for tests/dev. The directory
   holds only:
   - `status.json` (schema version 1, <= 8 KiB): non-secret state, bounded profile display name,
     generation, bounded redacted error code/message, host-running flag, stale threshold;
   - `commands/*.json` (schema version 1, <= 4 KiB): one of `connect`, `disconnect`, `toggle`
     with a bounded request id and timestamp.

   The snapshot also carries the non-secret widget/control preferences from daemon settings
   `native_surfaces` (`target_profile`, `allow_actions`, `show_profile_name`,
   `refresh_minutes`), which the desktop Settings screen edits and the host validates when
   executing commands.

   No credentials, UUIDs, keys, subscription URLs, packet data or DNS queries cross this
   boundary. The host creates files atomically with private permissions; the extension writes
   command files atomically and never logs payloads.

   The small widget reads a separate private `profile-groups.json` index (up to
   256 KiB and 2,048 valid input rows) when profile visibility and widget
   actions are enabled. The extension stores its shared page and group in
   `small-picker.json`. Group navigation and manual refresh issue no VPN command.

3. **Actions:** connection intents write command files and return
   immediately. The Tauri host runs a background worker that polls the daemon status, writes
   `status.json`, processes command files using the existing typed `DesktopBridge` (timeout,
   cancellation, redaction), and calls WidgetKit/ControlCenter reload APIs through a small C ABI
   Swift host bridge. If the host is not running or the snapshot is stale, the extension shows
   an honest stale/unavailable state and does not report success; macOS 12-13 fall back to tray
   and window flows. Live widget installation requires the built app in `/Applications` and a
   first launch (documented in the extension README).

4. **Build:** `apps/ordonnanz-desktop/build.rs` compiles the extension with `swiftc`
   (`-parse-as-library -application-extension -whole-module-optimization -emit-const-values`),
   links with `-Xlinker -e -Xlinker _NSExtensionMain`, runs `appintentsmetadataprocessor` to
   emit `Metadata.appintents/extract.actionsdata`, stages
   `macos/Widgets/.build/OrdonnanzWidgets.appex`, signs it ad-hoc (or with a configured
   identity), and Tauri embeds it via `bundle.macOS.files`. `build.rs` also builds
   `SurfaceBridge.swift` for the app-side reload C ABI. If full Xcode tools are unavailable the
   extension build is skipped with a warning so `cargo check/test` remains usable; packaging
   the app then requires Xcode (documented prerequisite).

## Consequences

- Desktop, Notification Center, and macOS 26+ Control Center/menu bar surfaces share one
  sandboxed extension, one snapshot schema and one action queue; status/action validation has
  a single non-secret boundary.
- The host must be running for live status and commands; when it exits, the snapshot becomes
  stale/unavailable and widgets/controls say so instead of showing a stale connected state.
  A launchd/background helper for app-closed actions is not introduced by this ADR.
- macOS 12-13 users do not get widgets/controls; they keep the existing app/tray. macOS 14-25
  get the widget; Control Center/menu bar controls require macOS 26+.
- The extension needs full Xcode tooling (metadata processor) at packaging time; local
  `cargo check/test` stays green without it. Older-OS runtime behavior (12/13/14/15) still
  needs verification on those OS versions when available; macOS 27 host verification alone
  does not prove them.
- WidgetKit budget limits apply: snapshot changes reload through WidgetKit/ControlCenter
  reload APIs with change detection, and timelines use a conservative (`.after` ~15 min)
  policy rather than polling.

## Addendum (UI-51): shared action layer and headless execution

The action layer now lives in `apps/ordonnanz-desktop/macos/Shared/Sources/NativeSurfaceActions.swift`
and is compiled into the WidgetKit extension with `macos/Widgets/Sources/*.swift`; enqueue
failures throw a visible action error instead of reporting success. The authority for
status/actions remains the bounded snapshot, command queue and pending file.

Headless background execution is implemented with a per-user LaunchAgent
(`org.ordonnanz.desktop.surfaces`) installed and bootstrapped when the executable runs from
an `.app/Contents/MacOS` bundle. The agent runs `ordonnanz-desktop
--native-surfaces-agent`: it shares an owner-only `worker.lock` with the desktop host so
exactly one worker writes snapshots/processes commands, takes over when the host quits,
supervises the daemon core (spawning/attaching through `CoreSupervisor`) and keeps
refreshing status and reloading WidgetKit/Control Center while the GUI is closed. The
desktop host keeps its embedded worker fallback when the launchd job cannot be installed
or loaded, and keeps the core alive on exit while the agent is active. App-closed actions
therefore work without weakening the stale/unavailable fail-closed behavior: if neither
worker is alive the snapshot goes stale and intents fail rather than claiming success.

## Alternatives considered

- **Separate widget and control extensions** with deployment targets 14.0 and 26.0. Rejected
  for now because the spike showed one extension can compile with an availability-guarded
  `ControlWidget` in `WidgetBundle`; splitting remains the fallback if a future SDK rejects
  conditional bundles or if release signing requires it.
- **App-group container transport as the only transport.** Rejected for the local/unsigned
  work because an App Group container needs a provisioning profile for the sandboxed extension
  on macOS; the widget container works for ad-hoc/Developer ID with a non-sandboxed host. The
  schema and path resolver are isolated so UI-55 can add the app-group transport with the
  release provisioning profile.
- **Putting all App Intents in the app bundle and launching the app for actions.** Rejected
  for the first slice because the Tauri host currently shows its window in setup and a
  background launch path without UI would still need the launchd/helper lifecycle; command
  files through the existing host worker avoid new process privileges and work while the tray
  app is running. The ADR leaves room for a future background helper/App Intents-owned target.
- **Using a sidecar XcodeGen project or third-party widget plugin.** Rejected for now: the
  repo already compiles Swift from `build.rs` and avoids new build-time dependencies; the
  spike proved direct `swiftc` + `appintentsmetadataprocessor` works. A sidecar project
  remains an option if App Intents metadata extraction needs Xcode's full build system later.
- **macOS 11+ Notification Center widgets with a macOS 11/12 deployment target.** Rejected
  because interactive desktop widgets need macOS 14 APIs and adding unguarded legacy widget
  code paths would expand the compatibility surface without the requested interactive
  behavior; macOS 12-13 keeps the tray/app fallback.
