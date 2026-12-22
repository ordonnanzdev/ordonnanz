# macOS WidgetKit surfaces

`OrdonnanzWidgets.appex` is a sandboxed WidgetKit extension embedded by Tauri at
`Contents/PlugIns/OrdonnanzWidgets.appex`.

- **Widget** (macOS 14+): desktop and Notification Center status in small, medium and large
  families with a live relative "Updated …" timer, current profile, session and lifetime
  upload/download traffic, active connection count, and a selectable list of valid profiles
  in medium/large families (selected profile highlighted; selecting persists the target
  profile and switches when connected) plus quick actions: Connect/Disconnect for the
  selected profile and Open app. Interactive widgets and `containerBackground` require
  macOS 14. The circular arrow requests the latest status in every size. The
  countdown uses the timeline's requested refresh date. WidgetKit can delay it.
- **Control** (macOS 26+): Control Center and menu bar toggle with `ControlWidgetToggle` and
  `SetConnectionIntent`. The type is annotated `@available(macOS 26.0, *)` and included
  conditionally in `WidgetBundle`; the extension deployment target stays macOS 14.0.
  Toggling writes a bounded optimistic pending value and reloads controls/timelines right
  away, so the control updates without reopening Control Center; the host clears the
  pending file once the confirmed snapshot is written. Pending state expires after 20
  seconds.
- **Older macOS**: macOS 12-13 keeps the app window/tray/deep-link flows (the app baseline is
  12.0); no widget/control is offered. macOS 14-25 gets the widget only.

## Data contract

The small widget opens **Group** and then shows four profiles per page.
`BrowseGroupIntent` stores only the navigation cursor in `small-picker.json`.
All small widgets share it. Browsing cannot change the VPN. A profile tap
checks group membership and queues the existing selection command.
The worker checks the profile and permissions again before switching.

The host publishes `profile-groups.json` separately from the traffic snapshot.
It maps nonempty group names to valid profile names, up to 2,048 input rows
and 256 KiB. Hiding names or disabling widget actions clears the index.
The regular snapshot stays bounded to 12 names for the medium and large widgets.

The host worker or headless surfaces agent (`apps/ordonnanz-desktop/src/native_surfaces.rs`)
writes a bounded `status.json` and polls `commands/*.json` inside:

`~/Library/Containers/org.ordonnanz.desktop.widgets/Data/Library/Application Support/org.ordonnanz.desktop/native-surfaces/`

The sandboxed extension resolves the same directory through `URL.applicationSupportDirectory` (an App Group
key `OrdonnanzAppGroup` in Info.plist can switch both sides later when release provisioning
adds one). The snapshot/command/pending files contain no credentials, UUIDs, keys, subscription URLs,
packet data or DNS queries. The snapshot also carries bounded session/lifetime byte
counters, active connection count and up to 12 sanitized valid profile names for switching.
`pending.json` holds only one boolean and a short expiry. Commands include connect,
disconnect, toggle, switch_profile and select_profile (the selected profile persists in
`native_surfaces.target_profile`). Snapshot settings fields
(`target_profile`, `allow_actions`, `show_profile_name`, `refresh_minutes`, `widget_icon`)
come from daemon `settings.native_surfaces`, which the desktop Settings screen exposes. The widget shows
the selected icon in its top-right corner (the widget background stays the dark palette):
the default is the app's workspace icon artwork (bundled as `workspace-icon.png`);
Settings can switch it to built-in macOS SF Symbols (`shield`, `lock`, `globe`,
`network`, `bolt`, `moon`) or one user image. The custom image is converted/resized by
the host into `widget-custom-icon.png` inside the same container and applies only to the
widget; the app icon, Dock icon and menu-bar tray icon always keep the workspace artwork.
The macOS 26+ Control Center/menu-bar control uses the supported `bird.fill` SF Symbol
matching the app logo rather than a shield, because controls accept SF Symbol icons. Stale or missing snapshots render stale/unavailable; App Intents
only enqueue commands when the host snapshot is fresh, and the host waits for the existing
daemon bridge to confirm state before updating the snapshot.

## Shared action layer and headless execution

App Intents live in `macos/Shared/Sources/NativeSurfaceActions.swift` and are compiled into
the widget extension together with `macos/Widgets/Sources/*.swift`.
`RefreshStatusIntent` reloads the widget timeline without sending any connection
command. While active, the worker publishes a snapshot every second. Traffic
alone does not trigger a WidgetKit reload. Connection intents enqueue one
bounded command file and throw a user-visible error when the surface snapshot is stale,
unavailable or actions are disabled, so callers never get a fake success.

The same worker code can run headlessly from the app bundle:
`ordonnanz-desktop --native-surfaces-agent` waits for the single-writer `worker.lock`
ownership file, supervises the daemon core, refreshes `status.json`, executes queued
commands through the typed daemon bridge, clears pending state and reloads WidgetKit/Control
Center. When the app runs from `.app/Contents/MacOS`, it installs and bootstraps the
per-user LaunchAgent `org.ordonnanz.desktop.surfaces` at
`~/Library/LaunchAgents/org.ordonnanz.desktop.surfaces.plist`; the agent starts at login
and keeps serving widgets/controls after the desktop app quits. The embedded host worker
stays the fallback when the agent is unavailable.

## Build and local verification

`apps/ordonnanz-desktop/build.rs` compiles the shared and widget Swift sources with `swiftc`
for `<arch>-apple-macos14.0`, links with `-Xlinker -e -Xlinker _NSExtensionMain`, extracts
App Intents metadata with `xcrun appintentsmetadataprocessor` (full Xcode required), signs
the `.appex` ad-hoc by default (or with `APPLE_SIGNING_IDENTITY`), and stages it in
`apps/ordonnanz-desktop/macos/Widgets/.build/` for Tauri `bundle.macOS.files`.
Before signing, the build reads each generated action identifier and fails if
connect, disconnect, toggle, profile selection or the Control Center setter is missing.

Checks:

```bash
plutil -lint apps/ordonnanz-desktop/macos/Widgets/Info.plist \
  apps/ordonnanz-desktop/macos/Widgets/OrdonnanzWidgets.entitlements
swiftc -parse-as-library -application-extension -typecheck \
  -target arm64-apple-macos14.0 -sdk "$(xcrun --sdk macosx --show-sdk-path)" \
  -module-name OrdonnanzWidgets \
  apps/ordonnanz-desktop/macos/Shared/Sources/*.swift \
  apps/ordonnanz-desktop/macos/Widgets/Sources/*.swift
cargo test -p ordonnanz-desktop native_surfaces
ORDONNANZ_NATIVE_SURFACES_DIR="$(mktemp -d)" swiftc -o /tmp/ordonnanz-surface-tests \\
  apps/ordonnanz-desktop/macos/Widgets/Sources/NativeSurfaceStore.swift \\
  apps/ordonnanz-desktop/macos/Widgets/Tests/main.swift && \\
  ORDONNANZ_NATIVE_SURFACES_DIR="$(mktemp -d)" /tmp/ordonnanz-surface-tests
```

Live gallery verification on a macOS 14+ machine requires the built app copied to
`/Applications` and launched once; this host is macOS 27.2.1 so the widget and macOS 26+
Control Center/menu bar control are the locally testable surfaces. Runtime behavior on
macOS 12/13/14/15/25 must be tested on those versions when available; do not claim it from
the macOS 27 host alone.

Commands execute while the desktop host is running or through the installed headless
LaunchAgent; when neither worker is available the snapshot becomes stale/unavailable and
intents fail instead of pretending success.

For the full local app build/install (frontend, daemon, ad-hoc signing, widget extension and
backup) without a Developer ID, run `cargo xtask macos-setup`; use `--check` for
credential-free checks only.
