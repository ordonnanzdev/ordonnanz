# ADR-0022: Native macOS VPN profiles via a signed Network Extension system extension

- **Status:** accepted
- **Date:** 2026-12-17
- **Deciders:** ordonnanz maintainers
- **Related:** UI-39..UI-48, ADR-0016, ADR-0021, `examples/specs/full-core-spec/40-os-integration.md`, `87-task-catalog.md` X-08/X-09

## Context

The macOS desktop app currently connects through the daemon's system-proxy mode
(`connection.tun = false`). A native macOS VPN profile in System Settings needs a
`NEPacketTunnelProvider`; for direct distribution macOS only allows that provider as a
**system extension** signed with Developer ID and the `packet-tunnel-provider-systemextension`
entitlement (TN3134, TN3120). The existing `macos/NetworkExtension` Swift code is an
unsigned prototype: it is loaded as host-side helper code, its Info.plist is app-extension
shaped, it has no `NEProvider.startSystemExtensionMode()` entry point, no system-extension
activation, one hardcoded `NETunnelProviderManager`, and it talks to the daemon over a
user-home Unix socket configured by `ORDONNANZ_NE_SOCKET`.

A system extension runs as root in a global, sandboxed context while the desktop app and
`ordonnanzd` run as the logged-in user. Apple DTS guidance says app-group containers resolve
to different locations for root and user processes, so the current user-home socket cannot
be relied on after signing. The extension also needs App Intents-free lifecycle metadata:
`CFBundlePackageType = SYSX`, a `NetworkExtension` Info.plist dictionary with
`NEProviderClasses` and `NEMachServiceName`, and an executable entry point calling
`NEProvider.startSystemExtensionMode()`.

Constraints:
- App minimum macOS version is 12.0; extension APIs used must be availability-gated.
- Secrets (profile credentials, UUIDs, keys, subscription URLs) must stay in the daemon;
  `NETunnelProviderProtocol.providerConfiguration` must contain only bounded non-secret
  routing/configuration metadata.
- Only one enterprise VPN configuration can be enabled system-wide at a time (Apple's
  `NETunnelProviderManager` behavior).
- Live system-extension approval, codesign and notarization require a Developer ID identity
  and Network Extension provisioning profiles; this environment has none. All live signed
  checks remain explicitly gated until those credentials exist.

## Decision

1. **Packaging and activation:** Ship one embedded system extension at
   `Contents/Library/SystemExtensions/org.ordonnanz.desktop.packet-tunnel.systemextension`
   with bundle id `org.ordonnanz.desktop.packet-tunnel`, `SYSX` Info.plist,
   `NEProviderClasses = { com.apple.networkextension.packet-tunnel = PacketTunnelProvider }`,
   and `NEMachServiceName = group.org.ordonnanz.desktop.packet-tunnel`, a child of the
   shared app group declared in both the host app and extension entitlements. Its executable
   entry point calls `NEProvider.startSystemExtensionMode()`. The host app activates/deactivates it through
   `OSSystemExtensionRequest` (`activationRequest`/`deactivationRequest`) and handles user
   approval, replacement and error callbacks. Both the host app and the extension declare
   `com.apple.developer.networking.networkextension` with
   `packet-tunnel-provider-systemextension`, the host app also declares
   `com.apple.developer.system-extension.install` to activate/deactivate it, both declare the
   shared app group, and both carry their own provisioning profiles in signed builds.

2. **Native VPN profile model:** The app manages one `NETunnelProviderManager` per ordonnanz
   profile. Each configuration has a stable non-secret profile key/name in a versioned
   `providerConfiguration` dictionary (schema version, profile key/name, MTU, channel/service
   metadata from decision 3), a sanitized display name (`ordonnanz - <profile>`), and
   `isOnDemandEnabled = false` by default. The app lists, creates/updates, removes and
   reconciles configurations on profile rename/delete; it observes
   `NEVPNConfigurationChange` and never touches configurations from other apps. Secrets are
   never written to Network Extension preferences; the provider receives only profile
   identity and channel metadata. Unsupported profiles/protocols fail closed with a clear
   error and no silent fallback to system-proxy mode.

3. **Provider-to-core channel:** In the signed design the provider `PacketTunnelXPCServer`
   hosts its named XPC endpoint from `NEMachServiceName` and `ordonnanzd` (non-sandboxed
   user process) connects via the `NeXpc.swift` shim as an authenticated XPC client for
   Start/Ack/Stop/Packet/Error; the provider validates the client's code-signing team and
   `Contents/MacOS/ordonnanzd` path, and the daemon connects to the provider's Mach
   service only through the host-driven `POST /v1/ne/attach` endpoint or an explicit
   `--ne-mach-service` configuration. Every XPC message carries one bounded IPC frame, and
   the Start handshake pins the resolved outbound server IP before the provider applies
   routes. The legacy `--ne-socket` Unix socket remains a local unsigned development/test
   path only behind an explicit `ORDONNANZ_NE_SOCKET` environment flag; it is not the
   production signed transport. If the daemon is unavailable the provider fails closed with
   a user-visible error; host lifecycle keeps the core available while a native profile is
   active.

4. **Lifecycle and UI:** The desktop host starts/attaches the daemon, exposes an honest
   `native macOS profile` capability only when the extension is embedded and activated, and
   offers activation/approval onboarding, per-profile install/update/remove actions and
   truthful NEVPNStatus/error reporting (including System Settings/menu-bar toggles and
   `fetchLastDisconnectError`). Older macOS versions and unapproved/missing extensions keep
   the existing system-proxy/tray flows and show an explicit unavailable reason.

5. **Verification gate and identity-free credentials:** Contributor verification runs
   on any developer's own macOS machine without Apple signing credentials: Swift typecheck,
   SYSX Info.plist and entitlements validation, Rust build/bridge tests, manager
   serialization/filtering tests, daemon session tests, unsigned/ad-hoc app builds and
   WidgetKit local checks. Signed system-extension activation, System Settings visibility,
   notarization/stapling and live native connect/DNS/leak smoke remain environment-gated
   operator checks because macOS requires a provisioning profile that authorizes
   `packet-tunnel-provider-systemextension`; they do not require the project owner's
   Developer ID and must never depend on one. Signing inputs are supplied only through
   operator-owned environment variables at build/package time (each operator can use their
   own Apple Development profile for local development or an organization Developer ID for
   release); certificates, provisioning profiles, certificate common names, personal names,
   Team IDs and Apple IDs are never committed, recorded in the board, printed in logs/docs or
   baked into fixtures. Committed plists use placeholders substituted only in gitignored
   build output, and verification records succeed/fail without echoing identity values.

## Consequences

- Native profiles appear in System Settings > VPN and use the kernel-managed tunnel owned by
  the signed provider; the webview remains unprivileged and secrets remain in the daemon.
- The project now has two macOS build products embedded in the app: the WidgetKit extension
  and the Network Extension system extension; build/signing config must keep them isolated
  and test both bundle shapes.
- Local development can compile and test the Swift/Rust code and build unsigned bundles, but
  cannot exercise activation or a native profile end-to-end without Developer ID credentials.
- Keeping the legacy Unix socket as a dev-only path avoids breaking the existing daemon
  integration tests; the XPC production channel is implemented behind the provider's named
  Mach service. Live signed activation and end-to-end packet exchange over the signed XPC
  channel remain operator-credential-gated.

## Alternatives considered

- **App extension packet tunnel:** App Store-only on macOS (TN3134); cannot carry direct
  Developer ID distribution. Rejected.
- **User-home Unix socket as the production provider channel:** root sysex sandbox and
  app-group container separation make it unreliable after signing. Rejected for production;
  retained only as explicit unsigned dev/test path.
- **Run the core inside the provider extension:** avoids daemon IPC but duplicates the data
  plane/control plane, complicates credential storage in a root process and conflicts with
  the one-engine daemon architecture. Rejected for this phase.
- **Root LaunchDaemon core with privileged XPC:** would work but is a larger trust-boundary
  change and deployment problem; not chosen for the first native-profile implementation.
