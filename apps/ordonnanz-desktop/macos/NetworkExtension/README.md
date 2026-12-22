# macOS Network Extension provider

`PacketTunnelProvider.swift` is the `NEPacketTunnelProvider` system extension; it is the
only process allowed to own the macOS packet tunnel. `TunnelManager.swift` manages one
`NETunnelProviderManager` per ordonnanz profile, `SystemExtensionManager.swift` drives
`OSSystemExtensionRequest` activation/deactivation and reads truthful system properties,
`NetworkExtensionBridge.swift` exposes the bounded host C ABI, and
`PacketTunnelXPC.swift` hosts the signed provider's named XPC endpoint.
`NetworkExtensionIPC.swift` holds the shared framed IPC codec. `apps/ordonnanz-desktop/build.rs`
compiles the host bridge into a static library and builds the embedded
`org.ordonnanz.desktop.packet-tunnel.systemextension` bundle; Tauri places it under
`Contents/Library/SystemExtensions/`. The webview remains an unprivileged UI.

## Files and entitlements

- `Info.plist` declares `CFBundlePackageType = SYSX`, the
  `com.apple.networkextension.packet-tunnel` provider class, and
  `NEMachServiceName = group.org.ordonnanz.desktop.packet-tunnel`, a child of the app group
  shared by the host app and extension entitlements.
- `main.swift` calls `NEProvider.startSystemExtensionMode()`.
- `PacketTunnelProvider.entitlements` declares the system-extension network-extension
  entitlement, the shared app group and the sandbox; `../ordonnanz-desktop.entitlements`
  declares the same network extension, the app group and
  `com.apple.developer.system-extension.install` so the host can activate/deactivate it.
  `Info.plist` also carries the required `NSSystemExtensionUsageDescription`. A real distribution needs
  a Developer ID team and provisioning profiles provisioned for Network Extensions;
  `docs/book/src/desktop-distribution.md` documents signing, notarization and approval.
- The shared framed IPC codec lives in `crates/ordonnanz-platform/src/ne_ipc.rs`
  (version 1, 8-byte header, 4096-byte maximum payload) with Swift `PacketTunnelIPC`.
  Packet bytes and profile credentials are never logged.

## Runtime handshake and data plane

1. **Signed production path (XPC):** the desktop host starts `ordonnanzd serve
   --ne-mach-service group.org.ordonnanz.desktop.packet-tunnel`. After the provider is
   activated and a native profile is installed, Connect calls
   `NETunnelProviderManager.startVPNTunnel`, then the daemon's
   `POST /v1/ne/attach` endpoint connects to the provider's named XPC endpoint. The provider
   validates the daemon's code-signing team and `Contents/MacOS/ordonnanzd` path before
   accepting frames. Each XPC message carries one framed Start/Stop/Status/Packet/Ack/Error
   message.
2. **Local unsigned dev path (Unix socket):** set `ORDONNANZ_NE_SOCKET=<path>`; the desktop
   host starts the daemon with `--ne-socket <path>` and configures the provider with that
   socket. The daemon creates it with mode `0600`, refuses to replace a non-socket path, and
   serves one active provider session at a time. Without the override the host uses the XPC
   Mach service.
3. The provider sends `Start` with the optional profile name. The daemon activates the
   profile, resolves and pins the VLESS outbound server address, and replies `Ack` carrying
   that server IP.
4. The provider applies `NEPacketTunnelNetworkSettings`: IPv4 `10.0.0.2/24` with the
   default route and the outbound server `/32` excluded, IPv6 `fd00::2/64` with the
   default route (fail-closed until IPv6 termination exists), DNS `10.0.0.1` and the MTU.
   Only after the settings apply does it start pumping bounded `Packet` frames.
5. The daemon runs the userspace TCP terminator through the pinned VLESS outbound and
   resolves IPv4 UDP port-53 queries through the active DNS pipeline/VLESS UDP upstream.
   `Stop`, disconnect or a control-API `down` closes the session and tears daemon state
   down. Invalid configuration, a malformed frame, a signature/path failure, a connection
   failure or a daemon error fails closed: the provider cancels the tunnel with an error.

## In-app setup

The Permissions page exposes **Native macOS VPN profile (TUN)**. On a signed build with the
Network Extension entitlement and provisioning profile, one button requests system-extension
activation, polls for System Settings approval, installs the selected
`NETunnelProviderManager` profile and then sets the connection mode to `native`.
Wi-Fi on-demand is opt-in. The desktop observes enabled profiles belonging to this
provider and attaches the daemon on a system-initiated connection. Keep the desktop
app and daemon running. Manual connection preserves the saved rule.
Unsigned/ad-hoc builds are detected from the app's own authorization and show an explicit
signed-build requirement instead of a fake activated state; system-proxy mode stays usable.
The failed state offers **Sign with my Apple credentials…**, which auto-detects valid
login-keychain identities and matching provisioning profiles from the standard macOS profile
folders, signs a staged copy of the installed app with the user's own identity and
host/extension profiles, verifies it deeply, swaps the bundle, restarts the daemon and
reopens the app; if the Applications folder is not writable the standard macOS administrator
prompt is used only for the swap. Apple-issued profiles must still come from the user's own
developer account. `--sign-self` exposes the same flow from a terminal with environment
variables. See `spec/adr/0022-native-macos-profile.md`.

## Limitations and verification

- Live signed-extension smoke, notarization/stapling, system-extension approval and packet
  exchange over the signed XPC channel require a Developer ID identity and Network Extension
  provisioning profiles not available in this environment; the docs record this as a
  release-environment item.
- The shared core terminates IPv4/IPv6 TCP and direct IPv4/IPv6 UDP datagrams and
  intercepts IPv4 DNS. IPv4/IPv6 fragmentation, IPv6 extension headers and multi-queue
  batching remain open; the provider claims the IPv6 default route so unsupported traffic
  fails closed.

Local checks from the workspace root:

```bash
cargo xtask macos-setup --check
cargo test -p ordonnanz-platform ne_ipc
cargo test -p ordonnanz-daemon --bin ordonnanzd ne_server
cargo test -p ordonnanz-daemon --test control \
  served_daemon_serves_macos_network_extension_ipc_session_lifecycle -- --test-threads=1
```

Run the Swift fixtures from this directory. They use synthetic inputs and
in-memory settings without submitting extension requests or saving VPN preferences.

```bash
out=$(mktemp -d)
swiftc NetworkExtensionIPC.swift Tests/main.swift -o "$out/ipc" && "$out/ipc"
swiftc SystemExtensionManager.swift Tests/Activation/main.swift -o "$out/activation" && "$out/activation"
swiftc NetworkExtensionIPC.swift TunnelManager.swift Tests/Profiles/main.swift -o "$out/profiles" && "$out/profiles"
swiftc NetworkExtensionIPC.swift SystemExtensionManager.swift TunnelManager.swift NetworkExtensionBridge.swift Tests/Session/main.swift -o "$out/session" && "$out/session"
swiftc NetworkExtensionIPC.swift PacketTunnelProvider.swift PacketTunnelXPC.swift Tests/Settings/main.swift -o "$out/settings" && "$out/settings"
```

## Signing identity policy

Contributor checks (cargo tests, Swift typecheck, `plutil -lint`, unsigned/ad-hoc local app)
run on any macOS machine and require no Apple signing credentials. Signed system-extension
activation requires a provisioning profile and Developer ID/Apple Development credentials
supplied by the operator through gitignored environment variables only. Never commit or log
certificate common names, personal names, Team IDs, Apple IDs, provisioning profiles or
notary credentials, and never require the project owner's personal Developer ID; use an
organization certificate for release signing where possible.
