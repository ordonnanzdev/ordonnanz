# ADR-0024: Windows platform integration through a privileged helper service, Wintun/WFP data plane, named-pipe IPC and packaged native surfaces

- **Status:** accepted
- **Date:** 2026-12-19
- **Deciders:** ordonnanz maintainers
- **Related:** `WIN-01`..`WIN-15`, `B2`, `F1`..`F3`, `A4`, `G1`, ADR-0016, ADR-0021, ADR-0022, ADR-0023, `examples/specs/full-core-spec/40-os-integration.md`, `examples/specs/full-core-spec/87-task-catalog.md` (`X-10`, `X-11`, `X-12`), `docs/specs/windows-support/specs.md`, `docs/task/windows-support/tasks.md`, `docs/diagrams/windows-support.excalidraw.json`

## Context

Windows is the remaining first-class desktop target after macOS and Linux. The repository
currently has only the low-level Windows primitives:

- `crates/ordonnanz-platform/src/windows.rs` implements a Wintun DLL loader and
  `WintunDevice` (4 MiB ring, lossy send, explicit signed-DLL path), a `WindowsPlatform`
  backend behind the `Platform` seam using absolute PowerShell/sc.exe commands, and hermetic
  tests with injected command runners and a mock Wintun backend. Its default route, firewall
  (`Set-NetFirewallProfile -DefaultOutboundAction Block`), NRPT DNS capture and `sc.exe`
  service definition are baseline scripts, not the production contract;
- `apps/ordonnanz-helper` only has Linux and macOS implementations and takes a Unix socket
  argument; `apps/ordonnanz-daemon` only compiles its control API/serve path for Unix and has
  Linux/macOS tunnel drivers; `crates/ordonnanz-platform/src/attribution` has no Windows
  adapter; desktop packaging/signing/native surfaces are macOS/Linux oriented; the desktop UI
  hides the `native` mode and macOS-only surfaces on Windows;
- `examples/specs/full-core-spec/40-os-integration.md` documents that Windows needs a Wintun
  adapter and that a custom protocol cannot appear in Settings > VPN without a VPN plug-in
  gated by the restricted `networkingVpnProvider` capability; a built-in `Add-VpnConnection`
  profile can only use built-in Windows protocols (IKEv2/L2TP/SSTP/PPTP) and cannot carry
  ordonnanz profiles;
- the Rust workspace requires Rust 1.87 + Edition 2024 (toolchain pinned 1.98); Tier-1
  `*-pc-windows-msvc` targets require Windows 10 since Rust 1.78, Tauri 2.12 dropped Windows 7
  support, and WebView2's last Windows 7 runtime is 109. Wintun itself supports older Windows,
  but the desktop application stack cannot.

Without a settled contract, the baseline scripts would grow incompatible solutions for
routing, firewall, DNS, profiles, widgets and packaging, and would make claims (for example
"native VPN profile" or "Windows widgets") that the OS does not support uniformly across
Windows 10 and 11.

## Decision

Windows support follows one contract recorded in `docs/specs/windows-support/specs.md`: a
privileged helper service owns privileged network state, an unprivileged daemon owns profiles,
routing decisions, accounting and probes, and the desktop host owns UI, native surfaces and
packaging. Every OS feature is capability-gated and verified on Windows VMs.

### 1. Supported Windows tiers and runtime compatibility gate

| Tier | OS | Architecture | Supported capabilities |
| --- | --- | --- | --- |
| Primary | Windows 11 22H2/23H2/24H2/25H2 | x64 | Desktop, standard TUN, system proxy, native VPN profile (when the signed package is usable), tray panel, Windows 11 Widgets Board provider. |
| Primary | Windows 11 22H2+ | ARM64 | Same features as x64 where the signed packages/Wintun ARM64 components and VM evidence exist; otherwise the capability reports the exact unavailable item. |
| Supported | Windows 10 1809–22H2, LTSC 2019/2021 (22H2 primary) | x64 | Desktop, standard TUN, system proxy, native VPN profile (sideload/Store constraints apply on 1809–1909), tray panel; no Windows 11 widgets. |
| Refused | Windows 8.1, Windows 7, earlier, unknown build/architecture | any | Clear compatibility message and no TUN/native capabilities; no service install, Wintun open or route/firewall/DNS mutation. |

The runtime gate is a pure capability check that accepts explicit OS build/architecture
inputs (injectable for tests) and returns either the supported tier or a refusal with a
plain-language reason. It runs before service installation, helper connection, Wintun device
opening and mode selection; unsupported systems still allow proxy-only/local-proxy windows
where they can run, but never advertise or attempt privileged capture. The matrix in the book
is a contract for planning and honest reporting, not a claim that every row has live
evidence yet; `WIN-14` records the actual executed matrix and unrun rows.

Windows 8.1/7 support is out of scope for this phase: Edition 2024 cannot compile with the last
Rust version that targets Windows 7 (1.77.2), Tauri 2.12 dropped Windows 7, and maintaining a
separate frozen legacy toolchain/product would be a distinct project. The policy is recorded
in the spec §4.1 and alternatives are rejected there; revisiting it requires a new ADR.

### 2. Privilege boundary, processes and local IPC

- The unprivileged per-user `ordonnanzd` remains the only owner of profile credentials,
  routing rules/decisions, the bounded FlowLedger, traffic accounting and probe results.
- `ordonnanz-helper` runs as a Windows service under the Service Control Manager (SCM) with
  a real `ServiceMain`/handler entry point, not a console binary launched through
  `sc.exe create`. It owns the Wintun adapter/session, route changes, WFP filters, DNS/NRPT
  capture and privileged recovery. Installation/start/stop/uninstall is a one-time elevated
  action (installer or Permissions page), idempotent, auto-start with crash recovery, and
  removes only product-owned state on uninstall.
- The control plane (HTTP/1.1 JSON, tokens/scopes, cookies, rate limits, streaming, OpenAPI)
  moves behind a transport seam and uses an owner-ACL local Windows named pipe
  (`\\.\pipe\ordonnanz-control-<user-session-id>`) on Windows while preserving the existing
  Unix socket behavior. Daemon/CLI/desktop/MCP resolve pipe and state paths in application
  code; library crates do not read environment variables or process arguments.
- The helper IPC uses an owner-ACL named pipe carrying the versioned `ordonnanz-ipc` request/
  reply envelope plus a bounded packet-frame channel. The service validates the caller's user
  SID/session, rejects unauthorized/stale-snapshot/oversized requests, and never exposes a
  remote network listener. Profile secrets never cross either pipe.
- If a packet-channel connection or helper request fails, the session fails closed and tears
  down in safety order; the daemon reconnects/recovers on a bounded retry path.

### 3. Standard TUN data plane and network policy

- The helper creates and owns the Wintun adapter/session (explicit absolute path to the
  signed `wintun.dll`; validated name/GUID/MTU/addresses; 4 MiB ring; ring-full sends are
  dropped rather than blocking). It forwards bounded IP packet frames to the daemon's
  `HelperTunDevice` implementing `TunDevice`, so the shared A4 session orchestration runs the
  same flow loop, routed dialer, domain cache and FlowLedger as macOS/Linux.
- Firewall policy uses a dedicated ordonnanz WFP provider/sublayer (injectable backend for
  tests) rather than mutating Windows Firewall profile defaults: block-by-default outbound
  ALE connect filters for IPv4/IPv6 plus explicit permits for loopback, the server endpoint,
  direct destinations requested by the daemon and optional local DHCP/LAN traffic. Bring-up
  order stays fail-closed: guard first, then routes, DNS capture, server permit and data path;
  teardown keeps the guard until routes/DNS/permits are removed, then releases it on clean
  disconnect. Probe/apply failure or a forced process kill leaves the persistent provider
  guard closed; the next service start reconciles stale adapter/routes/filters/NRPT/proxy
  state, and an explicit repair/reset path restores networking without uninstalling.
  Windows Firewall profile defaults are never permanently changed.
- Routes use split-default prefixes into Wintun (`0.0.0.0/1` + `128.0.0.0/1`, and
  `::/1`/`8000::/1` when IPv6 is tunneled or a guarded `::/0` block/blackhole when IPv6 is
  blocked) plus an explicit server `/32`/`/128` permit route through the physical
  interface/gateway. Prior route state is restored on teardown/recovery.
- Direct and transport sockets bind the physical source address and interface index
  (`IP_UNICAST_IF` with network-byte-order IPv4 index, `IPV6_UNICAST_IF` with host-order
  index) and request/revoke per-destination WFP direct permits. The implementation detects
  weak host send/forwarding and Mobile Hotspot/ICS conflicts and reports warnings/remediation
  instead of stalling silently. Optional OS prefix bypass (for example private/direct CIDRs)
  is off by default because it bypasses the daemon netstack and FlowLedger; enabling it is
  an explicit warning-bearing setting, and large bypass lists warn about route churn/CPU.
- Windows TUN flows use the same compiled route matcher: domain/IP rules, bypass overlays,
  hot reload, `direct`/`proxy`/`block` decisions, blocked zero-byte recent records, FlowLedger
  counts/bytes and attribution (`B2`), with active status only after probes pass and
  diagnosed reconnect on network changes.

### 4. DNS capture, split DNS, strict route and system proxy

- DNS changes are snapshot-backed: before modifying anything, capture interface DNS servers
  and ordonnanz-tagged NRPT rules; apply tunnel interface DNS and split NRPT rules, flush the
  Windows resolver cache, read back and verify, reapply on network changes, and restore the
  exact pre-existing snapshot on disconnect or crash recovery. Direct-routed names resolve
  through the physical local resolver bound to the physical interface; proxied names use the
  ordonnanz DNS pipeline through the tunnel, including configured servers, split namespaces,
  the `.ir` suffix and IPv4/IPv6 resolver handling.
- `strict_route` (default on for Windows 10+) uses WFP to block outbound port 53/853 from
  non-ordonnanz paths outside loopback/helper; disabling it is explicit with a warning.
  DoH/DoT-over-443 limits are documented as in the existing DNS/DoH policy; they are not
  hidden. DNS state changes and failures are explicit and logged without secrets.
- Windows system proxy uses WinINET per-connection options (`InternetSetOption` with
  `INTERNET_PER_CONN_OPTION_LIST`, settings-changed/refresh notifications) plus a bounded
  per-user registry snapshot/readback/restore with rollback and crash recovery, preserving
  PAC/auto-detect settings. Machine-wide proxy policy (`ProxySettingsPerUser=0`) is reported
  honestly as unsupported/needs-admin instead of overwriting policy. WinHTTP-only apps that
  ignore WinINET are documented as a limitation.
- `connection.system_proxy` is supported on Windows only when the WinINET backend is usable
  for the current user/policy.

### 5. Native Windows VPN profile (TUN)

- A Windows VPN profile that appears in Settings > VPN (and Windows 11 Quick Settings /
  Windows 10 Action Center) is delivered only through the Windows VPN plug-in path: a signed
  MSIX package with the restricted `networkingVpnProvider` capability, a `vpnClient`
  background task implementing `IVpnPlugIn`/`VpnChannel`, and `VpnManagementAgent`/VPNv2
  `PluginProfile` profile lifecycle. Signed MSIX sideloading with a restricted capability
  does not require Microsoft Store approval; Store submission would, and is an optional
  distribution path. Sideload policy on Windows 10 1809–1909 is an explicit limitation.
- `WIN-08` is a mandatory feasibility gate: a VM prototype must prove package identity,
  background-task activation, profile create/list/connect/disconnect, OS UI visibility,
  packet flow through `VpnChannel` into the daemon session, the AppContainer-allowed
  plugin-to-daemon channel, and sideload/Store/ARM64 constraints before `WIN-09` commits to a
  production implementation. The ADR records go/no-go and exact blockers.
- If go: one Windows VPN profile per ordonnanz profile (`ordonnanz - <sanitized name>`)
  carries only bounded non-secret configuration (schema version, profile key/name, MTU,
  channel/session metadata). The daemon remains the single source of truth for routing,
  FlowLedger and probes; app/tray/widget active state stays gated on daemon probes and a
  failed probe triggers explicit disconnect/error. Disconnect from either the OS UI or the app
  synchronizes the other side; a missing daemon fails closed. Uninstall removes only profiles
  ordonnanz created. Secrets never enter the profile, OS VPN UI, plugin logs or IPC.
- If the feasibility gate is blocked, native mode stays capability-disabled with a
  plain-language explanation and standard TUN/system proxy modes remain available. A
  built-in `Add-VpnConnection` profile with a native Windows protocol is never used as a fake
  substitute because it cannot carry ordonnanz profiles.

### 6. Widgets and native surfaces

- Windows 11 supports third-party Widgets Board providers only for packaged Win32 apps with
  package identity (`com.microsoft.windows.widgets` extension, out-of-process COM/WinRT
  `IWidgetProvider`, Adaptive Cards, Windows App SDK 1.2+); Windows 10 has no third-party
  widget host. Therefore:
  - every supported Windows version (Windows 10 1809+ and Windows 11) gets a tray/taskbar
    compact panel, toast notifications and taskbar jump-list actions;
  - Windows 11 additionally gets the Widgets Board provider when the signed MSIX companion
    package is installed and the board is available; Windows 10 hides Win11-only widget
    controls with a plain-language explanation and never advertises a widget it cannot show.
- A generalized native-surfaces worker publishes a bounded non-secret status snapshot
  (state, active profile display name when allowed, session/live traffic/rates, refresh
  interval, error/capability code) and validates commands (connect, disconnect, open app)
  against allowed actions and target profile. Stale, offline or missing snapshots render
  explicit unavailable/stale states and never show connected; no secrets, credentials,
  subscription URLs or raw filesystem paths enter snapshots, widget payloads, notifications
  or logs. Platform surfaces respect Windows themes/high contrast, reduced motion, keyboard
  focus, accessibility and RTL where applicable.
- Settings reuse/extend `settings.native_surfaces` additively with serde defaults (target
  profile, allow actions, show profile name, refresh interval, icon/appearance as supported);
  the section is rendered only on Windows and is included in selective backups. macOS keeps
  its own native surfaces section and wording; Linux has no equivalent widget section.

### 7. Packaging, signing and distribution

- The baseline Tauri NSIS/MSI Windows installer bundles the desktop host and core binaries
  (`ordonnanz`, `ordonnanzd`, `ordonnanz-helper` service, `ordonnanz-server`, `ordonnanz-mcp`)
  plus the signed Wintun runtime with version/hash/provenance evidence, registers the helper
  service and `ordonnanz://` deep link, installs CLI PATH/Start Menu entries, and supports
  upgrade/repair/uninstall that removes only product-owned state.
- An optional signed MSIX companion package carries the packaged identity needed by the
  Windows VPN plug-in and Windows 11 widget provider (shared publisher/signing and versioning
  conventions). Standard TUN/system proxy work without the companion package; capabilities
  report which packaged surfaces are actually installed/usable.
- All signing (Authenticode, MSIX, optional Store) uses operator-supplied credentials via
  contributor-local scripts/environment, never committed certificates, keys, publisher/team
  identities, personal names or local paths; local self-signed workflows are explicitly
  non-release. Wintun redistribution follows the upstream signed-DLL licence/provenance
  requirements. No secrets or personal identifiers are written to docs, logs, evidence or
  artifacts.

### 8. Capability reporting, platform-specific UI and settings

Additive capability keys (never secrets or local personal paths):

- `connection.tun` on Windows: supported only when the OS gate passes, the helper service is
  reachable/authorized and the signed Wintun DLL is present/valid; false with actionable
  detail otherwise.
- `connection.windows_helper` and `connection.windows_wintun`: Windows-only status details
  (service/handle/DLL state) following the Linux capability pattern; no secret values.
- `connection.system_proxy`: Windows supported only with a usable WinINET backend/policy.
- `connection.native_vpn`: Windows supported only when `WIN-08` is go, the signed VPN plug-in
  package is registered/usable and the OS supports it; otherwise false with exact reason.
- `surfaces.windows_widget` (Windows 11 packaged widget available) and
  `surfaces.windows_tray_panel` (native-surfaces worker/tray panel readiness); detail explains
  Windows-10-no-widgets or missing-package states.

Settings/config additions are additive and serde-defaulted: `strict_route` (Windows default
on), optional OS prefix bypass list/flag (default off), and Windows native-surfaces fields;
generated schema/OpenAPI/desktop API types/fixtures are regenerated by the tasks that change
them. Windows-only UI (Permissions/onboarding panel, Windows Settings section, **Native
Windows VPN profile (TUN)** mode label, Windows copy/tips) is omitted completely on macOS and
Linux, and macOS/Linux-only UI is omitted on Windows. Every new control has plain-language
explanations and beginner tips covering what it does, what statuses mean, prerequisites and
limitations; product copy is neutral and contains no third-party client naming or
compatibility claims.

### 9. Verification and evidence policy

- Hermetic unit tests with injected SCM/pipe/WFP/route/WinINET/registry/VpnManagementAgent
  backends run on all hosts; cross-compile checks cover the Windows targets.
- Real Windows VM matrix acceptance (Windows 10 22H2/LTSC 2019/2021, Windows 11 x64, Windows
  11 ARM64 where available) is required for every Windows claim: installer/service lifecycle,
  Wintun bring-up, routing outcomes, direct egress, IPv4/IPv6 leak checks, DNS split/strict
  route, network-change reconnect, crash/reboot recovery, system proxy, native VPN profile
  OS-UI sync when go, tray panel/notifications and Windows 11 widget provider.
- `WIN-14` provides a contributor-local setup/check harness and VM verification script that
  records structured evidence without credentials or personal identifiers. Compile-only,
  screenshot-only or macOS/Linux-only runs never count as Windows acceptance; environment-
  gated rows (Store approval, unavailable ARM64 VM, signing credentials) are reported as
  unverified with the exact blocker.

## Consequences

- Windows becomes a runtime matrix with one shared engine/daemon contract rather than a set
  of platform scripts: native-pipe control plane, service-owned Wintun/WFP/DNS/routes,
  daemon-owned profiles/routing/ledger, and capability-gated native surfaces.
- The helper service and daemon must be transport-neutral and recoverable across crashes;
  named-pipe ACLs, SID/session validation and secret-free IPC become security-critical tests.
- WFP, split routing, direct egress binding and DNS/NRPT snapshot logic add Windows-specific
  code and VM verification cost; third-party firewalls/antivirus, weak host send/forwarding
  and Mobile Hotspot/ICS can interfere and must be surfaced honestly.
- Native VPN profiles and Windows 11 widgets depend on signed MSIX packaging and a
  feasibility gate; if that gate is blocked, those two features remain capability-disabled
  while standard TUN/system proxy still ship. This is intentional: no fake VPN profile and no
  Windows 10 widget claim.
- Windows 8.1/7 are explicitly unsupported; supporting them later would require a separate
  legacy product/toolchain decision and ADR.
- Signing and distribution remain operator-local; contributor checks and VM evidence must be
  reproducible without any personal certificate or identity.

## Alternatives considered

- **Run the daemon/desktop elevated and keep PowerShell scripts.** Rejected: violates least
  privilege and the existing helper architecture, puts profile secrets/UI in an elevated
  process, and the global Windows Firewall profile mutation plus single default route are
  too blunt and fragile for fail-closed routing/teardown.
- **Let the daemon open Wintun via a duplicated privileged handle instead of packet frames.**
  Rejected: exposes a kernel handle across the privilege boundary, complicates lifetime and
  recovery, and differs from the proven macOS packet-frame provider boundary.
- **Use WinDivert or another kernel driver for capture/DNS/firewall.** Rejected for this
  phase: extra driver/signing/antivirus conflict surface; Wintun + WFP cover the needed TUN
  and guard semantics.
- **Keep `Set-NetFirewallProfile -DefaultOutboundAction Block` as the guard.** Rejected as
  the primary mechanism: it mutates host-wide firewall defaults, is slow, not scoped to
  ordonnanz and hard to reconcile; WFP provider/sublayer filters are precise and recoverable.
- **Fake native VPN profiles through `Add-VpnConnection` with a built-in protocol.** Rejected:
  IKEv2/L2TP/SSTP/PPTP cannot carry ordonnanz VLESS/REALITY/XHTTP profiles without a local
  gateway server/protocol stack this project does not have; it would misrepresent capability.
- **Ship only a single MSIX package for everything (including service install).** Rejected:
  MSIX does not cleanly install a Windows service without elevated custom actions/companion
  processes, complicating the existing core/daemon bundling; baseline installer plus optional
  MSIX companion keeps standard TUN independent while enabling packaged native surfaces.
- **Claim Windows 10 widgets or always-on-top custom desktop widget as an OS widget.**
  Rejected: Windows 10 has no third-party widget host; a custom floating window is not an OS
  widget and adds accessibility/focus/multi-monitor complexity. Tray panel is the honest
  Windows 10 surface.
- **Support Windows 8.1/7 in the same tree or freeze the toolchain at Rust 1.77.2.** Rejected:
  Edition 2024 requires Rust 1.85+, Tier-1 Windows targets require Windows 10 since Rust
  1.78, Tauri 2.12 dropped Windows 7 and WebView2's last Windows 7 runtime is legacy; a
  separate legacy core-only product would be a new ADR/project.
- **Infer Windows capabilities from `cfg!(target_os = "windows")` at compile time.**
  Rejected: service state, Wintun DLL presence, OS build/architecture, WinINET policy and
  packaged native surfaces are runtime facts; capabilities must report them honestly.
