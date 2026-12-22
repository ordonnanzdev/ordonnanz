# ADR-0025: Windows native VPN profile through a packaged VPN plug-in — feasibility gate

- **Status:** blocked (no-go pending Windows SDK/MSIX signing environment; capability-disabled)
- **Date:** 2026-12-19
- **Deciders:** ordonnanz maintainers
- **Related:** `WIN-08`, `WIN-09`, `WIN-11`, `WIN-14`, `WIN-15`, ADR-0024, `docs/specs/windows-support/specs.md`, `docs/task/windows-support/tasks.md`, `examples/specs/full-core-spec/40-os-integration.md`

## Context

A custom VPN protocol cannot be added to the built-in Windows VPN client with
`Add-VpnConnection` (which only accepts built-in IKEv2/L2TP/SSTP/PPTP profiles). A
third-party **Windows VPN profile** in Settings > VPN and Quick Settings requires a
packaged `vpnClient` background task implementing `IVpnPlugIn`/`VpnChannel` with the
restricted `networkingVpnProvider` capability, signed MSIX identity and a matching
`VpnPlugInProfile` registered through `VpnManagementAgent`. ADR-0024 and the Windows spec
make that implementation conditional on this feasibility gate; a fake built-in profile
is forbidden.

The standard Windows TUN path (`connection.tun` with helper-owned Wintun, persistent WFP
guard, split routes, IPv6 policy, route-aware split DNS and strict route) is implemented and
verified independently and does not depend on a packaged VPN plug-in.

## Feasibility check (2026-12-19)

Environment exercised: Windows 11 25H2 build 26200 ARM64 Parallels VM with an administrator
account and the helper service installed.

| Check | Result |
| --- | --- |
| OS support for `networkingVpnProvider` / `VpnPlugInProfile` | Build 26200 is capable in principle |
| `makeappx.exe`, `signtool.exe` (Windows SDK) | Not installed / not on PATH or under Program Files |
| `msbuild.exe`, `dotnet.exe`, `csc.exe`, `cl.exe` (WinRT/C#/C++ plug-in host toolchain) | Not installed |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock` | Absent; developer mode / sideload policy keys not configured |
| Signed MSIX test certificate / partner identity | Not available; no committed or operator-supplied certificate in this environment |
| Rust/Windows cross-compile | Rust binaries cross-compile, but this does not build/sign the WinRT `vpnClient` package or register the plug-in profile |

The VM cannot build a signed `vpnClient` MSIX package, install a signed plug-in package or
exercise a real `VpnPlugInProfile` in the OS VPN UI in this environment. Attempting to
present a helper-based TUN session as a native Windows VPN profile would violate the
capability-honesty contract.

## Decision

**No-go for shipping native Windows VPN profile integration now.** The capability remains
disabled (`connection.native_vpn` stays unsupported for Windows, with a clear reason);
`WIN-09` is blocked until a Windows SDK/MSIX signing environment and the package identity
gate are available. Standard TUN and system-proxy modes remain the supported Windows
capture modes. No fake `Add-VpnConnection` profile, no unsigned package, and no claim of
Windows Settings/Quick Settings integration is shipped.

When the environment is available, the implementation must satisfy this gate before
`WIN-09` starts:

1. **Packaging and identity:** build a signed MSIX companion package with a stable package
   identity, `vpnClient` extension and restricted `networkingVpnProvider` capability;
   installer/sideload/LOB/Store behavior documented per Windows 10/11 build; ARM64/x64
   packages signed by an operator-supplied certificate (no committed identity).
2. **Plugin host:** implement `IVpnPlugIn`/`VpnChannel` in a small WinRT-capable host (or
   proven Rust WinRT component) that never receives profile credentials; custom
   configuration contains only non-secret profile identifier/display metadata.
3. **Daemon bridge:** a packaged-plugin-allowed local channel (owner-ACL named pipe or
   broker) to the unprivileged daemon; connect/disconnect from the OS, fail-closed when the
   daemon/helper is absent, and probe-gated active status synchronized with daemon state.
4. **Packet path:** preserve the existing helper-owned Wintun data plane or an equivalent
   bounded packet bridge; the OS profile session must not bypass the daemon routing policies,
   WFP guard, DNS capture and teardown contracts.
5. **VM evidence:** signed package install/register, profile create/list/update/delete,
   OS connect/disconnect, app status synchronization, fail-closed daemon-down, secret scan
   and uninstall cleanup recorded without personal identifiers. If signing credentials are
   unavailable, record that exact blocker rather than weakening the gate.

## Consequences

- `WIN-08` is complete as a feasibility gate with a documented no-go and blocker.
- `WIN-09` remains blocked; Windows UI/capabilities continue to advertise native Windows
  VPN profile mode only when a signed packaged plug-in is present and verified.
- `WIN-11` still delivers the baseline NSIS installer, operator-local signing scripts,
  Wintun provenance and distribution docs independently of the packaged VPN plug-in.
- Revisit this ADR when a Windows SDK/MSIX toolchain and operator signing environment can
  run the signed VM proof above.
