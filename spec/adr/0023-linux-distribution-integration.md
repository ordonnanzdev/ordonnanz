# ADR-0023: Linux distribution integration through a privileged helper, runtime resolver/proxy backends and distro-native packages

- **Status:** accepted
- **Date:** 2026-12-18
- **Deciders:** ordonnanz maintainers
- **Related:** UI-56..UI-65, ADR-0008, ADR-0010, ADR-0016, `examples/specs/full-core-spec/40-os-integration.md`, `docs/specs/desktop-client/specs.md`, `docs/specs/desktop-client/security-review.md`

## Context

Linux is already a first-class data-plane target, but only against a Debian/Ubuntu-style
glibc baseline. The repository has:

- a Linux TUN path in `crates/ordonnanz-platform/src/linux` with routes and firewall
  changes applied through `ip` and `nft` (ADR-0008), and nftables DNS capture that
  redirects UDP/TCP port 53/853 to a daemon loopback resolver on a random loopback port;
- a privileged helper (`apps/ordonnanz-helper/src/linux.rs`) that creates the TUN device,
  applies routes, firewall rules and DNS capture, owns a mode-0600 Unix socket, trusts
  same-uid peers and otherwise runs `/usr/bin/pkcheck` for the polkit action
  `org.ordonnanz.helper.manage`;
- systemd units in `packaging/systemd` and OpenRC scripts in `packaging/openrc`;
- package definitions for Debian, RPM, Alpine `APKBUILD`, Arch `PKGBUILD`, Nix flake and
  deterministic static archives, with `cargo xtask package` building only `.deb` and
  static archives;
- a Tauri desktop app whose `bundle.targets` are `app` and `dmg` only, and whose
  `connection.system_proxy` capability is supported only when `target_os = "macos"`.

That baseline leaves concrete distribution-level gaps:

1. **Privilege reachability.** The systemd helper runs as `ordonnanz-helper` with ambient
   capabilities while the per-user daemon runs as the desktop user. A mode-0600 helper
   socket cannot even be connected to before the polkit check runs. The Debian post-install
   script creates `ordonnanz-helper` and `ordonnanz` users without any authorizing group or
   membership, and no polkit-independent path is implemented.
2. **Init-system parity.** The OpenRC helper runs as root without capability drop or the
   systemd unit's hardening; the daemon and helper both call `checkpath` on
   `/run/ordonnanz` with different owners, and `output_log` is combined with
   `command_background`. OpenRC scripts are only syntax-checked, never executed.
3. **DNS.** `apps/ordonnanz-daemon/src/network_map.rs` reads `/etc/resolv.conf` for
   observation only. There is no systemd-resolved link configuration, no openresolv/resolvconf
   registration, no saved resolver snapshot and no restore path. The existing nftables capture
   answers DNS only after queries traverse the output chain; the resolver manager still needs
   a stable address to send queries to while the tunnel is active.
4. **System proxy.** `crates/ordonnanz-platform/src/macos.rs` implements snapshot-backed
   `networksetup` apply/readback/restore; `crates/ordonnanz-platform/src/linux` has no proxy
   backend, and `apps/ordonnanz-daemon/src/control.rs` reports `connection.system_proxy` as
   unimplemented off macOS.
5. **Native profile model.** There is no Linux equivalent of the macOS Network Extension
   profile UX. `examples/specs/full-core-spec/40-os-integration.md` records the open question
   "NetworkManager plugin versus .conf importer" and notes that shipping a NetworkManager
   VPN plugin means shipping a D-Bus service implementing
   `org.freedesktop.NetworkManager.VPN.Plugin`; the corresponding source plugin must own
   interface/IP configuration and its secrets flow. There is no NetworkManager or D-Bus VPN
   plugin test environment in this repository, and Alpine does not ship NetworkManager.
6. **Packaging and Alpine.** `packaging/apk/APKBUILD` is only text-checked. It has no
   checksums/vendoring workflow for `abuild`, omits runtime dependencies beyond
   `nftables`, installs systemd units on an OpenRC distribution, does not create the
   `ordonnanz`/`ordonnanz-helper` users, and its `--offline` Cargo build cannot work from a
   clean abuild without vendored sources. Alpine's musl/BusyBox/OpenRC/openresolv differences
   from glibc/systemd distributions are not exercised by any container test;
   `tests/e2e/Dockerfile.linux` is Debian bookworm only.
7. **Verification limits.** The authoring environment for this ADR is macOS with the Docker
   CLI present but no reachable Docker daemon, so no Alpine/Debian/Fedora container evidence
   can be claimed here. Container and musl verification remain explicit deliverables of
   UI-64/UI-65 and must be reported as blocked when unavailable, never assumed.

## Decision

The Linux distribution contract is settled as follows. Each distribution is supported by
distro-native packages around one unprivileged daemon and one narrow privileged helper; all
OS-integration choices are made at runtime and reported honestly.

### 1. Supported distribution tiers and compatibility matrix

**Tier 1 (native packages and runtime support targets):** Debian 12+ and Ubuntu 22.04/24.04
LTS (glibc, systemd, dpkg/apt), Fedora 41+ and RHEL 9-compatible family (glibc, systemd,
rpm/dnf), openSUSE Leap 16/Tumbleweed (glibc, systemd, rpm/zypper), Arch Linux (glibc,
systemd, pacman) and Alpine Linux 3.21+ (musl, BusyBox, OpenRC, apk). x86_64 and aarch64 are
the target architectures where the distribution and toolchain provide them.

**Best-effort/definition-only:** NixOS via the checked-in flake and generic static musl
archives; verification depends on available tooling and is reported honestly.

**Explicitly out of scope for this phase:** a NetworkManager VPN plugin or any NetworkManager
applet/System Settings visibility on Linux; XFCE/Cinnamon/MATE/LXQt and other desktop
environments not listed in decision 5 (they use local-proxy mode or manual environment
configuration); Flatpak and AppImage as primary distribution channels; the Tauri desktop GUI
on Alpine. Alpine supports the CLI, daemon, helper, server and MCP binaries; its desktop GUI
remains unverified and is not packaged or advertised.

| Distribution family | Init | Libc/userland | Package | Helper authorization | Resolver path | System proxy | Profiles | Desktop GUI |
|---|---|---|---|---|---|---|---|---|
| Debian/Ubuntu | systemd | glibc | deb | dedicated helper user + capabilities + polkit | systemd-resolved, openresolv if present, or snapshot/resolv.conf | GNOME (gsettings) or KDE Plasma | app-managed | supported |
| Fedora/RHEL-family | systemd | glibc | rpm | dedicated helper user + capabilities + polkit | systemd-resolved, plain resolv.conf fallback | GNOME or KDE Plasma | app-managed | supported |
| openSUSE | systemd | glibc | rpm | dedicated helper user + capabilities + polkit | systemd-resolved if active, plain fallback | GNOME or KDE Plasma | app-managed | supported |
| Arch Linux | systemd | glibc | pacman | dedicated helper user + capabilities + polkit | resolved if enabled, otherwise resolv.conf | GNOME or KDE Plasma | app-managed | supported |
| Alpine Linux | OpenRC | musl + BusyBox | apk | dedicated helper user with file capabilities (or documented explicit root fallback) + optional polkit | openresolv/resolvconf, else snapshot/resolv.conf | not supported (no GNOME/KDE backend claimed) | app-managed | not supported |
| NixOS | systemd | glibc | nix | same as systemd family when wired; flake only | as configured | not claimed | app-managed | not claimed |

The matrix is a contract for implementation and test planning, not a claim of executed
verification. UI-64/UI-65 must record actual per-distribution results and any blocked items.

### 2. Privilege, helper authorization and init systems

- One unprivileged daemon per user on systemd distributions (systemd user unit, XDG
  user paths). On Alpine/OpenRC the daemon is a system service under the dedicated
  `ordonnanz` user with its control socket mode 0600 and documented access policy.
- `ordonnanz-helper` remains the only privileged process. It runs as the dedicated
  `ordonnanz-helper` user with only `CAP_NET_ADMIN` and `CAP_NET_RAW`: ambient
  capabilities on systemd, and file capabilities applied to the binary at package install
  (or a documented explicit root fallback when file capabilities are unavailable) on
  OpenRC. It never receives credentials or profile secrets.
- The helper socket is `/run/ordonnanz/helper.sock`. Its parent directory is writable only
  by the helper user/root and traversable by local users (mode 0755); the socket itself is
  mode 0666 so an unprivileged per-user daemon can reach the authorization step. Every
  accepted connection is authorized with kernel `SO_PEERCRED`:
  - same effective uid as the helper is trusted (single-user/manual fallback);
  - every other peer is authorized by polkit action `org.ordonnanz.helper.manage` using
    `pkcheck --action-id org.ordonnanz.helper.manage --process <pid> --allow-user-interaction`
    from a fixed absolute path candidate list (starting with `/usr/bin/pkcheck`); the helper
    never resolves the binary through `PATH`. The action policy annotates
    `org.freedesktop.policykit.owner` with `unix-user:ordonnanz-helper` so polkit permits
    the dedicated non-root helper user to check authorization for the daemon peer's
    identity (polkit otherwise allows cross-identity `CheckAuthorization()` only for uid 0
    or an action owner and rejects it with `NotAuthorized` before prompting);
  - missing polkit/pkcheck, a denial, failed credentials or malformed/oversized requests
    fail closed with an explicit permission rejection. There is no setuid helper, implicit
    sudo, or unauthenticated fallback. Packages depend on/install polkit on glibc
    distributions; Alpine documents polkit-common as the authorization package and keeps the
    explicit same-uid/privileged fallback.
- The unprivileged daemon never needs `CAP_NET_ADMIN` or `CAP_NET_RAW`: for Linux TUN
  transport traffic the daemon passes each open socket descriptor to the helper over the
  authenticated helper connection (`SCM_RIGHTS`), and the helper verifies the descriptor is
  a socket and applies only the allowlisted transport/DNS upstream `SO_MARK` values. The
  helper's policy routing keeps marked transport sockets on the physical path while other
  traffic enters the tunnel. Missing authorization, a disconnected helper or any mark
  failure closes the dial instead of falling back to an unmarked socket.
- systemd and OpenRC services share the same binary paths, socket path, directory ownership
  and restart/teardown semantics. Shared daemon/helper code must not assume systemd,
  logind, sd_notify or systemd-resolved. Helper-side teardown must clean up routes/firewall/
  TUN state on client disconnect or daemon exit.

### 3. Linux profiles are app-managed; no NetworkManager VPN plugin in this phase

A Linux profile remains an ordonnanz profile owned by the daemon. The desktop app/CLI list,
select, activate and report profiles through the existing typed bridge/control API; there is
no separate "install native profile" copy carrying credentials. Activation uses the helper
TUN path. The app/CLI must state plainly that Linux profiles are managed by ordonnanz and do
not appear in GNOME/KDE NetworkManager VPN menus.

No NetworkManager VPN plugin, `.conf` connection importer or D-Bus service is shipped in
this phase. The NetworkManager plugin alternative is deferred because it requires a D-Bus
service implementing the full VPN plugin protocol (including interface/IP configuration and
secret requests) and a NetworkManager/D-Bus runtime to validate; neither exists in the
current verification environment, and it adds a second profile/secret path without serving
Alpine. It may be proposed later as its own ADR reusing this helper/daemon boundary.

Secrets stay in the daemon's storage and existing 0600 permission model; helper IPC carries
only route/DNS/interface requests (no packet payload or credential data); desktop bridge
errors/status are redacted.

### 4. DNS integration: runtime provider with capture-compatible sentinel address

The existing nftables DNAT capture remains the data-plane enforcement: captured UDP/TCP 53
and 853 (except loopback, the tunnel interface, transport-marked and resolver-marked
sockets) are redirected to the daemon's loopback resolver, whose upstream sockets carry
`DNS_UPSTREAM_MARK`. To make the system resolver use that capture path, the daemon
configures the active resolver manager only while a tunnel is active, using the existing
TUN gateway address `10.0.0.1` as the DNS server address for the tunnel link. Queries to
`10.0.0.1:53` and `10.0.0.1:853` are routed on the tunnel link and intercepted by the
nftables output capture before leaving the host; no loopback stub port conflict exists.
Provider detection order at tunnel setup is:

1. **systemd-resolved** when `resolvectl` is available and its per-link configuration
   succeeds: set `resolvectl dns <iface> 10.0.0.1` and `resolvectl domain <iface> ~.`,
   read back the link state, and revert the link on teardown (the link disappearing with the
   tunnel is also handled). `/etc/resolv.conf` must not be modified on these hosts.
2. **openresolv/resolvconf** when the host manages resolution through `resolvconf`: register
   a dedicated per-tunnel entry (interface id `ordonnanz.<iface>`) with `nameserver
   10.0.0.1`, verify readback and remove that entry on teardown so other managers' entries
   remain intact. This is the Alpine default path.
3. **plain `/etc/resolv.conf`** otherwise: only if it is a regular file not owned by
   another manager; take a mode-0600 persisted snapshot of its exact bytes and metadata,
   write a bounded nameserver configuration for `10.0.0.1`, verify readback, and restore
   the exact snapshot on teardown/crash recovery. Never write through a symlink; if the
   file is a symlink to a foreign manager, fail closed with a diagnostic instead of
   overwriting it. If the file changed externally while connected, do not clobber it; keep
   the snapshot and report the conflict. If a regular plain `/etc/resolv.conf` is not
   writable by the unprivileged daemon user, leave it unchanged and report
   `packet_capture_only`: the existing nftables capture still intercepts UDP/TCP 53/853 for
   the configured nameservers without claiming a resolver rewrite.

The resolver snapshot/state lives under the daemon's private state directory. On daemon
crash, the next start detects stale state and restores it before reporting readiness. DNS
failures are explicit; there is no silent fallback to system DNS that would bypass the
tunnel policy.

### 5. Linux OS system proxy is limited to runtime-detected GNOME and KDE Plasma

The platform seam gains a command-based Linux system-proxy backend with an injectable runner,
using the same snapshot/apply/readback/rollback/restore contract as the macOS backend. Only
two desktop backends are supported in this phase:

- **GNOME-family sessions** through `gsettings` schema `org.gnome.system.proxy`: set
  `mode` to `manual`, set HTTP/HTTPS/SOCKS host to `127.0.0.1` and port to the configured
  local mixed-proxy port, preserve/restore `ignore-hosts` list entries and take a snapshot
  of all changed keys before applying. If `gsettings` or the schema is missing, report
  unsupported.
- **KDE Plasma sessions** through `kwriteconfig6`/`kwriteconfig5` (matching the installed
  major version) on `kioslaverc` group `Proxy Settings`: snapshot the existing
  `ProxyType`, proxy and `NoProxyFor` values, apply manual proxy entries pointing at
  `127.0.0.1` and the local port in the format the installed Plasma version accepts, verify
  by reading back with `kreadconfig6`/`kreadconfig5`, and restore all values on
  teardown/crash recovery. Missing tools/config report unsupported rather than guessed.

Detection uses session environment (`XDG_CURRENT_DESKTOP` and related variables) and tool
availability, never source-OS compilation alone. Other desktop environments, headless
sessions and sessions without a usable tool return unsupported; they use local-proxy mode
or documented environment variables (`http_proxy`/`https_proxy`/`no_proxy`) which
the daemon does not set. Proxy snapshots carry no credentials and are mode 0600 under the
daemon/user state directory. Apply is transactional: partial failure rolls back and leaves
no stale snapshot state.

### 6. Packaging, Alpine and update model

- **Distro-native packages are primary:** deb (Debian/Ubuntu), rpm (Fedora/RHEL-family,
  openSUSE), Arch package (pacman), Alpine apk and the Nix flake; deterministic static
  archive remains for generic use. Flatpak and AppImage are rejected as primary channels in
  this phase: a sandboxed Flatpak cannot run the helper/TUN path, and an AppImage/self-update
  path would bypass the distribution's signed package management. Tauri Linux bundle targets
  are used to produce desktop app artifacts consumed by these distro packages; Linux updates
  come through the distribution package manager, not the Tauri updater.
- **Package content split:** common binaries/polkit policy; systemd-only units; OpenRC-only
  scripts and service metadata; optional desktop bundle/desktop entry/icons and URL-scheme
  handler; optional NetworkManager content does not exist. Runtime dependencies must declare
  `iproute2`, `nftables`, and polkit/desktop dependencies where used, instead of installing
  every init system's files everywhere. Maintainer scripts create the required users/groups
  (BusyBox-compatible commands on Alpine), directories/modes and clean them up per
  documented uninstall policy.
- **Alpine specifics:** native Alpine musl builds of all five binaries (CLI, daemon, helper,
  server, MCP) with the Alpine Rust/C toolchain, compiling bundled SQLite against same-arch
  musl C tooling; no glibc-only dependency, no `dlopen` of glibc-linked objects. APKBUILD
  must be genuinely abuild-buildable (vendored/offline crate source handling, checksums,
  package dependencies, split OpenRC service files/subpackage or install scripts, user
  creation, no systemd units in the Alpine package) and verified in an Alpine container when
  available. OpenRC helper service follows the dedicated-user/capability model of decision 2
  or documents the explicit root fallback. Alpine GUI is not supported in this phase as
  stated in decision 1.
- **Verification gate:** each distribution gets container-based package build/install/
  upgrade/uninstall checks and runtime smoke where privileges/tools exist; scripts are local
  and do not require adding external CI. If a container runtime/tool/network is unavailable,
  the report states the exact blocked check and no support claim is made from source inspection
  alone.

### 7. Capability reporting and failure honesty

Runtime capabilities are the UI contract:

- On Linux, `connection.tun` is supported only when a helper socket is configured/reachable
  and the required tools (`ip`, `nft`) are usable; authorization prompts/denials are shown
  as explicit onboarding/permission states, not as silent success. A missing helper or
  missing/failed polkit reports unsupported or permission-denied with an actionable detail.
- `connection.system_proxy` is supported only when a supported runtime backend is detected
  (macOS `networksetup`, or Linux GNOME/KDE with tools and schema/config available); it is
  false on Linux headless/other DE sessions and must not be inferred from
  `cfg!(target_os)`.
- Linux native profile management is app-managed; UI text and capability details state that
  profiles are managed by ordonnanz and are not NetworkManager VPN profiles.
- No mode may silently fall back to another capture layer or report connected without the
  daemon's existing leak/invariant verification. Fail-closed teardown restores DNS, proxy,
  routes, firewall and TUN state on disconnect, error and crash recovery.

## Consequences

- Linux support becomes a runtime matrix rather than a single compile target: the helper
  socket is reachable across users via explicit polkit authorization, systemd and OpenRC
  share one contract, and packages carry distro-appropriate files and dependencies.
- DNS and system proxy changes are snapshot/restore operations with crash recovery; users get
  truthful capability flags, and unsupported environments (XFCE/headless, Alpine GUI,
  NetworkManager applet visibility) are documented instead of faked.
- A NetworkManager VPN plugin remains future work; UI-58 is narrowed to app-managed profile
  lifecycle/capability work and must not claim NetworkManager integration.
- Alpine/musl verification requires Linux container/runtime evidence that this documentation
  pass could not execute; UI-63/UI-64/UI-65 must keep that evidence honest.
- Distro maintainers must keep package dependency lists and init-file splits in sync with
  `packaging/artifacts.json` and the xtask checks; adding a new distribution means adding
  its matrix row, package definition and container check.
- The decision deliberately favors distro package managers over self-updaters on Linux,
  which removes AppImage/Flatpak convenience from this phase and keeps update authenticity
  with each distribution.

## Alternatives considered

- **Keep the helper socket mode 0600 and add the desktop user to a privileged group.** Rejected
  because packages cannot know every desktop user in advance, group membership is persistent
  privilege without per-request polkit policy, and it breaks multi-user desktops and Alpine's
  account model. The chosen socket mode plus kernel peer credentials and polkit keeps
  authorization per requester.
- **Run the helper as root everywhere (including OpenRC and systemd).** Rejected for parity
  and least privilege: the systemd unit already bounds capabilities to
  `CAP_NET_ADMIN, CAP_NET_RAW`; the ADR requires the same dedicated-user capability model
  on OpenRC rather than accepting an unhardened root service.
- **Ship a NetworkManager VPN plugin D-Bus service immediately.** Rejected for this phase:
  it is a second implementation path for profiles/secrets and interface configuration,
  requires a NetworkManager/D-Bus test environment and does not help Alpine or non-NM
  desktops. App-managed profiles are complete without it, and a plugin can be added later
  behind the same helper/daemon boundary.
- **Let nftables capture alone handle DNS without touching the system resolver manager.**
  Rejected because systemd-resolved stub queries, DoT and cached resolvers do not reliably
  traverse the same path, and Alpine's openresolv/BusyBox model needs explicit registration;
  the runtime provider approach makes the active resolver point at the captured sentinel
  address and restores it deterministically.
- **Overwrite `/etc/resolv.conf` on every distribution.** Rejected because systemd-resolved
  and openresolv own that file (often as a symlink or generated output); writing it directly
  breaks other interfaces and cannot restore reliably. It is only a fallback for an
  unmanaged regular file with a snapshot.
- **Implement XFCE and other DEs by writing environment files.** Rejected for the first
  phase because property names and session reload semantics are unstable/unverified and
  environment files only affect newly launched processes. Unsupported DEs use local-proxy
  mode and documented manual variables instead of silent partial support.
- **Use Flatpak/AppImage/Tauri self-updater as the Linux distribution channel.** Rejected
  because sandboxing conflicts with the privileged helper/TUN model, and self-update bypasses
  distro signing and package-manager policy. Distro-native packages are the supported path.