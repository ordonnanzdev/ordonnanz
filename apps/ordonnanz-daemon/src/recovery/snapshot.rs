//! Read-only facts consumed by the preflight prediction engine.
//!
//! Invariants: this snapshot stores only safe, bounded observations (no user paths, command
//! lines, certificates or credentials); `PreflightSnapshot::ready` builds a clean baseline
//! for tests and for callers before real probes run. The preflight evaluator borrows the
//! snapshot and never mutates platform state.

use ordonnanz_control::recovery::{PortTransport, RecoveryMode, RecoveryPlatform};

/// Read-only input for one preflight evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightSnapshot {
    /// Desktop platform whose signals were collected.
    pub platform: RecoveryPlatform,
    /// Requested connection mode.
    pub mode: RecoveryMode,
    /// Daemon/host core state.
    pub core: CoreSignals,
    /// Privileged helper availability and capability state.
    pub helper: HelperSignals,
    /// Whether OS system-proxy integration is supported in this session.
    pub system_proxy_supported: bool,
    /// Product-owned state left over from a previous session.
    pub owned_state: OwnedStateSignals,
    /// DNS cache and startup resolution state.
    pub dns: DnsSignals,
    /// Default-route and network-change state.
    pub network: NetworkSignals,
    /// Endpoint and adapter conflicts observed on the host.
    pub conflicts: ConflictSignals,
    /// Unsigned/local-signing state of the installed build.
    pub signing: SigningSignals,
    /// OS permission and native extension state.
    pub permissions: PermissionSignals,
}

impl PreflightSnapshot {
    /// Build a clean baseline snapshot where no known finding exists for a compatible platform
    /// and mode. Native macOS mode assumes a locally signed, activated extension and granted
    /// Local Network permission; other modes keep the unsigned shipped-build state, which is
    /// normal and not a finding.
    #[must_use]
    pub fn ready(platform: RecoveryPlatform, mode: RecoveryMode) -> Self {
        let native_macos = platform == RecoveryPlatform::Macos && mode == RecoveryMode::Native;
        Self {
            platform,
            mode,
            core: CoreSignals {
                bundled_present: true,
                running: true,
                running_stale: false,
                host_managed: true,
                installed_present: false,
                installed_stale: false,
                startup_stalled: false,
                slow_startup: false,
            },
            helper: HelperSignals {
                state: HelperState::Ready,
                tools_ready: true,
            },
            system_proxy_supported: true,
            owned_state: OwnedStateSignals {
                stale_tunnel_state: false,
                stale_system_proxy: false,
                stale_helper_snapshot: false,
                stale_routes_or_pf: false,
            },
            dns: DnsSignals {
                cache_stale: false,
                startup_check_failed: false,
            },
            network: NetworkSignals {
                no_default_route: false,
                network_changed: false,
                probes_inconclusive_only: false,
            },
            conflicts: ConflictSignals::default(),
            signing: SigningSignals {
                state: if native_macos {
                    SigningState::LocallySigned
                } else {
                    SigningState::Unsigned
                },
            },
            permissions: PermissionSignals {
                local_network: if platform == RecoveryPlatform::Macos {
                    PermissionState::Granted
                } else {
                    PermissionState::NotApplicable
                },
                native_extension: if native_macos {
                    NativeExtensionState::Activated
                } else {
                    NativeExtensionState::NotApplicable
                },
            },
        }
    }
}

/// Core/daemon availability and freshness observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreSignals {
    /// Bundled daemon/helper/core sidecars are present for this package.
    pub bundled_present: bool,
    /// A core answers on the control endpoint.
    pub running: bool,
    /// The running core differs from the bundled core by version or size.
    pub running_stale: bool,
    /// The desktop host owns or manages the running core process.
    pub host_managed: bool,
    /// A per-user installed core copy exists.
    pub installed_present: bool,
    /// The per-user installed core differs from the bundled core.
    pub installed_stale: bool,
    /// A startup stage exceeded its bounded deadline.
    pub startup_stalled: bool,
    /// Startup is approaching its bounded deadline (for example a slow DNS stage).
    pub slow_startup: bool,
}

/// Privileged helper readiness on the current platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperState {
    /// Helper is available and authorized.
    Ready,
    /// Helper can be started/restarted without a new OS authorization prompt.
    Restartable,
    /// Helper needs an OS authorization prompt (UAC, polkit, administrator approval).
    NeedsAuthorization,
    /// Helper service/pipe/socket is not installed or configured.
    Missing,
    /// Helper version or protocol does not match the daemon expectation.
    VersionMismatch,
    /// Helper is installed but lacks a required capability (for example socket marking).
    CapabilityMissing,
    /// The OS or polkit denied helper authorization.
    AuthDenied,
}

/// Helper observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperSignals {
    /// Current helper readiness state.
    pub state: HelperState,
    /// Required platform tools are installed (Linux `iproute2` and `nftables`).
    pub tools_ready: bool,
}

/// Product-owned state observations from a previous session or crash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedStateSignals {
    /// Stale product-owned TUN adapters, routes, firewall/WFP/nftables rules or DNS capture.
    pub stale_tunnel_state: bool,
    /// Stale Ordonnanz system-proxy or resolver snapshot.
    pub stale_system_proxy: bool,
    /// Stale helper snapshot or recovery journal state.
    pub stale_helper_snapshot: bool,
    /// Stale macOS PF anchor or server-permit routes.
    pub stale_routes_or_pf: bool,
}

/// DNS observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsSignals {
    /// Cached/negative DNS answers are stale after a failed or crashed session.
    pub cache_stale: bool,
    /// The startup DNS verification or name check failed with TUN active/starting.
    pub startup_check_failed: bool,
}

/// Network observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkSignals {
    /// No default route is available on the host.
    pub no_default_route: bool,
    /// The default gateway, interface or server address changed since the last session.
    pub network_changed: bool,
    /// Only inconclusive leak invariants remain with no failing invariant.
    pub probes_inconclusive_only: bool,
}

/// Classification of a process/service holding a conflicting endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortOwnerKind {
    /// Ordinary third-party application.
    OrdinaryApp,
    /// Service-hosted process (needs confirmation and restore).
    Service,
    /// Protected, OS-critical or unknown owner (guide only).
    Protected,
    /// Stale Ordonnanz process from an interrupted session.
    OwnStale,
}

/// One endpoint owner observation (safe identity only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortOwnerSignal {
    /// Endpoint transport.
    pub transport: PortTransport,
    /// Endpoint address such as `127.0.0.1:53`.
    pub address: String,
    /// Process identifier.
    pub pid: u32,
    /// Base process or executable name only.
    pub process_name: String,
    /// Hosting service name, when service-hosted.
    pub service_name: Option<String>,
    /// Friendly application label, when known.
    pub app_label: Option<String>,
    /// Owner classification used to choose the risk class.
    pub kind: PortOwnerKind,
}

/// One competing TUN adapter observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompetingAdapterSignal {
    /// Display label of the competing adapter (safe local label).
    pub label: String,
    /// Whether the existing classifier recognizes it as a virtual/competing adapter.
    pub classified: bool,
}

/// Endpoint and adapter conflicts observed before or during a connect attempt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConflictSignals {
    /// Owners of the Windows loopback port-53 resolver endpoints.
    pub port53_owners: Vec<PortOwnerSignal>,
    /// Competing TUN adapters/default routes reported by the network map.
    pub competing_tun_adapters: Vec<CompetingAdapterSignal>,
}

/// Unsigned/local-signing state of the installed build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningState {
    /// The build was signed locally by the user.
    LocallySigned,
    /// The shipped artifact is unsigned (the expected distribution state).
    Unsigned,
    /// The build carries an ad-hoc/local signature without full extension setup.
    AdHocSigned,
}

/// Unsigned/local-signing observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningSignals {
    /// Current signing state.
    pub state: SigningState,
}

/// Permission state for one OS capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionState {
    /// Not applicable on this platform or mode.
    NotApplicable,
    /// Permission is granted.
    Granted,
    /// Permission is missing or denied.
    NotGranted,
    /// Permission cannot be determined yet (prompt not shown).
    Unknown,
}

/// macOS native extension state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeExtensionState {
    /// Not applicable on this platform/mode.
    NotApplicable,
    /// System extension is installed and activated.
    Activated,
    /// Installed and waiting for OS approval in System Settings.
    NeedsApproval,
    /// Setup was not run yet.
    NotInstalled,
    /// Native extension cannot be activated in this build (for example unsigned).
    Unavailable,
}

/// OS permission and native extension observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionSignals {
    /// macOS Local Network permission.
    pub local_network: PermissionState,
    /// macOS Network Extension system extension state.
    pub native_extension: NativeExtensionState,
}
