//! Shared Auto Recovery and preflight-prediction contracts.
//!
//! Invariants: scenario, mode and scenario identifiers are stable wire strings (kebab-case
//! scenario IDs, literal mode IDs including `tun+system-proxy`); risk, outcome and status
//! enums use the documented snake_case spelling; these DTOs carry no secrets, paths,
//! command lines, signing identity labels or personal identifiers. The daemon owns the
//! evaluation and repair engine; this module only defines the shared data shapes.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Desktop platform evaluated by preflight and recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryPlatform {
    /// Windows desktop host.
    Windows,
    /// macOS desktop host.
    Macos,
    /// Linux desktop host.
    Linux,
}

impl RecoveryPlatform {
    /// Every desktop platform supported by Auto Recovery.
    pub const ALL: [Self; 3] = [Self::Windows, Self::Macos, Self::Linux];

    /// Stable wire identifier (`windows`, `macos`, `linux`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Linux => "linux",
        }
    }
}

/// Connection mode whose prerequisites and failures are evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub enum RecoveryMode {
    /// TUN capture only.
    #[serde(rename = "tun")]
    Tun,
    /// TUN capture plus local mixed proxy and OS system-proxy settings.
    #[serde(rename = "tun+system-proxy")]
    TunSystemProxy,
    /// TUN capture plus the local mixed proxy listener.
    #[serde(rename = "tun+local-proxy")]
    TunLocalProxy,
    /// Local mixed proxy plus OS system-proxy settings, without TUN.
    #[serde(rename = "system-proxy")]
    SystemProxy,
    /// Local mixed proxy listener only.
    #[serde(rename = "local-proxy")]
    LocalProxy,
    /// Direct-egress optimizer with the TUN helper and DNS optimization, no VPN profile.
    #[serde(rename = "optimizer")]
    Optimizer,
    /// macOS native VPN profile through the Network Extension system extension.
    #[serde(rename = "native")]
    Native,
}

impl RecoveryMode {
    /// Every connection mode in the control API order.
    pub const ALL: [Self; 7] = [
        Self::Tun,
        Self::TunSystemProxy,
        Self::TunLocalProxy,
        Self::SystemProxy,
        Self::LocalProxy,
        Self::Optimizer,
        Self::Native,
    ];

    /// Stable wire identifier matching the settings `connection.mode` values.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tun => "tun",
            Self::TunSystemProxy => "tun+system-proxy",
            Self::TunLocalProxy => "tun+local-proxy",
            Self::SystemProxy => "system-proxy",
            Self::LocalProxy => "local-proxy",
            Self::Optimizer => "optimizer",
            Self::Native => "native",
        }
    }

    /// Parse one wire mode identifier.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.as_str() == value)
    }

    /// Whether the mode captures device traffic through a TUN interface.
    #[must_use]
    pub const fn uses_tun(self) -> bool {
        matches!(
            self,
            Self::Tun | Self::TunSystemProxy | Self::TunLocalProxy | Self::Optimizer | Self::Native
        )
    }

    /// Whether the mode requires the privileged helper path.
    #[must_use]
    pub const fn uses_helper(self) -> bool {
        matches!(
            self,
            Self::Tun | Self::TunSystemProxy | Self::TunLocalProxy | Self::Optimizer
        )
    }

    /// Whether the mode changes OS system-proxy settings.
    #[must_use]
    pub const fn uses_system_proxy(self) -> bool {
        matches!(self, Self::TunSystemProxy | Self::SystemProxy)
    }

    /// Whether the mode starts the local mixed-proxy listener.
    #[must_use]
    pub const fn uses_local_proxy(self) -> bool {
        matches!(
            self,
            Self::TunLocalProxy | Self::TunSystemProxy | Self::SystemProxy | Self::LocalProxy
        )
    }

    /// Whether the mode requires no VPN profile or server.
    #[must_use]
    pub const fn is_profile_free(self) -> bool {
        matches!(self, Self::Optimizer)
    }

    /// Whether this mode is structurally offered on `platform`.
    #[must_use]
    pub const fn platform_supported(self, platform: RecoveryPlatform) -> bool {
        match self {
            Self::Native => matches!(platform, RecoveryPlatform::Macos),
            _ => true,
        }
    }
}

/// Stable identifier for one Auto Recovery / preflight scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RecoveryScenario {
    /// Daemon core control endpoint or process is unavailable.
    CoreUnavailable,
    /// A startup stage stopped making progress past its bounded deadline.
    CoreStalledStartup,
    /// Product-owned routes, TUN, firewall or helper state is stale.
    StaleOwnedState,
    /// A leftover Ordonnanz system proxy or resolver snapshot remains.
    StaleSystemIntegration,
    /// A stale cached DNS answer blocks lookup or startup checks.
    StaleDnsCache,
    /// The privileged helper is missing, stopped or unauthorized.
    HelperUnavailable,
    /// The server or network is unreachable while local state is healthy.
    NetworkOrServerUnavailable,
    /// A Windows process or service owns loopback port 53.
    WindowsPort53Conflict,
    /// A macOS process or service owns loopback port 53.
    MacosPort53Conflict,
    /// A Windows helper session or child command is stale or stuck.
    WindowsStaleSession,
    /// Windows product-owned Wintun, NRPT, route or WFP state is stale.
    WindowsHelperState,
    /// Windows name resolution fails with TUN active or starting.
    WindowsDnsResolution,
    /// macOS helper installation or administrator authorization failed.
    MacosHelperAuth,
    /// macOS helper snapshot is stale after an interrupted session.
    MacosHelperSessionReset,
    /// macOS PF rules or server-permit routes need rebuilding.
    MacosRoutePfReconcile,
    /// macOS DNS capture or fallback resolver check failed.
    MacosDnsFallback,
    /// macOS Local Network permission is missing or denied.
    MacosLocalNetworkPermission,
    /// macOS native VPN extension or setup is missing or unsigned.
    MacosNativeExtension,
    /// Linux daemon control socket or system service is unavailable.
    LinuxDaemonUnavailable,
    /// Linux helper is not running or polkit authorization is denied.
    LinuxHelperAuth,
    /// Linux helper session, capability or socket-mark state failed.
    LinuxHelperSession,
    /// Linux probes were inconclusive with default probe configuration.
    LinuxProbeConfiguration,
    /// Linux nftables, TUN, route, DNS or proxy snapshot is stale.
    LinuxStaleState,
    /// Linux startup near the bounded deadline took too long.
    LinuxSlowStartup,
    /// Running or per-user installed core differs from the bundled core.
    CoreStale,
    /// Bundled daemon, helper or core sidecar is missing or wrong architecture.
    CoreMissingSidecar,
    /// Helper version or protocol does not match the daemon expectation.
    HelperVersionMismatch,
    /// The build is unsigned and a mode needs user-local signing.
    LocalSigningRequired,
    /// Another TUN adapter or default route competes with our TUN path.
    CompetingTunAdapter,
    /// The default gateway, interface or server address changed.
    NetworkChangeReconcile,
    /// The requested mode is unsupported on this platform or session.
    ModeUnavailable,
}

impl RecoveryScenario {
    /// Every scenario in the catalog, in stable catalog order.
    pub const ALL: [Self; 31] = [
        Self::CoreUnavailable,
        Self::CoreStalledStartup,
        Self::StaleOwnedState,
        Self::StaleSystemIntegration,
        Self::StaleDnsCache,
        Self::HelperUnavailable,
        Self::NetworkOrServerUnavailable,
        Self::WindowsPort53Conflict,
        Self::MacosPort53Conflict,
        Self::WindowsStaleSession,
        Self::WindowsHelperState,
        Self::WindowsDnsResolution,
        Self::MacosHelperAuth,
        Self::MacosHelperSessionReset,
        Self::MacosRoutePfReconcile,
        Self::MacosDnsFallback,
        Self::MacosLocalNetworkPermission,
        Self::MacosNativeExtension,
        Self::LinuxDaemonUnavailable,
        Self::LinuxHelperAuth,
        Self::LinuxHelperSession,
        Self::LinuxProbeConfiguration,
        Self::LinuxStaleState,
        Self::LinuxSlowStartup,
        Self::CoreStale,
        Self::CoreMissingSidecar,
        Self::HelperVersionMismatch,
        Self::LocalSigningRequired,
        Self::CompetingTunAdapter,
        Self::NetworkChangeReconcile,
        Self::ModeUnavailable,
    ];

    /// Stable kebab-case scenario identifier used by reports, logs and events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CoreUnavailable => "core-unavailable",
            Self::CoreStalledStartup => "core-stalled-startup",
            Self::StaleOwnedState => "stale-owned-state",
            Self::StaleSystemIntegration => "stale-system-integration",
            Self::StaleDnsCache => "stale-dns-cache",
            Self::HelperUnavailable => "helper-unavailable",
            Self::NetworkOrServerUnavailable => "network-or-server-unavailable",
            Self::WindowsPort53Conflict => "windows-port53-conflict",
            Self::MacosPort53Conflict => "macos-port53-conflict",
            Self::WindowsStaleSession => "windows-stale-session",
            Self::WindowsHelperState => "windows-helper-state",
            Self::WindowsDnsResolution => "windows-dns-resolution",
            Self::MacosHelperAuth => "macos-helper-auth",
            Self::MacosHelperSessionReset => "macos-helper-session-reset",
            Self::MacosRoutePfReconcile => "macos-route-pf-reconcile",
            Self::MacosDnsFallback => "macos-dns-fallback",
            Self::MacosLocalNetworkPermission => "macos-local-network-permission",
            Self::MacosNativeExtension => "macos-native-extension",
            Self::LinuxDaemonUnavailable => "linux-daemon-unavailable",
            Self::LinuxHelperAuth => "linux-helper-auth",
            Self::LinuxHelperSession => "linux-helper-session",
            Self::LinuxProbeConfiguration => "linux-probe-configuration",
            Self::LinuxStaleState => "linux-stale-state",
            Self::LinuxSlowStartup => "linux-slow-startup",
            Self::CoreStale => "core-stale",
            Self::CoreMissingSidecar => "core-missing-sidecar",
            Self::HelperVersionMismatch => "helper-version-mismatch",
            Self::LocalSigningRequired => "local-signing-required",
            Self::CompetingTunAdapter => "competing-tun-adapter",
            Self::NetworkChangeReconcile => "network-change-reconcile",
            Self::ModeUnavailable => "mode-unavailable",
        }
    }

    /// Parse one scenario wire identifier.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|scenario| scenario.as_str() == value)
    }
}

/// How a recovery or preflight finding may be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryRisk {
    /// Reversible, product-scoped repair executed without a prompt.
    AutoSafe,
    /// Requires one explicit user confirmation or OS authorization prompt.
    NeedsConfirmation,
    /// Detected and explained; the user must apply the next step manually.
    GuideOnly,
}

/// Display severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoverySeverity {
    /// Informational finding.
    Info,
    /// Warning that may block or degrade a connection.
    Warning,
    /// Error that blocks the requested attempt.
    Error,
}

/// Overall outcome of one recovery report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryOutcome {
    /// The connection became active after recovery.
    Recovered,
    /// Recovery is applying repairs or waiting for the retry result.
    Retrying,
    /// Recovery finished without an automatic fix.
    Failed,
    /// A finding waits for one explicit confirmation.
    NeedsConfirmation,
    /// Only manual guidance remains.
    GuideOnly,
    /// Recovery was skipped (disabled, excluded error or over bounds).
    Skipped,
}

/// What started a recovery report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryTrigger {
    /// A desktop-originated connect attempt failed before becoming active.
    FailedConnect,
    /// A startup stage exceeded its bounded deadline.
    StalledStartup,
    /// The desktop host could not reach or keep its core.
    HostUnavailable,
}

/// One action record inside a recovery report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryActionStatus {
    /// The repair was applied and verified.
    Applied,
    /// The repair precondition no longer matched and was skipped.
    Skipped,
    /// The repair or its verification failed.
    Failed,
    /// The repair awaits an explicit user confirmation.
    AwaitingConfirmation,
}

/// Result of one read-only preflight evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PreflightStatus {
    /// No predicted blocking finding.
    Ready,
    /// Only automatic safe findings exist.
    Fixable,
    /// At least one finding needs user confirmation or OS authorization.
    NeedsConfirmation,
    /// At least one finding requires manual guidance.
    GuideOnly,
}

/// Transport protocol of an endpoint owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PortTransport {
    /// UDP endpoint.
    Udp,
    /// TCP endpoint.
    Tcp,
}

/// Safe description of an owner holding a conflicting endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PortOwnerView {
    /// Endpoint transport.
    pub transport: PortTransport,
    /// Endpoint address such as `127.0.0.1:53`.
    pub address: String,
    /// Process identifier of the verified owner.
    pub pid: u32,
    /// Base executable or display name only.
    pub process_name: String,
    /// Hosting service name, when the owner is service-hosted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// Friendly application label, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_label: Option<String>,
}

/// One predicted or diagnosed finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecoveryFinding {
    /// Stable scenario identifier.
    pub scenario: RecoveryScenario,
    /// Display severity.
    pub severity: RecoverySeverity,
    /// Redacted, user-readable evidence summary.
    pub evidence: String,
    /// Interfering endpoint owner, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<PortOwnerView>,
    /// How the finding may be applied.
    pub risk: RecoveryRisk,
    /// Stable action identifier or label.
    pub action: String,
    /// Single-use confirmation token, only for active confirmations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_token: Option<String>,
}

/// One executed or pending action inside a recovery report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecoveryActionRecord {
    /// Scenario that selected this action.
    pub scenario: RecoveryScenario,
    /// Stable action identifier.
    pub action: String,
    /// Execution status.
    pub status: RecoveryActionStatus,
    /// Redacted result detail.
    pub detail: String,
    /// Unix seconds when the action was recorded.
    pub at: i64,
}

/// Canonical report for one recover round or latest daemon report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecoveryReport {
    /// Report identifier for this recovery round.
    pub id: String,
    /// What triggered the recovery.
    pub trigger: RecoveryTrigger,
    /// Platform that produced this report.
    pub platform: RecoveryPlatform,
    /// Profile name involved, when the scenario is profile-scoped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Unix seconds when the recovery started.
    pub started_at: i64,
    /// Unix seconds when the recovery finished, when terminal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<i64>,
    /// Current or terminal outcome.
    pub outcome: RecoveryOutcome,
    /// Number of recovery attempts in the shared chain.
    pub attempts: u32,
    /// Findings in deterministic catalog order.
    pub findings: Vec<RecoveryFinding>,
    /// Ordered findings that need confirmation and their own tokens.
    #[serde(default)]
    pub pending_confirmations: Vec<RecoveryFinding>,
    /// Executed or pending actions.
    #[serde(default)]
    pub actions: Vec<RecoveryActionRecord>,
    /// Plain-language, safe summary for display.
    pub summary: String,
}

/// Compact recovery summary embedded in `StatusResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecoveryStateView {
    /// Identifier of the latest report.
    pub report_id: String,
    /// Current or terminal outcome of that report.
    pub outcome: RecoveryOutcome,
    /// Number of attempts recorded in the report.
    pub attempts: u32,
    /// Number of findings waiting for one explicit confirmation.
    pub pending_confirmations: usize,
    /// Plain-language safe summary.
    pub summary: String,
}

/// Host-level core recovery supervisor state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HostRecoveryState {
    /// Supervisor status: `idle`, `watching`, `restarted`, `failed` or `external`.
    #[serde(default)]
    pub status: String,
    /// Startup stage that stalled, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// Number of host core restarts recorded by the supervisor.
    #[serde(default)]
    pub attempts: u32,
    /// Plain-language safe summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Unix seconds when the state was last updated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,
}

/// Combined host and daemon recovery state for the desktop bridge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecoveryBundle {
    /// Desktop host core supervisor state.
    #[serde(default)]
    pub host: HostRecoveryState,
    /// Latest daemon recovery report, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon: Option<RecoveryReport>,
}

/// Latest recovery report response (`GET /v1/recovery`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecoveryStatusResponse {
    /// Latest report, when a recovery round ran at least once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<RecoveryReport>,
}

/// Read-only preflight or diagnose request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecoveryPreflightRequest {
    /// Optional mode override; omitted evaluates the current settings mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<RecoveryMode>,
    /// Optional profile context; omitted uses the current profile context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// Request to confirm one pending recovery finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecoveryConfirmRequest {
    /// Single-use confirmation token from the pending finding.
    pub token: String,
    /// Scenario the token belongs to.
    pub scenario: RecoveryScenario,
}

/// Read-only preflight prediction result for one connection mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PreflightReport {
    /// Platform whose signals were evaluated.
    pub platform: RecoveryPlatform,
    /// Requested connection mode.
    pub mode: RecoveryMode,
    /// Overall readiness status.
    pub status: PreflightStatus,
    /// Predicted findings in deterministic catalog order.
    pub findings: Vec<RecoveryFinding>,
    /// Supported alternatives for this snapshot when the mode is unavailable.
    #[serde(default)]
    pub alternatives: Vec<RecoveryMode>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_wire_ids_round_trip() {
        let expected = [
            (RecoveryMode::Tun, "tun"),
            (RecoveryMode::TunSystemProxy, "tun+system-proxy"),
            (RecoveryMode::TunLocalProxy, "tun+local-proxy"),
            (RecoveryMode::SystemProxy, "system-proxy"),
            (RecoveryMode::LocalProxy, "local-proxy"),
            (RecoveryMode::Optimizer, "optimizer"),
            (RecoveryMode::Native, "native"),
        ];
        assert_eq!(RecoveryMode::ALL.len(), expected.len());
        for (mode, wire) in expected {
            assert_eq!(mode.as_str(), wire);
            assert_eq!(
                serde_json::to_string(&mode).expect("serialize mode"),
                format!("\"{wire}\"")
            );
            let parsed: RecoveryMode =
                serde_json::from_str(&format!("\"{wire}\"")).expect("deserialize mode");
            assert_eq!(parsed, mode);
            assert_eq!(RecoveryMode::parse(wire), Some(mode));
        }
        assert_eq!(RecoveryMode::parse("unknown"), None);
    }

    #[test]
    fn platform_wire_ids_round_trip() {
        for platform in RecoveryPlatform::ALL {
            let wire = platform.as_str();
            assert_eq!(
                serde_json::to_string(&platform).expect("serialize platform"),
                format!("\"{wire}\"")
            );
            let parsed: RecoveryPlatform =
                serde_json::from_str(&format!("\"{wire}\"")).expect("deserialize platform");
            assert_eq!(parsed, platform);
        }
    }

    #[test]
    fn scenarios_serialize_as_documented_kebab_ids() {
        let mut seen = std::collections::BTreeSet::new();
        for scenario in RecoveryScenario::ALL {
            let wire = scenario.as_str();
            assert!(seen.insert(wire), "duplicate scenario id {wire}");
            assert!(
                wire.chars().all(|character| character.is_ascii_lowercase()
                    || character.is_ascii_digit()
                    || character == '-'),
                "scenario id must be kebab-case: {wire}"
            );
            assert_eq!(
                serde_json::to_string(&scenario).expect("serialize scenario"),
                format!("\"{wire}\"")
            );
            let parsed: RecoveryScenario =
                serde_json::from_str(&format!("\"{wire}\"")).expect("deserialize scenario");
            assert_eq!(parsed, scenario);
            assert_eq!(RecoveryScenario::parse(wire), Some(scenario));
        }
        assert_eq!(seen.len(), 31);
        assert_eq!(RecoveryScenario::parse("not-a-scenario"), None);
    }

    #[test]
    fn platform_support_only_allows_native_on_macos() {
        for platform in RecoveryPlatform::ALL {
            for mode in RecoveryMode::ALL {
                let expected = mode != RecoveryMode::Native || platform == RecoveryPlatform::Macos;
                assert_eq!(mode.platform_supported(platform), expected);
            }
        }
    }

    #[test]
    fn mode_predicates_match_the_capability_matrix() {
        assert!(RecoveryMode::Tun.uses_tun() && RecoveryMode::Tun.uses_helper());
        assert!(!RecoveryMode::Tun.uses_local_proxy() && !RecoveryMode::Tun.uses_system_proxy());
        assert!(RecoveryMode::TunSystemProxy.uses_system_proxy());
        assert!(RecoveryMode::TunSystemProxy.uses_local_proxy());
        assert!(RecoveryMode::TunLocalProxy.uses_local_proxy());
        assert!(RecoveryMode::SystemProxy.uses_system_proxy());
        assert!(!RecoveryMode::SystemProxy.uses_tun());
        assert!(RecoveryMode::LocalProxy.uses_local_proxy());
        assert!(!RecoveryMode::LocalProxy.uses_tun() && !RecoveryMode::LocalProxy.uses_helper());
        assert!(RecoveryMode::Optimizer.uses_tun() && RecoveryMode::Optimizer.uses_helper());
        assert!(RecoveryMode::Optimizer.is_profile_free());
        assert!(RecoveryMode::Native.uses_tun() && !RecoveryMode::Native.uses_helper());
    }

    #[test]
    fn report_dtos_round_trip_without_secret_fields() {
        let owner = PortOwnerView {
            transport: PortTransport::Udp,
            address: "127.0.0.1:53".to_string(),
            pid: 42,
            process_name: "example-dns".to_string(),
            service_name: None,
            app_label: Some("Example DNS".to_string()),
        };
        let finding = RecoveryFinding {
            scenario: RecoveryScenario::WindowsPort53Conflict,
            severity: RecoverySeverity::Error,
            evidence: "Example DNS is using 127.0.0.1:53".to_string(),
            owner: Some(owner),
            risk: RecoveryRisk::AutoSafe,
            action: "stop-port-owner".to_string(),
            confirmation_token: None,
        };
        let report = RecoveryReport {
            id: "recovery-1".to_string(),
            trigger: RecoveryTrigger::FailedConnect,
            platform: RecoveryPlatform::Windows,
            profile: Some("work".to_string()),
            started_at: 1_700_000_000,
            finished_at: None,
            outcome: RecoveryOutcome::Retrying,
            attempts: 1,
            findings: vec![finding.clone()],
            pending_confirmations: Vec::new(),
            actions: vec![RecoveryActionRecord {
                scenario: RecoveryScenario::WindowsPort53Conflict,
                action: "stop-port-owner".to_string(),
                status: RecoveryActionStatus::Applied,
                detail: "stopped example-dns".to_string(),
                at: 1_700_000_001,
            }],
            summary: "Stopped Example DNS and retrying the connection.".to_string(),
        };
        let json = serde_json::to_string(&report).expect("serialize report");
        let parsed: RecoveryReport = serde_json::from_str(&json).expect("deserialize report");
        assert_eq!(parsed, report);
        assert!(!json.contains("confirmation_token"));

        let preflight = PreflightReport {
            platform: RecoveryPlatform::Macos,
            mode: RecoveryMode::Native,
            status: PreflightStatus::GuideOnly,
            findings: vec![RecoveryFinding {
                scenario: RecoveryScenario::LocalSigningRequired,
                severity: RecoverySeverity::Warning,
                evidence: "This build is unsigned; native VPN needs local signing.".to_string(),
                owner: None,
                risk: RecoveryRisk::GuideOnly,
                action: "open-local-signing".to_string(),
                confirmation_token: None,
            }],
            alternatives: vec![RecoveryMode::Tun, RecoveryMode::LocalProxy],
        };
        let json = serde_json::to_string(&preflight).expect("serialize preflight");
        let parsed: PreflightReport = serde_json::from_str(&json).expect("deserialize preflight");
        assert_eq!(parsed, preflight);
        assert!(json.contains("\"alternatives\":[\"tun\",\"local-proxy\"]"));
    }

    #[test]
    fn outcome_risk_and_status_wire_ids_match_the_spec() {
        assert_eq!(
            serde_json::to_string(&RecoveryRisk::AutoSafe).expect("risk"),
            "\"auto_safe\""
        );
        assert_eq!(
            serde_json::to_string(&RecoveryRisk::NeedsConfirmation).expect("risk"),
            "\"needs_confirmation\""
        );
        assert_eq!(
            serde_json::to_string(&RecoveryRisk::GuideOnly).expect("risk"),
            "\"guide_only\""
        );
        assert_eq!(
            serde_json::to_string(&RecoveryOutcome::NeedsConfirmation).expect("outcome"),
            "\"needs_confirmation\""
        );
        assert_eq!(
            serde_json::to_string(&PreflightStatus::GuideOnly).expect("status"),
            "\"guide_only\""
        );
        assert_eq!(
            serde_json::to_string(&RecoveryActionStatus::AwaitingConfirmation)
                .expect("action status"),
            "\"awaiting_confirmation\""
        );
    }
}
