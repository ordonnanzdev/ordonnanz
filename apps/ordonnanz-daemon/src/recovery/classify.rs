//! Failure classification for desktop connect attempts.
//!
//! Invariants: configuration/cancellation errors are never auto-repaired; structured error
//! codes and snapshot facts take precedence over narrow, case-insensitive message patterns;
//! findings are deduplicated by scenario and ordered by risk class; evidence text never
//! copies the raw error message, paths, command lines or credentials.

use ordonnanz_control::recovery::{
    RecoveryFinding, RecoveryMode, RecoveryPlatform, RecoveryRisk, RecoveryScenario,
    RecoveryTrigger,
};

use super::preflight::{evaluate_preflight, risk_rank, severity_for};
use super::snapshot::PreflightSnapshot;

/// Observed context of one failed desktop connect attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureContext {
    /// Desktop platform where the attempt ran.
    pub platform: RecoveryPlatform,
    /// Requested connection mode.
    pub mode: RecoveryMode,
    /// What triggered the recovery path.
    pub trigger: RecoveryTrigger,
    /// Structured daemon/helper error code, when available.
    pub code: String,
    /// Redacted error message used only for narrow fallback matching.
    pub message: String,
    /// Startup stage where the failure occurred, when known.
    pub stage: Option<String>,
}

/// Reason a failure must skip automatic recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The user or caller cancelled the attempt.
    Cancelled,
    /// The request or input was invalid.
    InvalidRequest,
    /// The configuration or profile document is invalid.
    InvalidConfig,
    /// The requested profile or resource does not exist.
    MissingResource,
}

impl SkipReason {
    /// Stable identifier for reports, events and tests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidConfig => "invalid_config",
            Self::MissingResource => "missing_resource",
        }
    }
}

/// Result of classifying one failed attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureClassification {
    /// The failure is excluded from automatic recovery.
    Skipped(SkipReason),
    /// One or more findings matched; `retry` is true only when every finding is auto-safe.
    Matched {
        /// Ordered, deduplicated findings.
        findings: Vec<RecoveryFinding>,
        /// Whether the engine may retry the connection after applying auto-safe repairs.
        retry: bool,
    },
    /// No catalog scenario matched; the normal error is returned unchanged.
    Unmatched,
}

fn skip_reason(context: &FailureContext) -> Option<SkipReason> {
    let code = context.code.trim();
    if code.eq_ignore_ascii_case("ECANCELLED") {
        Some(SkipReason::Cancelled)
    } else if code.eq_ignore_ascii_case("EINVAL") {
        Some(SkipReason::InvalidRequest)
    } else if code.eq_ignore_ascii_case("ECONFIG") {
        Some(SkipReason::InvalidConfig)
    } else if code.eq_ignore_ascii_case("ENOENT") {
        Some(SkipReason::MissingResource)
    } else {
        None
    }
}

fn helper_auth_scenario(platform: RecoveryPlatform) -> RecoveryScenario {
    match platform {
        RecoveryPlatform::Windows => RecoveryScenario::HelperUnavailable,
        RecoveryPlatform::Macos => RecoveryScenario::MacosHelperAuth,
        RecoveryPlatform::Linux => RecoveryScenario::LinuxHelperAuth,
    }
}

fn fill(
    findings: &mut Vec<RecoveryFinding>,
    scenario: RecoveryScenario,
    risk: RecoveryRisk,
    evidence: &str,
    action: &str,
) {
    if findings.iter().any(|finding| finding.scenario == scenario) {
        return;
    }
    findings.push(RecoveryFinding {
        scenario,
        severity: severity_for(risk),
        evidence: evidence.to_string(),
        owner: None,
        risk,
        action: action.to_string(),
        confirmation_token: None,
    });
}

fn code_finding(
    context: &FailureContext,
) -> Option<(RecoveryScenario, RecoveryRisk, &'static str, &'static str)> {
    let code = context.code.trim();
    if code.eq_ignore_ascii_case("EAUTH") {
        Some((
            helper_auth_scenario(context.platform),
            RecoveryRisk::NeedsConfirmation,
            "The privileged helper needs OS authorization.",
            "authorize-helper",
        ))
    } else if code.eq_ignore_ascii_case("ETUNNELCLEANUP") {
        Some((
            RecoveryScenario::StaleOwnedState,
            RecoveryRisk::AutoSafe,
            "A previous session left product-owned tunnel state to reconcile.",
            "reconcile-owned-state",
        ))
    } else if code.eq_ignore_ascii_case("ENETWAIT") {
        Some((
            RecoveryScenario::NetworkOrServerUnavailable,
            RecoveryRisk::GuideOnly,
            "The network is not ready or the server is unreachable.",
            "retry-connection",
        ))
    } else {
        None
    }
}

fn message_finding(
    context: &FailureContext,
) -> Option<(RecoveryScenario, RecoveryRisk, &'static str, &'static str)> {
    let message = context.message.to_ascii_lowercase();
    let platform = context.platform;
    if platform == RecoveryPlatform::Windows {
        if context.stage.as_deref() == Some("routes") {
            return Some((
                RecoveryScenario::WindowsStaleSession,
                RecoveryRisk::AutoSafe,
                "The Windows helper session stalled while applying tunnel routes.",
                "reset-helper-session",
            ));
        }
        if message.contains("ordonnanz-session-") || message.contains("helper teardown incomplete")
        {
            return Some((
                RecoveryScenario::WindowsStaleSession,
                RecoveryRisk::AutoSafe,
                "A stale Windows helper session remains from a previous attempt.",
                "reset-helper-session",
            ));
        }
        if message.contains("helper recovery journal") || message.contains("stale helper state") {
            return Some((
                RecoveryScenario::WindowsHelperState,
                RecoveryRisk::AutoSafe,
                "Stale product-owned Windows helper state remains from a previous session.",
                "reconcile-helper-state",
            ));
        }
    }
    if (message.contains("cannot bind the windows loopback dns resolver")
        || message.contains("cannot bind the local dns resolver"))
        && platform == RecoveryPlatform::Windows
    {
        return Some((
            RecoveryScenario::WindowsPort53Conflict,
            RecoveryRisk::NeedsConfirmation,
            "A process or service is using the Windows DNS port 53 endpoint.",
            "diagnose-port-owners",
        ));
    }
    if platform == RecoveryPlatform::Macos
        && (message.contains("loopback port 53 is already in use")
            || message.contains("dns forwarder: loopback port 53"))
    {
        return Some((
            RecoveryScenario::MacosPort53Conflict,
            RecoveryRisk::NeedsConfirmation,
            "A process or service is using the macOS DNS port 53 endpoint.",
            "diagnose-port-owners",
        ));
    }
    if platform == RecoveryPlatform::Macos
        && (message.contains("did not start after administrator authorization")
            || message.contains("local network permission"))
    {
        if message.contains("local network permission") {
            return Some((
                RecoveryScenario::MacosLocalNetworkPermission,
                RecoveryRisk::GuideOnly,
                "macOS Local Network permission is required for tunnel traffic.",
                "open-local-network-permission",
            ));
        }
        return Some((
            RecoveryScenario::MacosHelperAuth,
            RecoveryRisk::NeedsConfirmation,
            "The macOS privileged helper needs administrator authorization.",
            "authorize-helper",
        ));
    }
    if platform == RecoveryPlatform::Macos
        && (message.contains("tunnel dns check failed") || message.contains("tunnel dial failed"))
    {
        if message.contains("tunnel dns check failed") {
            return Some((
                RecoveryScenario::MacosDnsFallback,
                RecoveryRisk::AutoSafe,
                "The tunnel DNS check failed; restore the resolver snapshot or use the configured fallback.",
                "restore-dns-fallback",
            ));
        }
        return Some((
            RecoveryScenario::NetworkOrServerUnavailable,
            RecoveryRisk::GuideOnly,
            "The server name could not be resolved with healthy local state.",
            "retry-connection",
        ));
    }
    if (message.contains("stale snapshot") || message.contains("helper refused opentun"))
        && platform == RecoveryPlatform::Macos
    {
        return Some((
            RecoveryScenario::MacosHelperSessionReset,
            RecoveryRisk::AutoSafe,
            "The macOS helper session snapshot is stale.",
            "reset-helper-session",
        ));
    }
    if (message.contains("pfctl") || message.contains("server permit"))
        && platform == RecoveryPlatform::Macos
    {
        return Some((
            RecoveryScenario::MacosRoutePfReconcile,
            RecoveryRisk::AutoSafe,
            "macOS PF rules or server-permit routes failed to apply.",
            "reconcile-routes-and-pf",
        ));
    }
    if message.contains("message is malformed") || message.contains("so_mark") {
        if platform == RecoveryPlatform::Linux {
            return Some((
                RecoveryScenario::LinuxHelperSession,
                RecoveryRisk::AutoSafe,
                "The Linux helper rejected the socket-mark transport request.",
                "reset-helper-session",
            ));
        }
        return None;
    }
    if (message.contains("polkit denied") || message.contains("only trusted callers"))
        && platform == RecoveryPlatform::Linux
    {
        return Some((
            RecoveryScenario::LinuxHelperAuth,
            RecoveryRisk::GuideOnly,
            "Linux polkit denied the privileged helper authorization.",
            "check-helper-authorization",
        ));
    }
    if message.contains("inconclusive invariants") {
        if platform == RecoveryPlatform::Linux {
            return Some((
                RecoveryScenario::LinuxProbeConfiguration,
                RecoveryRisk::AutoSafe,
                "Connection probes were inconclusive with healthy local state.",
                "retry-default-probes",
            ));
        }
        return Some((
            RecoveryScenario::NetworkOrServerUnavailable,
            RecoveryRisk::GuideOnly,
            "Connection probes were inconclusive with healthy local state.",
            "retry-connection",
        ));
    }
    if message.contains("dns test timed out") {
        return Some(match platform {
            RecoveryPlatform::Macos => (
                RecoveryScenario::MacosDnsFallback,
                RecoveryRisk::AutoSafe,
                "The DNS check timed out; restore the resolver snapshot or use the configured fallback.",
                "restore-dns-fallback",
            ),
            RecoveryPlatform::Windows => (
                RecoveryScenario::WindowsDnsResolution,
                RecoveryRisk::AutoSafe,
                "Windows name resolution failed with the tunnel active or starting.",
                "reconcile-dns-resolution",
            ),
            RecoveryPlatform::Linux => (
                RecoveryScenario::LinuxSlowStartup,
                RecoveryRisk::AutoSafe,
                "Connection startup DNS resolution approached its bounded deadline.",
                "restart-session-with-bounded-startup",
            ),
        });
    }
    None
}

/// Classify one failed desktop connect attempt against the shared scenario catalog.
///
/// The snapshot contributes every predicted finding from the preflight evaluator; structured
/// codes and narrow message patterns add a finding only when the snapshot did not already
/// identify the same scenario.
#[must_use]
pub fn classify_failure(
    context: &FailureContext,
    snapshot: &PreflightSnapshot,
) -> FailureClassification {
    if let Some(reason) = skip_reason(context) {
        return FailureClassification::Skipped(reason);
    }
    let report = evaluate_preflight(snapshot);
    let mut findings = report.findings;
    if let Some((scenario, risk, evidence, action)) = code_finding(context) {
        fill(&mut findings, scenario, risk, evidence, action);
    }
    if let Some((scenario, risk, evidence, action)) = message_finding(context) {
        fill(&mut findings, scenario, risk, evidence, action);
    }
    if findings.is_empty() {
        return FailureClassification::Unmatched;
    }
    findings.sort_by_key(|finding| risk_rank(finding.risk));
    let retry = findings
        .iter()
        .all(|finding| finding.risk == RecoveryRisk::AutoSafe);
    FailureClassification::Matched { findings, retry }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::snapshot::{HelperState, PreflightSnapshot};

    fn context(
        platform: RecoveryPlatform,
        mode: RecoveryMode,
        code: &str,
        message: &str,
    ) -> FailureContext {
        FailureContext {
            platform,
            mode,
            trigger: RecoveryTrigger::FailedConnect,
            code: code.to_string(),
            message: message.to_string(),
            stage: None,
        }
    }

    fn scenarios(classification: FailureClassification) -> Vec<RecoveryScenario> {
        match classification {
            FailureClassification::Matched { findings, .. } => findings
                .into_iter()
                .map(|finding| finding.scenario)
                .collect(),
            other => panic!("expected matched classification, got {other:?}"),
        }
    }

    #[test]
    fn configuration_and_cancellation_errors_are_skipped() {
        let snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        let cases = [
            ("ECANCELLED", SkipReason::Cancelled),
            ("einval", SkipReason::InvalidRequest),
            ("ECONFIG", SkipReason::InvalidConfig),
            ("enoent", SkipReason::MissingResource),
        ];
        for (code, reason) in cases {
            let classification = classify_failure(
                &context(
                    RecoveryPlatform::Windows,
                    RecoveryMode::Tun,
                    code,
                    "ignored",
                ),
                &snapshot,
            );
            assert_eq!(classification, FailureClassification::Skipped(reason));
            assert!(!reason.as_str().is_empty());
        }
    }

    #[test]
    fn structured_codes_map_to_platform_findings() {
        let snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        let classification = classify_failure(
            &context(RecoveryPlatform::Macos, RecoveryMode::Tun, "EAUTH", ""),
            &snapshot,
        );
        match classification {
            FailureClassification::Matched { findings, retry } => {
                assert!(!retry);
                assert_eq!(findings.len(), 1);
                assert_eq!(findings[0].scenario, RecoveryScenario::MacosHelperAuth);
                assert_eq!(findings[0].risk, RecoveryRisk::NeedsConfirmation);
                assert_eq!(findings[0].action, "authorize-helper");
            }
            other => panic!("unexpected classification: {other:?}"),
        }

        let classification = classify_failure(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNELCLEANUP",
                "",
            ),
            &PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun),
        );
        match classification {
            FailureClassification::Matched { findings, retry } => {
                assert!(retry);
                assert_eq!(findings[0].scenario, RecoveryScenario::StaleOwnedState);
                assert_eq!(findings[0].risk, RecoveryRisk::AutoSafe);
            }
            other => panic!("unexpected classification: {other:?}"),
        }

        let classification = classify_failure(
            &context(RecoveryPlatform::Windows, RecoveryMode::Tun, "ENETWAIT", ""),
            &PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun),
        );
        match classification {
            FailureClassification::Matched { findings, retry } => {
                assert!(!retry);
                assert_eq!(
                    findings[0].scenario,
                    RecoveryScenario::NetworkOrServerUnavailable
                );
                assert_eq!(findings[0].risk, RecoveryRisk::GuideOnly);
            }
            other => panic!("unexpected classification: {other:?}"),
        }
    }

    #[test]
    fn windows_port53_message_is_platform_narrow() {
        let snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        let classification = classify_failure(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "cannot bind the local DNS resolver: cannot bind the Windows loopback DNS resolver on 127.0.0.1:53",
            ),
            &snapshot,
        );
        match classification {
            FailureClassification::Matched { findings, retry } => {
                assert!(!retry);
                assert_eq!(findings.len(), 1);
                assert_eq!(
                    findings[0].scenario,
                    RecoveryScenario::WindowsPort53Conflict
                );
                assert_eq!(findings[0].risk, RecoveryRisk::NeedsConfirmation);
                assert_eq!(findings[0].action, "diagnose-port-owners");
            }
            other => panic!("unexpected classification: {other:?}"),
        }

        let other_platform = classify_failure(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "cannot bind the Windows loopback DNS resolver on 127.0.0.1:53",
            ),
            &PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun),
        );
        assert_eq!(other_platform, FailureClassification::Unmatched);

        let macos = classify_failure(
            &context(
                RecoveryPlatform::Macos,
                RecoveryMode::Tun,
                "ETUNNEL",
                "helper refused the request: Rejected { reason: Invalid { detail: \"DNS forwarder: loopback port 53 is already in use. Stop the other local DNS service or disconnect the other VPN before reconnecting.\" } }",
            ),
            &PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun),
        );
        match macos {
            FailureClassification::Matched { findings, retry } => {
                assert!(!retry);
                assert_eq!(findings.len(), 1);
                assert_eq!(findings[0].scenario, RecoveryScenario::MacosPort53Conflict);
                assert_eq!(findings[0].risk, RecoveryRisk::NeedsConfirmation);
                assert_eq!(findings[0].action, "diagnose-port-owners");
            }
            other => panic!("unexpected classification: {other:?}"),
        }

        let linux_forwarder = classify_failure(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "DNS forwarder: loopback port 53 is already in use",
            ),
            &PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun),
        );
        assert_eq!(linux_forwarder, FailureClassification::Unmatched);
    }

    #[test]
    fn macos_helper_and_pf_messages_map_to_auto_safe_scenarios() {
        let snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);

        let stale = classify_failure(
            &context(
                RecoveryPlatform::Macos,
                RecoveryMode::Tun,
                "ETUNNEL",
                "helper refused OpenTun: Rejected { reason: StaleSnapshot { offered: 2, current: 7 } }",
            ),
            &snapshot,
        );
        assert_eq!(
            scenarios(stale),
            vec![RecoveryScenario::MacosHelperSessionReset]
        );

        let pfctl = classify_failure(
            &context(
                RecoveryPlatform::Macos,
                RecoveryMode::Tun,
                "ETUNNEL",
                "helper refused the request: platform refused: pfctl: /sbin/pfctl failed",
            ),
            &snapshot,
        );
        assert_eq!(
            scenarios(pfctl),
            vec![RecoveryScenario::MacosRoutePfReconcile]
        );

        let wrong_platform = classify_failure(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "helper refused OpenTun: StaleSnapshot",
            ),
            &PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun),
        );
        assert_eq!(wrong_platform, FailureClassification::Unmatched);
    }

    #[test]
    fn linux_helper_messages_map_to_session_or_auth_findings() {
        let linux = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        let mark = classify_failure(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "helper rejected socket mark: Invalid { detail: \"message is malformed\" }",
            ),
            &linux,
        );
        match mark {
            FailureClassification::Matched { findings, retry } => {
                assert!(retry);
                assert_eq!(findings[0].scenario, RecoveryScenario::LinuxHelperSession);
                assert_eq!(findings[0].risk, RecoveryRisk::AutoSafe);
            }
            other => panic!("unexpected classification: {other:?}"),
        }

        let polkit = classify_failure(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "polkit denied org.ordonnanz.helper.manage: Only trusted callers",
            ),
            &linux,
        );
        match polkit {
            FailureClassification::Matched { findings, retry } => {
                assert!(!retry);
                assert_eq!(findings[0].scenario, RecoveryScenario::LinuxHelperAuth);
                assert_eq!(findings[0].risk, RecoveryRisk::GuideOnly);
            }
            other => panic!("unexpected classification: {other:?}"),
        }
    }

    #[test]
    fn inconclusive_probes_and_dns_timeout_are_platform_specific() {
        let probes_message = "not connected; failing invariants: []; inconclusive invariants: [LI-4, LI-11, LI-13]; torn down";
        let linux = classify_failure(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                probes_message,
            ),
            &PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun),
        );
        assert_eq!(
            scenarios(linux),
            vec![RecoveryScenario::LinuxProbeConfiguration]
        );

        let windows = classify_failure(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                probes_message,
            ),
            &PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun),
        );
        assert_eq!(
            scenarios(windows),
            vec![RecoveryScenario::NetworkOrServerUnavailable]
        );

        let cases = [
            (
                "dns test timed out",
                RecoveryPlatform::Linux,
                RecoveryScenario::LinuxSlowStartup,
            ),
            (
                "DNS test timed out",
                RecoveryPlatform::Macos,
                RecoveryScenario::MacosDnsFallback,
            ),
            (
                "DNS test timed out",
                RecoveryPlatform::Windows,
                RecoveryScenario::WindowsDnsResolution,
            ),
        ];
        for (message, platform, expected) in cases {
            let mode = RecoveryMode::Tun;
            let classification = classify_failure(
                &context(platform, mode, "ETUNNEL", message),
                &PreflightSnapshot::ready(platform, mode),
            );
            assert_eq!(scenarios(classification), vec![expected]);
        }
    }

    #[test]
    fn snapshot_findings_are_merged_deduplicated_and_ordered() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.dns.cache_stale = true;
        let classification = classify_failure(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "some error",
            ),
            &snapshot,
        );
        match classification {
            FailureClassification::Matched { findings, retry } => {
                assert!(retry);
                assert_eq!(findings.len(), 1);
                assert_eq!(findings[0].scenario, RecoveryScenario::StaleDnsCache);
            }
            other => panic!("unexpected classification: {other:?}"),
        }

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.helper.state = HelperState::Missing;
        snapshot.dns.cache_stale = true;
        let classification = classify_failure(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "some error",
            ),
            &snapshot,
        );
        match classification {
            FailureClassification::Matched { findings, retry } => {
                assert!(!retry);
                assert_eq!(findings.len(), 2);
                assert_eq!(findings[0].scenario, RecoveryScenario::HelperUnavailable);
                assert_eq!(findings[0].risk, RecoveryRisk::NeedsConfirmation);
                assert_eq!(findings[1].scenario, RecoveryScenario::StaleDnsCache);
            }
            other => panic!("unexpected classification: {other:?}"),
        }

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.conflicts.port53_owners = vec![crate::recovery::snapshot::PortOwnerSignal {
            transport: ordonnanz_control::recovery::PortTransport::Udp,
            address: "127.0.0.1:53".to_string(),
            pid: 5,
            process_name: "example-dns".to_string(),
            service_name: None,
            app_label: None,
            kind: crate::recovery::snapshot::PortOwnerKind::OrdinaryApp,
        }];
        let classification = classify_failure(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "cannot bind the Windows loopback DNS resolver on 127.0.0.1:53",
            ),
            &snapshot,
        );
        match classification {
            FailureClassification::Matched { findings, retry } => {
                assert!(!retry);
                assert_eq!(findings.len(), 1);
                assert_eq!(
                    findings[0].scenario,
                    RecoveryScenario::WindowsPort53Conflict
                );
                assert_eq!(findings[0].risk, RecoveryRisk::NeedsConfirmation);
                assert!(findings[0].evidence.contains("example-dns"));
            }
            other => panic!("unexpected classification: {other:?}"),
        }
    }

    #[test]
    fn windows_stale_session_and_helper_state_messages_are_structured() {
        let snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        let mut routes = context(
            RecoveryPlatform::Windows,
            RecoveryMode::Tun,
            "ETUNNEL",
            "connection stalled",
        );
        routes.stage = Some("routes".to_string());
        let classification = classify_failure(&routes, &snapshot);
        assert_eq!(
            scenarios(classification),
            vec![RecoveryScenario::WindowsStaleSession]
        );
        let stale = classify_failure(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "helper teardown incomplete; stale ordonnanz-session-ab12.exe",
            ),
            &snapshot,
        );
        assert_eq!(
            scenarios(stale),
            vec![RecoveryScenario::WindowsStaleSession]
        );
        let journal = classify_failure(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "helper recovery journal load failed",
            ),
            &snapshot,
        );
        assert_eq!(
            scenarios(journal),
            vec![RecoveryScenario::WindowsHelperState]
        );
    }

    #[test]
    fn env_error_with_no_matching_scenario_is_unmatched() {
        let classification = classify_failure(
            &context(
                RecoveryPlatform::Macos,
                RecoveryMode::Tun,
                "EUNKNOWN",
                "something unexpected happened",
            ),
            &PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun),
        );
        assert_eq!(classification, FailureClassification::Unmatched);
    }
}
