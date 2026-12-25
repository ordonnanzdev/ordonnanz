//! Read-only preflight prediction and the mode decision matrix.
//!
//! Invariants: evaluation is pure (the snapshot is borrowed, nothing is mutated), findings
//! are deduplicated by scenario and ordered by risk class then evaluation order, evidence
//! labels are stripped of paths/control characters and bounded, confirmation tokens are
//! never emitted, and the requested mode is never silently replaced with another mode.

use ordonnanz_control::recovery::{
    PortOwnerView, PreflightReport, PreflightStatus, RecoveryFinding, RecoveryMode,
    RecoveryPlatform, RecoveryRisk, RecoveryScenario, RecoverySeverity,
};

use super::snapshot::{
    HelperState, NativeExtensionState, PermissionState, PortOwnerKind, PortOwnerSignal,
    PreflightSnapshot, SigningState,
};

/// Evaluate a read-only preflight snapshot into the shared preflight report contract.
#[must_use]
pub fn evaluate_preflight(snapshot: &PreflightSnapshot) -> PreflightReport {
    let mut findings = FindingAccumulator::new();
    evaluate_mode_support(snapshot, &mut findings);
    evaluate_core(snapshot, &mut findings);
    evaluate_helper(snapshot, &mut findings);
    evaluate_signing_and_permissions(snapshot, &mut findings);
    evaluate_owned_state(snapshot, &mut findings);
    evaluate_dns(snapshot, &mut findings);
    evaluate_network(snapshot, &mut findings);
    evaluate_conflicts(snapshot, &mut findings);
    findings.order_by_risk();
    let status = status_for(&findings.findings);
    let alternatives = supported_alternatives(snapshot);
    PreflightReport {
        platform: snapshot.platform,
        mode: snapshot.mode,
        status,
        findings: findings.findings,
        alternatives,
    }
}

struct FindingAccumulator {
    findings: Vec<RecoveryFinding>,
    seen: Vec<RecoveryScenario>,
}

impl FindingAccumulator {
    fn new() -> Self {
        Self {
            findings: Vec::new(),
            seen: Vec::new(),
        }
    }

    fn push(
        &mut self,
        scenario: RecoveryScenario,
        risk: RecoveryRisk,
        evidence: impl Into<String>,
        action: &str,
        owner: Option<PortOwnerView>,
    ) {
        if self.seen.contains(&scenario) {
            return;
        }
        self.seen.push(scenario);
        self.findings.push(RecoveryFinding {
            scenario,
            severity: severity_for(risk),
            evidence: evidence.into(),
            owner,
            risk,
            action: action.to_string(),
            confirmation_token: None,
        });
    }

    fn order_by_risk(&mut self) {
        self.findings.sort_by_key(|finding| risk_rank(finding.risk));
    }
}

pub(crate) const fn severity_for(risk: RecoveryRisk) -> RecoverySeverity {
    match risk {
        RecoveryRisk::GuideOnly => RecoverySeverity::Error,
        RecoveryRisk::NeedsConfirmation => RecoverySeverity::Warning,
        RecoveryRisk::AutoSafe => RecoverySeverity::Info,
    }
}

pub(crate) const fn risk_rank(risk: RecoveryRisk) -> u8 {
    match risk {
        RecoveryRisk::GuideOnly => 0,
        RecoveryRisk::NeedsConfirmation => 1,
        RecoveryRisk::AutoSafe => 2,
    }
}

fn status_for(findings: &[RecoveryFinding]) -> PreflightStatus {
    if findings.is_empty() {
        return PreflightStatus::Ready;
    }
    if findings
        .iter()
        .any(|finding| finding.risk == RecoveryRisk::GuideOnly)
    {
        PreflightStatus::GuideOnly
    } else if findings
        .iter()
        .any(|finding| finding.risk == RecoveryRisk::NeedsConfirmation)
    {
        PreflightStatus::NeedsConfirmation
    } else {
        PreflightStatus::Fixable
    }
}

fn evaluate_mode_support(snapshot: &PreflightSnapshot, findings: &mut FindingAccumulator) {
    if !snapshot.mode.platform_supported(snapshot.platform) {
        let evidence = match snapshot.mode {
            RecoveryMode::Native => "Native macOS VPN is only available on macOS.",
            _ => "This connection mode is not supported on this platform.",
        };
        findings.push(
            RecoveryScenario::ModeUnavailable,
            RecoveryRisk::GuideOnly,
            evidence,
            "choose-supported-mode",
            None,
        );
    }
    if snapshot.mode.uses_system_proxy() && !snapshot.system_proxy_supported {
        findings.push(
            RecoveryScenario::ModeUnavailable,
            RecoveryRisk::GuideOnly,
            "System proxy integration is unavailable in this desktop session.",
            "choose-supported-mode",
            None,
        );
    }
}

fn evaluate_core(snapshot: &PreflightSnapshot, findings: &mut FindingAccumulator) {
    let core = &snapshot.core;
    if core.startup_stalled {
        let (risk, action) = if core.host_managed {
            (RecoveryRisk::AutoSafe, "restart-core")
        } else {
            (RecoveryRisk::GuideOnly, "review-core-startup")
        };
        findings.push(
            RecoveryScenario::CoreStalledStartup,
            risk,
            "Connection startup stopped making progress before its deadline.",
            action,
            None,
        );
    } else if core.slow_startup {
        if snapshot.platform == RecoveryPlatform::Linux {
            findings.push(
                RecoveryScenario::LinuxSlowStartup,
                RecoveryRisk::AutoSafe,
                "Connection startup is taking too long near its bounded deadline.",
                "restart-session-with-bounded-startup",
                None,
            );
        } else {
            let (risk, action) = if core.host_managed {
                (RecoveryRisk::AutoSafe, "restart-core")
            } else {
                (RecoveryRisk::GuideOnly, "review-core-startup")
            };
            findings.push(
                RecoveryScenario::CoreStalledStartup,
                risk,
                "Connection startup is taking too long near its bounded deadline.",
                action,
                None,
            );
        }
    }
    if !core.running && !core.startup_stalled {
        if snapshot.platform == RecoveryPlatform::Linux && !core.host_managed {
            findings.push(
                RecoveryScenario::LinuxDaemonUnavailable,
                RecoveryRisk::NeedsConfirmation,
                "The daemon service is not running on this system.",
                "start-daemon-service",
                None,
            );
        } else {
            let (risk, action) = if core.host_managed {
                (RecoveryRisk::AutoSafe, "restart-core")
            } else {
                (RecoveryRisk::GuideOnly, "start-core")
            };
            findings.push(
                RecoveryScenario::CoreUnavailable,
                risk,
                "The core daemon is not answering on its control endpoint.",
                action,
                None,
            );
        }
    }
    if core.running_stale || (core.installed_present && core.installed_stale) {
        let safe = (core.installed_present && core.installed_stale)
            || (core.running_stale && core.host_managed);
        let (risk, action) = if safe {
            (RecoveryRisk::AutoSafe, "update-core")
        } else {
            (RecoveryRisk::GuideOnly, "update-core-manually")
        };
        findings.push(
            RecoveryScenario::CoreStale,
            risk,
            "The running or installed core does not match the bundled core version.",
            action,
            None,
        );
    }
    if !core.bundled_present {
        findings.push(
            RecoveryScenario::CoreMissingSidecar,
            RecoveryRisk::GuideOnly,
            "A bundled core sidecar is missing from this installation.",
            "reinstall-app-package",
            None,
        );
    }
}

fn helper_scenario(platform: RecoveryPlatform) -> RecoveryScenario {
    match platform {
        RecoveryPlatform::Windows => RecoveryScenario::HelperUnavailable,
        RecoveryPlatform::Macos => RecoveryScenario::MacosHelperAuth,
        RecoveryPlatform::Linux => RecoveryScenario::LinuxHelperAuth,
    }
}

fn evaluate_helper(snapshot: &PreflightSnapshot, findings: &mut FindingAccumulator) {
    if !snapshot.mode.uses_helper() {
        return;
    }
    let platform = snapshot.platform;
    let scenario = helper_scenario(platform);
    match snapshot.helper.state {
        HelperState::Ready => {}
        HelperState::Restartable => findings.push(
            scenario,
            RecoveryRisk::AutoSafe,
            "The privileged helper is not running and can be restarted.",
            "restart-helper",
            None,
        ),
        HelperState::NeedsAuthorization => findings.push(
            scenario,
            RecoveryRisk::NeedsConfirmation,
            "The privileged helper needs OS authorization.",
            "authorize-helper",
            None,
        ),
        HelperState::Missing => findings.push(
            scenario,
            RecoveryRisk::NeedsConfirmation,
            "The privileged helper is not installed or configured.",
            "install-helper",
            None,
        ),
        HelperState::VersionMismatch => findings.push(
            RecoveryScenario::HelperVersionMismatch,
            RecoveryRisk::NeedsConfirmation,
            "The privileged helper version does not match this app.",
            "refresh-helper",
            None,
        ),
        HelperState::CapabilityMissing => {
            if platform == RecoveryPlatform::Linux {
                findings.push(
                    RecoveryScenario::LinuxHelperSession,
                    RecoveryRisk::GuideOnly,
                    "The installed helper lacks a required capability; reinstall or update the package.",
                    "reinstall-or-update-package",
                    None,
                );
            } else {
                findings.push(
                    RecoveryScenario::HelperUnavailable,
                    RecoveryRisk::NeedsConfirmation,
                    "The privileged helper needs to be refreshed.",
                    "refresh-helper",
                    None,
                );
            }
        }
        HelperState::AuthDenied => findings.push(
            scenario,
            RecoveryRisk::GuideOnly,
            "The OS denied privileged helper authorization.",
            "check-helper-authorization",
            None,
        ),
    }
    if platform == RecoveryPlatform::Linux && !snapshot.helper.tools_ready {
        findings.push(
            RecoveryScenario::LinuxHelperSession,
            RecoveryRisk::GuideOnly,
            "Linux TUN requires iproute2 and nftables to be installed.",
            "install-required-tools",
            None,
        );
    }
}

fn evaluate_signing_and_permissions(
    snapshot: &PreflightSnapshot,
    findings: &mut FindingAccumulator,
) {
    if snapshot.platform != RecoveryPlatform::Macos {
        return;
    }
    if snapshot.mode == RecoveryMode::Native {
        match snapshot.permissions.native_extension {
            NativeExtensionState::Activated => {}
            NativeExtensionState::Unavailable => {
                if snapshot.signing.state == SigningState::LocallySigned {
                    findings.push(
                        RecoveryScenario::MacosNativeExtension,
                        RecoveryRisk::GuideOnly,
                        "Native VPN setup is unavailable in this build; complete the Network Extension setup.",
                        "complete-native-extension-setup",
                        None,
                    );
                } else {
                    findings.push(
                        RecoveryScenario::LocalSigningRequired,
                        RecoveryRisk::GuideOnly,
                        "This build is unsigned; native VPN needs local signing by the user.",
                        "open-local-signing",
                        None,
                    );
                }
            }
            NativeExtensionState::NeedsApproval => findings.push(
                RecoveryScenario::MacosNativeExtension,
                RecoveryRisk::GuideOnly,
                "Approve the network extension in System Settings to use native VPN.",
                "approve-native-extension",
                None,
            ),
            NativeExtensionState::NotInstalled | NativeExtensionState::NotApplicable => {
                findings.push(
                    RecoveryScenario::MacosNativeExtension,
                    RecoveryRisk::GuideOnly,
                    "Native macOS VPN setup has not been completed yet.",
                    "install-native-extension",
                    None,
                );
            }
        }
    }
    if snapshot.mode.uses_tun() && snapshot.permissions.local_network == PermissionState::NotGranted
    {
        findings.push(
            RecoveryScenario::MacosLocalNetworkPermission,
            RecoveryRisk::GuideOnly,
            "macOS Local Network permission is required for tunnel traffic.",
            "open-local-network-permission",
            None,
        );
    }
}

fn evaluate_owned_state(snapshot: &PreflightSnapshot, findings: &mut FindingAccumulator) {
    let platform = snapshot.platform;
    let owned = &snapshot.owned_state;
    if owned.stale_routes_or_pf && platform == RecoveryPlatform::Macos {
        findings.push(
            RecoveryScenario::MacosRoutePfReconcile,
            RecoveryRisk::AutoSafe,
            "Stale macOS PF rules or server-permit routes need rebuilding.",
            "reconcile-routes-and-pf",
            None,
        );
    }
    if owned.stale_helper_snapshot {
        match platform {
            RecoveryPlatform::Windows => findings.push(
                RecoveryScenario::WindowsHelperState,
                RecoveryRisk::AutoSafe,
                "Stale Windows helper state remains from a previous session.",
                "reconcile-helper-state",
                None,
            ),
            RecoveryPlatform::Macos => findings.push(
                RecoveryScenario::MacosHelperSessionReset,
                RecoveryRisk::AutoSafe,
                "A stale macOS helper session snapshot remains from a previous session.",
                "reset-helper-session",
                None,
            ),
            RecoveryPlatform::Linux => findings.push(
                RecoveryScenario::LinuxStaleState,
                RecoveryRisk::AutoSafe,
                "Stale Linux helper state remains from a previous session.",
                "reconcile-owned-state",
                None,
            ),
        }
    }
    if owned.stale_tunnel_state {
        match platform {
            RecoveryPlatform::Windows => findings.push(
                RecoveryScenario::WindowsHelperState,
                RecoveryRisk::AutoSafe,
                "Stale Windows routes, DNS, firewall or adapter state remains.",
                "reconcile-owned-state",
                None,
            ),
            RecoveryPlatform::Macos => findings.push(
                RecoveryScenario::StaleOwnedState,
                RecoveryRisk::AutoSafe,
                "Stale product-owned tunnel state remains from a previous session.",
                "reconcile-owned-state",
                None,
            ),
            RecoveryPlatform::Linux => findings.push(
                RecoveryScenario::LinuxStaleState,
                RecoveryRisk::AutoSafe,
                "Stale Linux routes, nftables, DNS capture or adapter state remains.",
                "reconcile-owned-state",
                None,
            ),
        }
    }
    if owned.stale_system_proxy {
        findings.push(
            RecoveryScenario::StaleSystemIntegration,
            RecoveryRisk::AutoSafe,
            "A previous Ordonnanz system proxy or resolver snapshot remains.",
            "restore-system-proxy",
            None,
        );
    }
}

fn evaluate_dns(snapshot: &PreflightSnapshot, findings: &mut FindingAccumulator) {
    if snapshot.dns.cache_stale {
        findings.push(
            RecoveryScenario::StaleDnsCache,
            RecoveryRisk::AutoSafe,
            "Cached DNS answers are stale after a failed or interrupted session.",
            "flush-dns-cache",
            None,
        );
    }
    if snapshot.dns.startup_check_failed {
        match snapshot.platform {
            RecoveryPlatform::Macos => findings.push(
                RecoveryScenario::MacosDnsFallback,
                RecoveryRisk::AutoSafe,
                "The startup DNS check failed; restore the resolver snapshot or use the configured fallback.",
                "restore-dns-fallback",
                None,
            ),
            RecoveryPlatform::Windows => findings.push(
                RecoveryScenario::WindowsDnsResolution,
                RecoveryRisk::AutoSafe,
                "Windows name resolution failed with the tunnel active or starting.",
                "reconcile-dns-resolution",
                None,
            ),
            RecoveryPlatform::Linux => findings.push(
                RecoveryScenario::StaleDnsCache,
                RecoveryRisk::AutoSafe,
                "The DNS check failed; flush and reapply the resolver state.",
                "flush-and-reapply-dns",
                None,
            ),
        }
    }
}

fn evaluate_network(snapshot: &PreflightSnapshot, findings: &mut FindingAccumulator) {
    if snapshot.network.no_default_route {
        findings.push(
            RecoveryScenario::NetworkOrServerUnavailable,
            RecoveryRisk::GuideOnly,
            "No default network route is available on the host.",
            "check-network-connection",
            None,
        );
    }
    if snapshot.network.network_changed {
        findings.push(
            RecoveryScenario::NetworkChangeReconcile,
            RecoveryRisk::AutoSafe,
            "The network gateway, interface or server address changed since the last session.",
            "reconcile-network-change",
            None,
        );
    }
    if snapshot.network.probes_inconclusive_only {
        if snapshot.platform == RecoveryPlatform::Linux {
            findings.push(
                RecoveryScenario::LinuxProbeConfiguration,
                RecoveryRisk::AutoSafe,
                "Connection probes were inconclusive with healthy local state.",
                "retry-default-probes",
                None,
            );
        } else {
            findings.push(
                RecoveryScenario::NetworkOrServerUnavailable,
                RecoveryRisk::GuideOnly,
                "Connection probes were inconclusive with healthy local state.",
                "retry-connection",
                None,
            );
        }
    }
}

fn sanitize_label(value: &str) -> String {
    let base = value.rsplit(['/', '\\']).next().unwrap_or(value);
    let cleaned: String = base
        .chars()
        .filter(|character| !character.is_control())
        .take(64)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_service_name(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '@' | '.' | '_' | ':' | '-')
        })
        .take(200)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn owner_view(owner: &PortOwnerSignal) -> PortOwnerView {
    PortOwnerView {
        transport: owner.transport,
        address: sanitize_label(&owner.address),
        pid: owner.pid,
        process_name: sanitize_label(&owner.process_name),
        service_name: owner.service_name.as_deref().map(sanitize_service_name),
        app_label: owner.app_label.as_deref().map(sanitize_label),
    }
}

fn display_owner(owner: &PortOwnerView) -> String {
    owner
        .app_label
        .clone()
        .or_else(|| owner.service_name.clone())
        .unwrap_or_else(|| owner.process_name.clone())
}

const fn owner_rank(kind: PortOwnerKind) -> u8 {
    match kind {
        PortOwnerKind::Protected => 0,
        PortOwnerKind::Service => 1,
        PortOwnerKind::OrdinaryApp => 2,
        PortOwnerKind::OwnStale => 3,
    }
}

fn evaluate_conflicts(snapshot: &PreflightSnapshot, findings: &mut FindingAccumulator) {
    if snapshot.mode.uses_helper() {
        let conflict_scenario = match snapshot.platform {
            RecoveryPlatform::Windows => Some(RecoveryScenario::WindowsPort53Conflict),
            RecoveryPlatform::Macos => Some(RecoveryScenario::MacosPort53Conflict),
            RecoveryPlatform::Linux => None,
        };
        if let Some(conflict_scenario) = conflict_scenario {
            let owners = &snapshot.conflicts.port53_owners;
            let own_stale: Vec<&PortOwnerSignal> = owners
                .iter()
                .filter(|owner| owner.kind == PortOwnerKind::OwnStale)
                .collect();
            let others: Vec<&PortOwnerSignal> = owners
                .iter()
                .filter(|owner| owner.kind != PortOwnerKind::OwnStale)
                .collect();
            if let Some(first_own) = own_stale.first() {
                let view = owner_view(first_own);
                let evidence = format!(
                    "A stale Ordonnanz session process ({}) is using port 53.",
                    view.process_name
                );
                let (scenario, action) = match snapshot.platform {
                    RecoveryPlatform::Macos => (
                        RecoveryScenario::MacosHelperSessionReset,
                        "reset-helper-session",
                    ),
                    _ => (RecoveryScenario::WindowsStaleSession, "stop-stale-session"),
                };
                findings.push(
                    scenario,
                    RecoveryRisk::AutoSafe,
                    evidence,
                    action,
                    Some(view),
                );
            }
            if let Some(first_other) = others.first() {
                let primary = others
                    .iter()
                    .min_by_key(|owner| owner_rank(owner.kind))
                    .copied()
                    .unwrap_or(*first_other);
                let view = owner_view(primary);
                let (risk, action) = match primary.kind {
                    PortOwnerKind::Protected => (RecoveryRisk::GuideOnly, "review-port-owner"),
                    PortOwnerKind::Service => {
                        (RecoveryRisk::NeedsConfirmation, "stop-service-and-restore")
                    }
                    _ => (RecoveryRisk::NeedsConfirmation, "stop-port-owner"),
                };
                let evidence = if others.len() == 1 {
                    format!(
                        "{} is using the DNS port 53 endpoint.",
                        display_owner(&view)
                    )
                } else {
                    format!(
                        "{} endpoints are using DNS port 53; the primary owner is {}.",
                        others.len(),
                        display_owner(&view)
                    )
                };
                findings.push(conflict_scenario, risk, evidence, action, Some(view));
            }
        }
    }
    if snapshot.mode.uses_tun() && snapshot.mode.platform_supported(snapshot.platform) {
        if let Some(first) = snapshot.conflicts.competing_tun_adapters.first() {
            let primary = snapshot
                .conflicts
                .competing_tun_adapters
                .iter()
                .find(|adapter| !adapter.classified)
                .unwrap_or(first);
            let unknown = snapshot
                .conflicts
                .competing_tun_adapters
                .iter()
                .any(|adapter| !adapter.classified);
            let (risk, action) = if unknown {
                (RecoveryRisk::GuideOnly, "review-competing-adapter")
            } else {
                (RecoveryRisk::AutoSafe, "exclude-competing-adapter")
            };
            let evidence = if snapshot.conflicts.competing_tun_adapters.len() == 1 {
                format!(
                    "Another TUN adapter may compete for the default route: {}.",
                    sanitize_label(&primary.label)
                )
            } else {
                format!(
                    "{} TUN adapters may compete for the default route; review {}.",
                    snapshot.conflicts.competing_tun_adapters.len(),
                    sanitize_label(&primary.label)
                )
            };
            findings.push(
                RecoveryScenario::CompetingTunAdapter,
                risk,
                evidence,
                action,
                None,
            );
        }
    }
}

fn helper_ready(snapshot: &PreflightSnapshot) -> bool {
    snapshot.helper.state == HelperState::Ready
        && (snapshot.platform != RecoveryPlatform::Linux || snapshot.helper.tools_ready)
}

fn mode_available_in_snapshot(snapshot: &PreflightSnapshot, mode: RecoveryMode) -> bool {
    if !mode.platform_supported(snapshot.platform) {
        return false;
    }
    if mode.uses_system_proxy() && !snapshot.system_proxy_supported {
        return false;
    }
    if mode.uses_helper() && !helper_ready(snapshot) {
        return false;
    }
    if mode == RecoveryMode::Native {
        return snapshot.permissions.native_extension == NativeExtensionState::Activated;
    }
    true
}

fn supported_alternatives(snapshot: &PreflightSnapshot) -> Vec<RecoveryMode> {
    RecoveryMode::ALL
        .into_iter()
        .filter(|mode| *mode != snapshot.mode && mode_available_in_snapshot(snapshot, *mode))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_control::recovery::PortTransport;

    use crate::recovery::snapshot::{CompetingAdapterSignal, SigningSignals};

    const ALL_PLATFORMS: [RecoveryPlatform; 3] = [
        RecoveryPlatform::Windows,
        RecoveryPlatform::Macos,
        RecoveryPlatform::Linux,
    ];

    fn owner(kind: PortOwnerKind) -> PortOwnerSignal {
        PortOwnerSignal {
            transport: PortTransport::Udp,
            address: "127.0.0.1:53".to_string(),
            pid: 42,
            process_name: "example-dns".to_string(),
            service_name: None,
            app_label: Some("Example DNS".to_string()),
            kind,
        }
    }

    fn finding_for(report: &PreflightReport, scenario: RecoveryScenario) -> &RecoveryFinding {
        report
            .findings
            .iter()
            .find(|finding| finding.scenario == scenario)
            .expect("expected finding")
    }

    #[test]
    fn every_platform_and_mode_has_a_ready_or_honest_baseline() {
        for platform in ALL_PLATFORMS {
            for mode in RecoveryMode::ALL {
                let report = evaluate_preflight(&PreflightSnapshot::ready(platform, mode));
                if mode.platform_supported(platform) {
                    assert_eq!(
                        report.status,
                        PreflightStatus::Ready,
                        "{platform:?} {mode:?}"
                    );
                    assert!(report.findings.is_empty(), "{platform:?} {mode:?}");
                } else {
                    assert_eq!(report.status, PreflightStatus::GuideOnly);
                    assert_eq!(report.findings.len(), 1);
                    assert_eq!(
                        report.findings[0].scenario,
                        RecoveryScenario::ModeUnavailable
                    );
                    assert_eq!(report.findings[0].risk, RecoveryRisk::GuideOnly);
                    assert!(!report.alternatives.contains(&mode));
                    assert!(report.alternatives.contains(&RecoveryMode::LocalProxy));
                }
            }
        }
    }

    #[test]
    fn unsigned_builds_are_normal_except_for_native_macos() {
        for platform in ALL_PLATFORMS {
            for mode in RecoveryMode::ALL {
                if platform == RecoveryPlatform::Macos && mode == RecoveryMode::Native {
                    continue;
                }
                let mut snapshot = PreflightSnapshot::ready(platform, mode);
                snapshot.signing = SigningSignals {
                    state: SigningState::Unsigned,
                };
                let report = evaluate_preflight(&snapshot);
                assert!(
                    report
                        .findings
                        .iter()
                        .all(|finding| finding.scenario != RecoveryScenario::LocalSigningRequired),
                    "{platform:?} {mode:?} must treat unsigned as normal"
                );
            }
        }

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Native);
        snapshot.signing = SigningSignals {
            state: SigningState::Unsigned,
        };
        snapshot.permissions.native_extension = NativeExtensionState::Unavailable;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::GuideOnly);
        let finding = finding_for(&report, RecoveryScenario::LocalSigningRequired);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.action, "open-local-signing");
        assert!(finding.confirmation_token.is_none());
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| { finding.scenario == RecoveryScenario::MacosNativeExtension })
        );

        snapshot.signing.state = SigningState::LocallySigned;
        let report = evaluate_preflight(&snapshot);
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| { finding.scenario == RecoveryScenario::LocalSigningRequired })
        );
        let finding = finding_for(&report, RecoveryScenario::MacosNativeExtension);
        assert_eq!(finding.action, "complete-native-extension-setup");
    }

    #[test]
    fn native_extension_states_are_guide_only() {
        let cases = [
            (
                NativeExtensionState::NeedsApproval,
                "approve-native-extension",
            ),
            (
                NativeExtensionState::NotInstalled,
                "install-native-extension",
            ),
            (
                NativeExtensionState::NotApplicable,
                "install-native-extension",
            ),
        ];
        for (state, action) in cases {
            let mut snapshot =
                PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Native);
            snapshot.permissions.native_extension = state;
            let report = evaluate_preflight(&snapshot);
            assert_eq!(report.status, PreflightStatus::GuideOnly);
            let finding = finding_for(&report, RecoveryScenario::MacosNativeExtension);
            assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
            assert_eq!(finding.action, action);
        }
    }

    #[test]
    fn macos_local_network_permission_guides_tunnel_modes_only_on_macos() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        snapshot.permissions.local_network = PermissionState::NotGranted;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::MacosLocalNetworkPermission);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.action, "open-local-network-permission");

        let mut snapshot =
            PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::LocalProxy);
        snapshot.permissions.local_network = PermissionState::NotGranted;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::Ready);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.permissions.local_network = PermissionState::NotGranted;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::Ready);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Native);
        snapshot.permissions.local_network = PermissionState::NotGranted;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::GuideOnly);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.scenario == RecoveryScenario::MacosLocalNetworkPermission)
        );
    }

    #[test]
    fn core_scenarios_respect_ownership_and_platform() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.core.startup_stalled = true;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::CoreStalledStartup);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(finding.action, "restart-core");

        snapshot.core.host_managed = false;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::CoreStalledStartup);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.action, "review-core-startup");

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.core.slow_startup = true;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::LinuxSlowStartup);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(finding.action, "restart-session-with-bounded-startup");

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.core.slow_startup = true;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::CoreStalledStartup);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.core.running = false;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::CoreUnavailable);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(finding.action, "restart-core");

        snapshot.core.host_managed = false;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::CoreUnavailable);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.action, "start-core");

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.core.running = false;
        snapshot.core.host_managed = false;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::LinuxDaemonUnavailable);
        assert_eq!(finding.risk, RecoveryRisk::NeedsConfirmation);
        assert_eq!(finding.action, "start-daemon-service");

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.core.running_stale = true;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::CoreStale);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(finding.action, "update-core");

        snapshot.core.host_managed = false;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::CoreStale);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.action, "update-core-manually");

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        snapshot.core.installed_present = true;
        snapshot.core.installed_stale = true;
        snapshot.core.host_managed = false;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::CoreStale);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(finding.action, "update-core");

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.core.bundled_present = false;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::CoreMissingSidecar);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.action, "reinstall-app-package");
    }

    #[test]
    fn helper_requirements_only_apply_to_helper_modes_with_platform_scenarios() {
        let platforms = [
            (
                RecoveryPlatform::Windows,
                RecoveryScenario::HelperUnavailable,
            ),
            (RecoveryPlatform::Macos, RecoveryScenario::MacosHelperAuth),
            (RecoveryPlatform::Linux, RecoveryScenario::LinuxHelperAuth),
        ];
        for (platform, scenario) in platforms {
            let mut missing = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            missing.helper.state = HelperState::Missing;
            let report = evaluate_preflight(&missing);
            let finding = finding_for(&report, scenario);
            assert_eq!(finding.risk, RecoveryRisk::NeedsConfirmation);
            assert_eq!(finding.action, "install-helper");

            let mut restartable = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            restartable.helper.state = HelperState::Restartable;
            let report = evaluate_preflight(&restartable);
            let finding = finding_for(&report, scenario);
            assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
            assert_eq!(finding.action, "restart-helper");

            let mut authorized = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            authorized.helper.state = HelperState::NeedsAuthorization;
            let report = evaluate_preflight(&authorized);
            let finding = finding_for(&report, scenario);
            assert_eq!(finding.risk, RecoveryRisk::NeedsConfirmation);
            assert_eq!(finding.action, "authorize-helper");

            let mut denied = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            denied.helper.state = HelperState::AuthDenied;
            let report = evaluate_preflight(&denied);
            let finding = finding_for(&report, scenario);
            assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
            assert_eq!(finding.action, "check-helper-authorization");

            let mut version = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            version.helper.state = HelperState::VersionMismatch;
            let report = evaluate_preflight(&version);
            let finding = finding_for(&report, RecoveryScenario::HelperVersionMismatch);
            assert_eq!(finding.risk, RecoveryRisk::NeedsConfirmation);
            assert_eq!(finding.action, "refresh-helper");
        }
    }

    #[test]
    fn linux_helper_capability_and_tools_are_guide_only_and_helper_is_optional_for_proxy_modes() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.helper.state = HelperState::CapabilityMissing;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::LinuxHelperSession);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.action, "reinstall-or-update-package");

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.helper.tools_ready = false;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::LinuxHelperSession);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.action, "install-required-tools");

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.helper.state = HelperState::CapabilityMissing;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::HelperUnavailable);
        assert_eq!(finding.risk, RecoveryRisk::NeedsConfirmation);
        assert_eq!(finding.action, "refresh-helper");

        let mut snapshot =
            PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::LocalProxy);
        snapshot.helper.state = HelperState::Missing;
        snapshot.helper.tools_ready = false;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::Ready);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Native);
        snapshot.helper.state = HelperState::Missing;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::Ready);
    }

    #[test]
    fn owned_state_maps_to_platform_scenarios_and_deduplicates() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.owned_state.stale_tunnel_state = true;
        snapshot.owned_state.stale_helper_snapshot = true;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|finding| finding.scenario == RecoveryScenario::WindowsHelperState)
                .count(),
            1
        );
        let finding = finding_for(&report, RecoveryScenario::WindowsHelperState);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        snapshot.owned_state.stale_tunnel_state = true;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::StaleOwnedState);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        snapshot.owned_state.stale_routes_or_pf = true;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::MacosRoutePfReconcile);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(finding.action, "reconcile-routes-and-pf");

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        snapshot.owned_state.stale_helper_snapshot = true;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::MacosHelperSessionReset);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(finding.action, "reset-helper-session");

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.owned_state.stale_tunnel_state = true;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::LinuxStaleState);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.owned_state.stale_routes_or_pf = true;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::Ready);

        for platform in ALL_PLATFORMS {
            let mut snapshot = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            snapshot.owned_state.stale_system_proxy = true;
            let report = evaluate_preflight(&snapshot);
            let finding = finding_for(&report, RecoveryScenario::StaleSystemIntegration);
            assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
            assert_eq!(finding.action, "restore-system-proxy");
        }
    }

    #[test]
    fn dns_scenarios_are_platform_specific_and_deduplicated() {
        for platform in ALL_PLATFORMS {
            let mut snapshot = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            snapshot.dns.cache_stale = true;
            let report = evaluate_preflight(&snapshot);
            let finding = finding_for(&report, RecoveryScenario::StaleDnsCache);
            assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
            assert_eq!(finding.action, "flush-dns-cache");
        }

        let expected = [
            (RecoveryPlatform::Macos, RecoveryScenario::MacosDnsFallback),
            (
                RecoveryPlatform::Windows,
                RecoveryScenario::WindowsDnsResolution,
            ),
            (RecoveryPlatform::Linux, RecoveryScenario::StaleDnsCache),
        ];
        for (platform, scenario) in expected {
            let mut snapshot = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            snapshot.dns.startup_check_failed = true;
            let report = evaluate_preflight(&snapshot);
            let finding = finding_for(&report, scenario);
            assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
        }

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.dns.cache_stale = true;
        snapshot.dns.startup_check_failed = true;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|finding| finding.scenario == RecoveryScenario::StaleDnsCache)
                .count(),
            1
        );

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        snapshot.dns.cache_stale = true;
        snapshot.dns.startup_check_failed = true;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.findings.len(), 2);
    }

    #[test]
    fn network_scenarios_map_to_the_right_risk_and_platform() {
        for platform in ALL_PLATFORMS {
            let mut snapshot = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            snapshot.network.no_default_route = true;
            let report = evaluate_preflight(&snapshot);
            let finding = finding_for(&report, RecoveryScenario::NetworkOrServerUnavailable);
            assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
            assert_eq!(finding.action, "check-network-connection");

            let mut snapshot = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            snapshot.network.network_changed = true;
            let report = evaluate_preflight(&snapshot);
            let finding = finding_for(&report, RecoveryScenario::NetworkChangeReconcile);
            assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
            assert_eq!(finding.action, "reconcile-network-change");
        }

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.network.probes_inconclusive_only = true;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::LinuxProbeConfiguration);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(finding.action, "retry-default-probes");

        for platform in [RecoveryPlatform::Windows, RecoveryPlatform::Macos] {
            let mut snapshot = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            snapshot.network.probes_inconclusive_only = true;
            let report = evaluate_preflight(&snapshot);
            let finding = finding_for(&report, RecoveryScenario::NetworkOrServerUnavailable);
            assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
            assert_eq!(finding.action, "retry-connection");
        }
    }

    #[test]
    fn windows_port53_conflict_classifies_owners_and_sanitizes_identity() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        let mut ordinary = owner(PortOwnerKind::OrdinaryApp);
        ordinary.process_name = "C:\\Program Files\\Example\\dns.exe".to_string();
        snapshot.conflicts.port53_owners = vec![ordinary];
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::WindowsPort53Conflict);
        assert_eq!(finding.risk, RecoveryRisk::NeedsConfirmation);
        assert_eq!(finding.action, "stop-port-owner");
        let view = finding.owner.as_ref().expect("owner view");
        assert_eq!(view.process_name, "dns.exe");
        assert_eq!(view.address, "127.0.0.1:53");
        assert!(!finding.evidence.contains("Program Files"));

        let mut service = owner(PortOwnerKind::Service);
        service.service_name = Some("dnscrypt-proxy".to_string());
        service.process_name = "dnscrypt-proxy.exe".to_string();
        snapshot.conflicts.port53_owners = vec![service];
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::WindowsPort53Conflict);
        assert_eq!(finding.risk, RecoveryRisk::NeedsConfirmation);
        assert_eq!(finding.action, "stop-service-and-restore");
        assert_eq!(
            finding
                .owner
                .as_ref()
                .and_then(|owner| owner.service_name.as_deref()),
            Some("dnscrypt-proxy")
        );

        let mut protected = owner(PortOwnerKind::Protected);
        protected.process_name = "system-critical".to_string();
        protected.pid = 7;
        snapshot.conflicts.port53_owners = vec![
            owner(PortOwnerKind::Service),
            protected,
            owner(PortOwnerKind::OrdinaryApp),
        ];
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::WindowsPort53Conflict);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.action, "review-port-owner");
        assert_eq!(finding.owner.as_ref().map(|owner| owner.pid), Some(7));
        assert!(finding.evidence.contains("3 endpoints"));

        let mut stale = owner(PortOwnerKind::OwnStale);
        stale.process_name = "ordonnanzd.exe".to_string();
        stale.pid = 99;
        snapshot.conflicts.port53_owners = vec![stale, owner(PortOwnerKind::OrdinaryApp)];
        let report = evaluate_preflight(&snapshot);
        let stale_finding = finding_for(&report, RecoveryScenario::WindowsStaleSession);
        assert_eq!(stale_finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(stale_finding.action, "stop-stale-session");
        assert_eq!(
            stale_finding.owner.as_ref().map(|owner| owner.pid),
            Some(99)
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.scenario == RecoveryScenario::WindowsPort53Conflict)
        );

        let mut macos = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        let mut service = owner(PortOwnerKind::Service);
        service.service_name = Some("com.example.dnscrypt-proxy".to_string());
        service.process_name = "dnscrypt-proxy".to_string();
        service.app_label = None;
        macos.conflicts.port53_owners = vec![service];
        let report = evaluate_preflight(&macos);
        let finding = finding_for(&report, RecoveryScenario::MacosPort53Conflict);
        assert_eq!(finding.risk, RecoveryRisk::NeedsConfirmation);
        assert_eq!(finding.action, "stop-service-and-restore");
        assert_eq!(
            finding
                .owner
                .as_ref()
                .and_then(|owner| owner.service_name.as_deref()),
            Some("com.example.dnscrypt-proxy")
        );
        assert_eq!(
            finding.evidence,
            "com.example.dnscrypt-proxy is using the DNS port 53 endpoint."
        );

        let mut stale = owner(PortOwnerKind::OwnStale);
        stale.process_name = "ordonnanz-helper".to_string();
        macos.conflicts.port53_owners = vec![stale];
        let report = evaluate_preflight(&macos);
        let stale_finding = finding_for(&report, RecoveryScenario::MacosHelperSessionReset);
        assert_eq!(stale_finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(stale_finding.action, "reset-helper-session");
    }

    #[test]
    fn port53_conflicts_only_apply_to_helper_tun_modes() {
        for platform in [RecoveryPlatform::Windows, RecoveryPlatform::Macos] {
            for mode in [
                RecoveryMode::LocalProxy,
                RecoveryMode::SystemProxy,
                RecoveryMode::Native,
            ] {
                let mut snapshot = PreflightSnapshot::ready(platform, mode);
                snapshot.conflicts.port53_owners = vec![owner(PortOwnerKind::OrdinaryApp)];
                let report = evaluate_preflight(&snapshot);
                assert!(!report.findings.iter().any(|finding| matches!(
                    finding.scenario,
                    RecoveryScenario::WindowsPort53Conflict | RecoveryScenario::MacosPort53Conflict
                )));
            }
            let mut snapshot = PreflightSnapshot::ready(platform, RecoveryMode::Tun);
            snapshot.conflicts.port53_owners = vec![owner(PortOwnerKind::OrdinaryApp)];
            let report = evaluate_preflight(&snapshot);
            let expected = if platform == RecoveryPlatform::Windows {
                RecoveryScenario::WindowsPort53Conflict
            } else {
                RecoveryScenario::MacosPort53Conflict
            };
            let finding = finding_for(&report, expected);
            assert_eq!(finding.risk, RecoveryRisk::NeedsConfirmation);
            assert_eq!(finding.action, "stop-port-owner");
        }
        let mut linux = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        linux.conflicts.port53_owners = vec![owner(PortOwnerKind::OrdinaryApp)];
        let report = evaluate_preflight(&linux);
        assert_eq!(report.status, PreflightStatus::Ready);
        let mut snapshot =
            PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Native);
        snapshot.conflicts.port53_owners = vec![owner(PortOwnerKind::OrdinaryApp)];
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::GuideOnly);
        assert_eq!(
            report.findings[0].scenario,
            RecoveryScenario::ModeUnavailable
        );
        assert_eq!(report.findings.len(), 1);
    }

    #[test]
    fn competing_tun_adapters_are_classified_or_guided_for_tunnel_modes() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.conflicts.competing_tun_adapters = vec![CompetingAdapterSignal {
            label: "Other VPN TUN".to_string(),
            classified: true,
        }];
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::CompetingTunAdapter);
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(finding.action, "exclude-competing-adapter");
        assert!(finding.evidence.contains("Other VPN TUN"));

        snapshot.conflicts.competing_tun_adapters = vec![
            CompetingAdapterSignal {
                label: "Known TUN".to_string(),
                classified: true,
            },
            CompetingAdapterSignal {
                label: "Unknown Adapter".to_string(),
                classified: false,
            },
        ];
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::CompetingTunAdapter);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.action, "review-competing-adapter");
        assert!(finding.evidence.contains("Unknown Adapter"));

        let mut snapshot =
            PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::LocalProxy);
        snapshot.conflicts.competing_tun_adapters = vec![CompetingAdapterSignal {
            label: "Other VPN TUN".to_string(),
            classified: true,
        }];
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::Ready);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.conflicts.competing_tun_adapters = vec![CompetingAdapterSignal {
            label: "Other VPN TUN".to_string(),
            classified: true,
        }];
        let report = evaluate_preflight(&snapshot);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.scenario == RecoveryScenario::CompetingTunAdapter)
        );
    }

    #[test]
    fn unsupported_system_proxy_marks_mode_unavailable_with_explicit_alternatives() {
        let mut snapshot =
            PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::SystemProxy);
        snapshot.system_proxy_supported = false;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::GuideOnly);
        let finding = finding_for(&report, RecoveryScenario::ModeUnavailable);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.action, "choose-supported-mode");
        assert_eq!(
            report.alternatives,
            vec![
                RecoveryMode::Tun,
                RecoveryMode::TunLocalProxy,
                RecoveryMode::LocalProxy,
                RecoveryMode::Optimizer
            ]
        );

        let mut snapshot =
            PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::TunSystemProxy);
        snapshot.system_proxy_supported = false;
        let report = evaluate_preflight(&snapshot);
        let finding = finding_for(&report, RecoveryScenario::ModeUnavailable);
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(
            report.alternatives,
            vec![
                RecoveryMode::Tun,
                RecoveryMode::TunLocalProxy,
                RecoveryMode::LocalProxy,
                RecoveryMode::Optimizer
            ]
        );

        let mut snapshot =
            PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::TunSystemProxy);
        snapshot.system_proxy_supported = false;
        snapshot.helper.state = HelperState::Missing;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::GuideOnly);
        assert_eq!(
            report
                .findings
                .iter()
                .map(|finding| finding.scenario)
                .collect::<Vec<_>>(),
            vec![
                RecoveryScenario::ModeUnavailable,
                RecoveryScenario::HelperUnavailable
            ]
        );
        assert_eq!(report.alternatives, vec![RecoveryMode::LocalProxy]);
    }

    #[test]
    fn findings_are_ordered_by_risk_and_status_uses_the_highest_risk() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Native);
        snapshot.permissions.native_extension = NativeExtensionState::Unavailable;
        snapshot.signing.state = SigningState::Unsigned;
        snapshot.helper.state = HelperState::Missing;
        snapshot.dns.cache_stale = true;
        snapshot.owned_state.stale_system_proxy = true;
        snapshot.network.network_changed = true;
        let report = evaluate_preflight(&snapshot);
        assert_eq!(report.status, PreflightStatus::GuideOnly);
        let risks: Vec<RecoveryRisk> = report.findings.iter().map(|finding| finding.risk).collect();
        let mut sorted = risks.clone();
        sorted.sort_by_key(|risk| risk_rank(*risk));
        assert_eq!(risks, sorted);
        assert_eq!(
            risks
                .iter()
                .filter(|risk| **risk == RecoveryRisk::AutoSafe)
                .count(),
            3
        );
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.confirmation_token.is_none())
        );
        let json = serde_json::to_string(&report).expect("serialize report");
        assert!(!json.contains("confirmation_token"));
    }

    #[test]
    fn preflight_is_deterministic_and_read_only() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.conflicts.port53_owners = vec![owner(PortOwnerKind::OrdinaryApp)];
        snapshot.dns.cache_stale = true;
        let original = snapshot.clone();
        let first = evaluate_preflight(&snapshot);
        let second = evaluate_preflight(&snapshot);
        assert_eq!(first, second);
        assert_eq!(snapshot, original);
    }
}
