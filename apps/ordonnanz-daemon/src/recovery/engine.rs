//! Daemon recovery round: classify a failed connect, apply safe typed repairs through the
//! helper, verify them and decide whether the caller may retry once.
//!
//! Invariants: only `auto_safe` findings are applied automatically; every plan checked by
//! the budget/history before acting; helper requests are fixed typed primitives (never
//! shell strings or UI input); report evidence comes from static text and safe owner
//! names only; confirmation tokens stay server-side and are single-use.

use std::path::PathBuf;
use std::time::Duration;

use ordonnanz_control::recovery::{
    PortTransport as ControlPortTransport, RecoveryActionRecord, RecoveryActionStatus,
    RecoveryFinding, RecoveryMode, RecoveryOutcome, RecoveryPlatform, RecoveryReport, RecoveryRisk,
    RecoveryScenario, RecoveryTrigger,
};
use ordonnanz_ipc::{
    Envelope, PortOwner, PortTransport, RECOVERY_PORT, Reply, Request, Response,
    verify_owner_for_stop,
};

use super::budget::{ConfirmationToken, RecoveryBudget, RecoveryHistory, TokenError};
use super::classify::{FailureClassification, FailureContext, classify_failure};
use super::snapshot::{
    ConflictSignals, HelperState, PortOwnerKind, PortOwnerSignal, PreflightSnapshot,
};

/// Narrow helper runner used by the recovery engine.
pub trait RecoveryRunner {
    /// Send one typed helper request and return its response or a safe error summary.
    fn request(&mut self, request: Request) -> Result<Response, String>;
}

/// Recovery runner that opens a fresh helper connection for each request.
#[derive(Debug, Clone)]
pub struct HelperSocketRunner {
    socket: Option<PathBuf>,
}

impl HelperSocketRunner {
    /// Build a runner for the configured helper socket/pipe path.
    #[must_use]
    pub fn new(socket: Option<PathBuf>) -> Self {
        Self { socket }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl RecoveryRunner for HelperSocketRunner {
    fn request(&mut self, request: Request) -> Result<Response, String> {
        let Some(socket) = &self.socket else {
            return Err("helper socket is not configured".to_string());
        };
        let path = socket.to_string_lossy().to_string();
        let mut stream = ordonnanz_platform::helper_client::connect(&path)
            .map_err(|_| "helper connection is unavailable".to_string())?;
        let (reply, _) =
            ordonnanz_platform::helper_client::request(&mut stream, &Envelope::new(1, request))
                .map_err(|_| "helper request failed".to_string())?;
        helper_reply_response(reply)
    }
}

#[cfg(target_os = "windows")]
impl RecoveryRunner for HelperSocketRunner {
    fn request(&mut self, request: Request) -> Result<Response, String> {
        let Some(socket) = &self.socket else {
            return Err("helper pipe is not configured".to_string());
        };
        let path = socket.to_string_lossy().to_string();
        let mut stream = ordonnanz_platform::windows_helper::connect_helper_pipe(&path)
            .map_err(|_| "helper connection is unavailable".to_string())?;
        let reply = ordonnanz_platform::windows_helper::helper_pipe_request(
            &mut stream,
            &Envelope::new(1, request),
        )
        .map_err(|_| "helper request failed".to_string())?;
        helper_reply_response(reply)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
impl RecoveryRunner for HelperSocketRunner {
    fn request(&mut self, _request: Request) -> Result<Response, String> {
        Err("the helper recovery runner is not supported on this platform".to_string())
    }
}

fn helper_reply_response(reply: Reply) -> Result<Response, String> {
    match reply.response {
        Response::Rejected { .. } => Err("the helper refused the repair request".to_string()),
        response => Ok(response),
    }
}

/// The desktop platform of this daemon build.
#[must_use]
pub fn current_platform() -> RecoveryPlatform {
    #[cfg(target_os = "windows")]
    {
        RecoveryPlatform::Windows
    }
    #[cfg(target_os = "macos")]
    {
        RecoveryPlatform::Macos
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        RecoveryPlatform::Linux
    }
}

fn is_system_service_host(process_name: &str) -> bool {
    let lower = process_name.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    stem == "svchost"
}

fn port_owner_kind(owner: &PortOwner) -> PortOwnerKind {
    if owner.own_product {
        PortOwnerKind::OwnStale
    } else if owner.protected || is_system_service_host(&owner.process_name) {
        PortOwnerKind::Protected
    } else if owner.service_name.is_some() {
        PortOwnerKind::Service
    } else {
        PortOwnerKind::OrdinaryApp
    }
}

fn port_owner_signal(owner: PortOwner) -> PortOwnerSignal {
    let kind = port_owner_kind(&owner);
    PortOwnerSignal {
        transport: match owner.transport {
            PortTransport::Udp => ControlPortTransport::Udp,
            PortTransport::Tcp => ControlPortTransport::Tcp,
        },
        address: owner.address,
        pid: owner.pid,
        process_name: owner.process_name,
        service_name: owner.service_name,
        app_label: owner.app_label,
        kind,
    }
}

/// Probe the helper for the read-only facts used by the preflight snapshot.
pub fn probe_snapshot(
    platform: RecoveryPlatform,
    mode: RecoveryMode,
    runner: &mut dyn RecoveryRunner,
) -> PreflightSnapshot {
    let mut snapshot = PreflightSnapshot::ready(platform, mode);
    if mode.uses_helper() {
        match runner.request(Request::HelperStatus) {
            Ok(Response::HelperStatus(info)) => {
                if info.protocol != ordonnanz_ipc::PROTOCOL_VERSION
                    || info.version != env!("CARGO_PKG_VERSION")
                {
                    snapshot.helper.state = HelperState::VersionMismatch;
                } else if !info
                    .capabilities
                    .iter()
                    .any(|capability| capability == "port-owner-list")
                {
                    snapshot.helper.state = HelperState::CapabilityMissing;
                }
            }
            Ok(_) => snapshot.helper.state = HelperState::CapabilityMissing,
            Err(_) => snapshot.helper.state = HelperState::Missing,
        }
    }
    if matches!(
        platform,
        RecoveryPlatform::Windows | RecoveryPlatform::Macos
    ) && mode.uses_helper()
        && snapshot.helper.state == HelperState::Ready
    {
        if let Ok(Response::PortOwners { owners, .. }) = runner.request(Request::ListPortOwners {
            port: RECOVERY_PORT,
        }) {
            snapshot.conflicts = ConflictSignals {
                port53_owners: owners.into_iter().map(port_owner_signal).collect(),
                competing_tun_adapters: Vec::new(),
            };
        }
    }
    snapshot
}

#[derive(Debug)]
struct PendingConfirmation {
    value: String,
    token: ConfirmationToken,
    finding: RecoveryFinding,
}

/// Bounded daemon recovery state shared by the control backend.
#[derive(Debug, Default)]
pub struct RecoveryEngine {
    budget: RecoveryBudget,
    history: RecoveryHistory,
    latest_report: Option<RecoveryReport>,
    confirmation_tokens: Vec<PendingConfirmation>,
    chain_id: Option<String>,
    active_binding: Option<(String, u64)>,
    next_report_id: u64,
}

/// Result of one recovery round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryRoundResult {
    /// Canonical report for this round.
    pub report: RecoveryReport,
    /// Whether the caller may retry the connection once after applying safe repairs.
    pub retry: bool,
}

impl RecoveryEngine {
    /// Create an empty engine.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an engine restored with the latest persisted report.
    #[must_use]
    pub fn with_latest(latest: Option<RecoveryReport>) -> Self {
        Self {
            latest_report: latest,
            ..Self::default()
        }
    }

    /// Latest sanitized report, when any recovery round ran or was restored.
    #[must_use]
    pub fn latest_report(&self) -> Option<&RecoveryReport> {
        self.latest_report.as_ref()
    }

    /// Start or continue a recovery chain. A new chain resets per-chain counters and
    /// invalidates previous confirmation tokens; rolling history remains bounded by time.
    pub fn begin_attempt(&mut self, chain_id: &str) {
        if self.chain_id.as_deref() != Some(chain_id) {
            self.budget.begin_chain();
            self.confirmation_tokens.clear();
            self.chain_id = Some(chain_id.to_string());
        }
    }

    /// Number of in-window history records for a scenario.
    #[must_use]
    pub fn history_count(&self, scenario: RecoveryScenario, now: i64) -> usize {
        self.history.count(scenario, now)
    }

    /// Mark a previously retrying recovery as successful and clear the scenario history.
    pub fn mark_recovered(&mut self, now: i64) {
        self.history.clear();
        self.confirmation_tokens.clear();
        self.active_binding = None;
        if let Some(report) = self.latest_report.as_mut() {
            if report.outcome == RecoveryOutcome::Retrying {
                report.outcome = RecoveryOutcome::Recovered;
                report.finished_at = Some(now);
                report.summary =
                    "Auto Recovery repaired the connection and it is active.".to_string();
            }
        }
    }

    /// Consume one single-use confirmation token bound to its scenario/chain/attempt.
    ///
    /// # Errors
    ///
    /// Returns a token error when the token is unknown, used, expired or mismatched.
    pub fn consume_confirmation(
        &mut self,
        token_value: &str,
        scenario: RecoveryScenario,
        chain_id: &str,
        attempt_generation: u64,
        now: i64,
    ) -> Result<(), TokenError> {
        let Some(index) = self
            .confirmation_tokens
            .iter()
            .position(|pending| pending.value == token_value)
        else {
            return Err(TokenError::Mismatch);
        };
        let result = self.confirmation_tokens[index].token.consume(
            scenario,
            chain_id,
            attempt_generation,
            now,
        );
        if result.is_ok() {
            self.confirmation_tokens.remove(index);
        }
        result
    }

    /// Validate and consume one pending confirmation finding for the active attempt.
    ///
    /// # Errors
    ///
    /// Returns a token error when the token is unknown, used, expired or mismatched.
    pub fn confirm_finding(
        &mut self,
        token_value: &str,
        scenario: RecoveryScenario,
        now: i64,
    ) -> Result<RecoveryFinding, TokenError> {
        let Some(index) = self
            .confirmation_tokens
            .iter()
            .position(|pending| pending.value == token_value)
        else {
            return Err(TokenError::Mismatch);
        };
        let Some((chain_id, attempt_generation)) = self.active_binding.clone() else {
            return Err(TokenError::Mismatch);
        };
        self.confirmation_tokens[index].token.consume(
            scenario,
            &chain_id,
            attempt_generation,
            now,
        )?;
        let pending = self.confirmation_tokens.remove(index);
        Ok(pending.finding)
    }

    /// Record the result of one confirmed repair and return the updated latest report.
    pub fn finish_confirmation(
        &mut self,
        scenario: RecoveryScenario,
        action: &str,
        result: Result<String, String>,
        now: i64,
    ) -> RecoveryReport {
        let status = if result.is_ok() {
            RecoveryActionStatus::Applied
        } else {
            RecoveryActionStatus::Failed
        };
        let detail = match result {
            Ok(detail) | Err(detail) => detail,
        };
        let Some(report) = self.latest_report.as_mut() else {
            let outcome = if status == RecoveryActionStatus::Applied {
                RecoveryOutcome::Retrying
            } else {
                RecoveryOutcome::Failed
            };
            let report = RecoveryReport {
                id: "recovery-confirm".to_string(),
                trigger: RecoveryTrigger::FailedConnect,
                platform: current_platform(),
                profile: None,
                started_at: now,
                finished_at: (outcome == RecoveryOutcome::Failed).then_some(now),
                outcome,
                attempts: 1,
                findings: Vec::new(),
                pending_confirmations: Vec::new(),
                actions: vec![RecoveryActionRecord {
                    scenario,
                    action: action.to_string(),
                    status,
                    detail,
                    at: now,
                }],
                summary: "Confirmed repair recorded.".to_string(),
            };
            self.latest_report = Some(report.clone());
            return report;
        };
        report
            .pending_confirmations
            .retain(|finding| finding.scenario != scenario);
        report.actions.push(RecoveryActionRecord {
            scenario,
            action: action.to_string(),
            status,
            detail,
            at: now,
        });
        if status == RecoveryActionStatus::Applied {
            report.outcome = RecoveryOutcome::Retrying;
            report.finished_at = None;
            report.summary =
                "Confirmed repair applied; retry the connection to verify it.".to_string();
        } else {
            report.outcome = RecoveryOutcome::Failed;
            report.finished_at = Some(now);
            report.summary =
                "The confirmed repair failed; check the helper and permissions, then retry."
                    .to_string();
        }
        report.clone()
    }

    /// Run one recovery round for a failed connect attempt.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_failed_attempt(
        &mut self,
        context: &FailureContext,
        snapshot: &PreflightSnapshot,
        runner: &mut dyn RecoveryRunner,
        chain_id: &str,
        attempt_generation: u64,
        profile: Option<&str>,
        now: i64,
    ) -> RecoveryRoundResult {
        self.begin_attempt(chain_id);
        self.active_binding = Some((chain_id.to_string(), attempt_generation));
        self.next_report_id = self.next_report_id.saturating_add(1);
        let report_id = format!("recovery-{}", self.next_report_id);
        let started = now;
        let trigger = context.trigger;
        let platform = context.platform;
        let findings = match classify_failure(context, snapshot) {
            FailureClassification::Skipped(reason) => {
                let report = RecoveryReport {
                    id: report_id,
                    trigger,
                    platform,
                    profile: profile.map(str::to_string),
                    started_at: started,
                    finished_at: Some(now),
                    outcome: RecoveryOutcome::Skipped,
                    attempts: 0,
                    findings: Vec::new(),
                    pending_confirmations: Vec::new(),
                    actions: Vec::new(),
                    summary: format!("Automatic recovery was skipped ({}).", reason.as_str()),
                };
                self.latest_report = Some(report.clone());
                return RecoveryRoundResult {
                    report,
                    retry: false,
                };
            }
            FailureClassification::Unmatched => {
                let report = RecoveryReport {
                    id: report_id,
                    trigger,
                    platform,
                    profile: profile.map(str::to_string),
                    started_at: started,
                    finished_at: Some(now),
                    outcome: RecoveryOutcome::Skipped,
                    attempts: 0,
                    findings: Vec::new(),
                    pending_confirmations: Vec::new(),
                    actions: Vec::new(),
                    summary: "No automatic repair matched this connection error.".to_string(),
                };
                self.latest_report = Some(report.clone());
                return RecoveryRoundResult {
                    report,
                    retry: false,
                };
            }
            FailureClassification::Matched {
                mut findings,
                retry,
            } => {
                for finding in &mut findings {
                    self.history.escalate(finding, now);
                }
                (findings, retry)
            }
        };
        let (findings, retry_candidate) = findings;
        if let Err(denial) = self.budget.allow_daemon_round(now) {
            let detail = match denial {
                super::budget::BudgetDenied::ChainDaemonRounds => {
                    "Automatic recovery limit reached for this connection attempt."
                }
                super::budget::BudgetDenied::RollingWindow => {
                    "Automatic recovery is temporarily rate-limited."
                }
                super::budget::BudgetDenied::ChainHostRestarts => {
                    "Automatic core restart limit reached."
                }
            };
            let report = RecoveryReport {
                id: report_id,
                trigger,
                platform,
                profile: profile.map(str::to_string),
                started_at: started,
                finished_at: Some(now),
                outcome: RecoveryOutcome::GuideOnly,
                attempts: 0,
                findings,
                pending_confirmations: Vec::new(),
                actions: Vec::new(),
                summary: detail.to_string(),
            };
            self.record_history(&report.findings, now);
            self.latest_report = Some(report.clone());
            return RecoveryRoundResult {
                report,
                retry: false,
            };
        }

        let mut actions = Vec::new();
        let mut repair_failed = false;
        for finding in findings
            .iter()
            .filter(|finding| finding.risk == RecoveryRisk::AutoSafe)
        {
            match apply_repair(finding, runner) {
                Ok(detail) => actions.push(RecoveryActionRecord {
                    scenario: finding.scenario,
                    action: finding.action.clone(),
                    status: RecoveryActionStatus::Applied,
                    detail,
                    at: now,
                }),
                Err(detail) => {
                    actions.push(RecoveryActionRecord {
                        scenario: finding.scenario,
                        action: finding.action.clone(),
                        status: RecoveryActionStatus::Failed,
                        detail,
                        at: now,
                    });
                    repair_failed = true;
                    break;
                }
            }
        }

        let needs_confirmation: Vec<&RecoveryFinding> = findings
            .iter()
            .filter(|finding| finding.risk == RecoveryRisk::NeedsConfirmation)
            .collect();
        let has_guide_only = findings
            .iter()
            .any(|finding| finding.risk == RecoveryRisk::GuideOnly);

        let (outcome, retry, summary) = if repair_failed {
            (
                RecoveryOutcome::Failed,
                false,
                "Auto Recovery could not complete the repair and stopped before retrying."
                    .to_string(),
            )
        } else if !needs_confirmation.is_empty() {
            (
                RecoveryOutcome::NeedsConfirmation,
                false,
                "Auto Recovery found a problem that needs your confirmation before retrying."
                    .to_string(),
            )
        } else if has_guide_only {
            (
                RecoveryOutcome::GuideOnly,
                false,
                "Auto Recovery found a problem that needs a manual step before retrying."
                    .to_string(),
            )
        } else if !actions.is_empty() && retry_candidate {
            (
                RecoveryOutcome::Retrying,
                true,
                format!(
                    "Auto Recovery applied {} safe repair(s) and is retrying the connection.",
                    actions.len()
                ),
            )
        } else {
            (
                RecoveryOutcome::Failed,
                false,
                "Auto Recovery could not apply a verified repair for this error.".to_string(),
            )
        };

        let mut pending_confirmations = Vec::new();
        for finding in needs_confirmation {
            let mut pending = finding.clone();
            let value = format!("{report_id}-{}", finding.scenario.as_str());
            pending.confirmation_token = Some(value.clone());
            self.confirmation_tokens.push(PendingConfirmation {
                value,
                token: ConfirmationToken::issue(
                    finding.scenario,
                    chain_id,
                    attempt_generation,
                    now,
                ),
                finding: pending.clone(),
            });
            pending_confirmations.push(pending);
            actions.push(RecoveryActionRecord {
                scenario: finding.scenario,
                action: finding.action.clone(),
                status: RecoveryActionStatus::AwaitingConfirmation,
                detail: "waiting for your confirmation".to_string(),
                at: now,
            });
        }

        let report = RecoveryReport {
            id: report_id,
            trigger,
            platform,
            profile: profile.map(str::to_string),
            started_at: started,
            finished_at: (!retry).then_some(now),
            outcome,
            attempts: 1,
            findings,
            pending_confirmations,
            actions,
            summary,
        };
        self.record_history(&report.findings, now);
        self.latest_report = Some(report.clone());
        RecoveryRoundResult { report, retry }
    }

    fn record_history(&mut self, findings: &[RecoveryFinding], now: i64) {
        for finding in findings {
            self.history.record(finding.scenario, now);
        }
    }
}

fn expect_reconciled(response: Response, detail: &str) -> Result<String, String> {
    match response {
        Response::Reconciled { .. } | Response::Ok => Ok(detail.to_string()),
        _ => Err("the helper returned an unexpected response".to_string()),
    }
}

/// Apply one repair that the user explicitly confirmed.
pub fn apply_confirmed_repair(
    finding: &RecoveryFinding,
    runner: &mut dyn RecoveryRunner,
) -> Result<String, String> {
    apply_repair(finding, runner)
}

fn stop_port53_service(
    finding: &RecoveryFinding,
    runner: &mut dyn RecoveryRunner,
) -> Result<String, String> {
    let Some(view) = &finding.owner else {
        return Err("no verified service-hosted owner was identified".to_string());
    };
    let Some(service_name) = view.service_name.clone() else {
        return Err("the finding does not name a service".to_string());
    };
    let owners = match runner.request(Request::ListPortOwners {
        port: RECOVERY_PORT,
    })? {
        Response::PortOwners { owners, .. } => owners,
        _ => return Err("the helper did not return port owners".to_string()),
    };
    ordonnanz_ipc::verify_service_for_stop(&owners, RECOVERY_PORT, &service_name)
        .map_err(|rejection| rejection.detail().to_string())?;
    match runner.request(Request::StopPortService {
        port: RECOVERY_PORT,
        service_name: service_name.clone(),
    })? {
        Response::ServiceStopped { .. } => {}
        _ => return Err("the helper did not confirm stopping the service".to_string()),
    }
    verify_port53_service_released(&service_name, runner)?;
    Ok(format!(
        "stopped {service_name}; it will be restored after disconnect"
    ))
}

fn verify_port53_service_released(
    service_name: &str,
    runner: &mut dyn RecoveryRunner,
) -> Result<(), String> {
    const ATTEMPTS: u32 = 20;
    const RETRY_DELAY: Duration = Duration::from_millis(100);
    for attempt in 0..ATTEMPTS {
        let owners = match runner.request(Request::ListPortOwners {
            port: RECOVERY_PORT,
        })? {
            Response::PortOwners { owners, .. } => owners,
            _ => return Err("the helper did not confirm the port release".to_string()),
        };
        if !owners.iter().any(|owner| {
            owner
                .service_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(service_name))
        }) {
            return Ok(());
        }
        if attempt + 1 < ATTEMPTS {
            std::thread::sleep(RETRY_DELAY);
        }
    }
    Err(format!("{service_name} still holds the DNS port endpoint"))
}

fn apply_repair(
    finding: &RecoveryFinding,
    runner: &mut dyn RecoveryRunner,
) -> Result<String, String> {
    match finding.scenario {
        RecoveryScenario::StaleDnsCache | RecoveryScenario::WindowsDnsResolution => {
            match runner.request(Request::FlushDnsCache)? {
                Response::Ok => Ok("flushed the operating system DNS cache".to_string()),
                _ => Err("the DNS cache flush was not confirmed".to_string()),
            }
        }
        RecoveryScenario::StaleOwnedState
        | RecoveryScenario::StaleSystemIntegration
        | RecoveryScenario::WindowsHelperState
        | RecoveryScenario::LinuxStaleState
        | RecoveryScenario::MacosRoutePfReconcile
        | RecoveryScenario::MacosDnsFallback
        | RecoveryScenario::NetworkChangeReconcile
        | RecoveryScenario::CompetingTunAdapter => {
            let response = runner.request(Request::ReconcileOwnedState)?;
            expect_reconciled(response, "reconciled product-owned tunnel state")
        }
        RecoveryScenario::MacosHelperSessionReset | RecoveryScenario::WindowsStaleSession => {
            let response = runner.request(Request::ResetHelperSession)?;
            expect_reconciled(response, "reset the helper session")
        }
        RecoveryScenario::WindowsPort53Conflict | RecoveryScenario::MacosPort53Conflict => {
            if finding
                .owner
                .as_ref()
                .is_some_and(|owner| owner.service_name.is_some())
            {
                stop_port53_service(finding, runner)
            } else {
                stop_port53_owner(finding, runner)
            }
        }
        RecoveryScenario::LinuxSlowStartup | RecoveryScenario::LinuxProbeConfiguration => Ok(
            "will retry with bounded startup stages and the default probe configuration"
                .to_string(),
        ),
        _ => Err("this repair requires a platform step that is not available here".to_string()),
    }
}

fn stop_port53_owner(
    finding: &RecoveryFinding,
    runner: &mut dyn RecoveryRunner,
) -> Result<String, String> {
    let Some(view) = &finding.owner else {
        return Err("no verified port owner was identified".to_string());
    };
    let transport = match view.transport {
        ControlPortTransport::Udp => PortTransport::Udp,
        ControlPortTransport::Tcp => PortTransport::Tcp,
    };
    let owners = match runner.request(Request::ListPortOwners {
        port: RECOVERY_PORT,
    })? {
        Response::PortOwners { owners, .. } => owners,
        _ => return Err("the helper did not return port owners".to_string()),
    };
    let Some(owner) = owners.iter().find(|owner| {
        owner.pid == view.pid && owner.address == view.address && owner.transport == transport
    }) else {
        return Err("the reported port owner is no longer present".to_string());
    };
    verify_owner_for_stop(
        &owners,
        RECOVERY_PORT,
        transport,
        &view.address,
        view.pid,
        &owner.identity,
    )
    .map_err(|rejection| rejection.detail().to_string())?;
    let identity = owner.identity.clone();
    let process_name = owner.process_name.clone();
    match runner.request(Request::StopPortOwner {
        port: RECOVERY_PORT,
        transport,
        address: view.address.clone(),
        pid: view.pid,
        identity,
    })? {
        Response::PortOwnerStopped { .. } => {}
        _ => return Err("the helper did not confirm stopping the port owner".to_string()),
    }
    let remaining = match runner.request(Request::ListPortOwners {
        port: RECOVERY_PORT,
    })? {
        Response::PortOwners { owners, .. } => owners,
        _ => return Err("the helper did not confirm the port release".to_string()),
    };
    if remaining.iter().any(|owner| {
        owner.pid == view.pid && owner.address == view.address && owner.transport == transport
    }) {
        return Err("the port owner still holds the DNS endpoint".to_string());
    }
    Ok(format!("stopped {process_name}, which was using port 53"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    use ordonnanz_control::recovery::RecoveryTrigger;
    use ordonnanz_ipc::HelperStatusInfo;

    use crate::recovery::snapshot::{CompetingAdapterSignal, PortOwnerSignal};

    struct FakeRunner {
        responses: VecDeque<Result<Response, String>>,
        requests: Vec<Request>,
    }

    impl FakeRunner {
        fn new(responses: Vec<Result<Response, String>>) -> Self {
            Self {
                responses: responses.into(),
                requests: Vec::new(),
            }
        }
    }

    impl RecoveryRunner for FakeRunner {
        fn request(&mut self, request: Request) -> Result<Response, String> {
            self.requests.push(request);
            self.responses
                .pop_front()
                .unwrap_or_else(|| Err("unexpected helper request".to_string()))
        }
    }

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

    fn owner_signal(kind: PortOwnerKind) -> PortOwnerSignal {
        PortOwnerSignal {
            transport: ControlPortTransport::Udp,
            address: "127.0.0.1:53".to_string(),
            pid: 42,
            process_name: "example-dns".to_string(),
            service_name: None,
            app_label: Some("Example DNS".to_string()),
            kind,
        }
    }

    fn ipc_owner() -> PortOwner {
        PortOwner {
            transport: PortTransport::Udp,
            address: "127.0.0.1:53".to_string(),
            pid: 42,
            process_name: "example-dns".to_string(),
            app_label: Some("Example DNS".to_string()),
            service_name: None,
            protected: false,
            own_product: false,
            identity: "opaque-identity".to_string(),
        }
    }

    #[test]
    fn skipped_and_unmatched_failures_do_not_touch_the_helper() {
        let snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        let mut engine = RecoveryEngine::new();
        let mut runner = FakeRunner::new(Vec::new());
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "EINVAL",
                "bad",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Skipped);
        assert!(!result.retry);
        assert!(runner.requests.is_empty());
        assert_eq!(
            engine.latest_report().map(|report| report.outcome),
            Some(RecoveryOutcome::Skipped)
        );

        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "EUNKNOWN",
                "nope",
            ),
            &snapshot,
            &mut runner,
            "chain-b",
            2,
            Some("work"),
            101,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Skipped);
        assert!(!result.retry);
        assert!(runner.requests.is_empty());
    }

    #[test]
    fn auto_safe_dns_repair_flushes_cache_and_retries() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.dns.cache_stale = true;
        let mut engine = RecoveryEngine::new();
        let mut runner = FakeRunner::new(vec![Ok(Response::Ok)]);
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Retrying);
        assert!(result.retry);
        assert_eq!(result.report.actions.len(), 1);
        assert_eq!(
            result.report.actions[0].status,
            RecoveryActionStatus::Applied
        );
        assert_eq!(
            result.report.actions[0].scenario,
            RecoveryScenario::StaleDnsCache
        );
        assert_eq!(runner.requests, vec![Request::FlushDnsCache]);
        assert_eq!(
            result
                .report
                .findings
                .iter()
                .map(|finding| finding.scenario)
                .collect::<Vec<_>>(),
            vec![RecoveryScenario::StaleDnsCache]
        );
        assert_eq!(result.report.finished_at, None);
    }

    #[test]
    fn ordinary_windows_port53_owner_requires_confirmation_then_stops() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.conflicts.port53_owners = vec![owner_signal(PortOwnerKind::OrdinaryApp)];
        let mut engine = RecoveryEngine::new();
        let mut runner = FakeRunner::new(Vec::new());
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "cannot bind the Windows loopback DNS resolver on 127.0.0.1:53",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::NeedsConfirmation);
        assert!(!result.retry);
        assert!(runner.requests.is_empty());
        assert_eq!(
            result.report.findings[0].risk,
            RecoveryRisk::NeedsConfirmation
        );
        assert_eq!(result.report.findings[0].action, "stop-port-owner");
        let token = result.report.pending_confirmations[0]
            .confirmation_token
            .clone()
            .expect("token");
        let finding = engine
            .confirm_finding(&token, RecoveryScenario::WindowsPort53Conflict, 101)
            .expect("confirmed finding");
        let mut helper = FakeRunner::new(vec![
            Ok(Response::PortOwners {
                port: RECOVERY_PORT,
                owners: vec![ipc_owner()],
            }),
            Ok(Response::PortOwnerStopped {
                pid: 42,
                process_name: "example-dns".to_string(),
            }),
            Ok(Response::PortOwners {
                port: RECOVERY_PORT,
                owners: Vec::new(),
            }),
        ]);
        let repair = apply_confirmed_repair(&finding, &mut helper);
        assert!(
            repair
                .as_deref()
                .is_ok_and(|detail| detail.contains("example-dns"))
        );
        assert!(
            helper
                .requests
                .iter()
                .any(|request| { matches!(request, Request::StopPortOwner { .. }) })
        );
        let report = engine.finish_confirmation(
            RecoveryScenario::WindowsPort53Conflict,
            &finding.action,
            repair,
            102,
        );
        assert_eq!(report.outcome, RecoveryOutcome::Retrying);
        assert!(report.pending_confirmations.is_empty());
    }

    #[test]
    fn service_port53_owner_requires_confirmation_then_stops_and_verifies() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        let mut service = owner_signal(PortOwnerKind::Service);
        service.service_name = Some("dnscrypt-proxy".to_string());
        service.process_name = "dnscrypt-proxy.exe".to_string();
        snapshot.conflicts.port53_owners = vec![service];
        let mut engine = RecoveryEngine::new();
        let mut runner = FakeRunner::new(Vec::new());
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "cannot bind the local DNS resolver",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            7,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::NeedsConfirmation);
        assert!(!result.retry);
        assert!(runner.requests.is_empty());
        assert_eq!(
            result.report.findings[0].risk,
            RecoveryRisk::NeedsConfirmation
        );
        assert_eq!(result.report.findings[0].action, "stop-service-and-restore");
        let token = result.report.pending_confirmations[0]
            .confirmation_token
            .clone()
            .expect("token");
        let finding = engine
            .confirm_finding(&token, RecoveryScenario::WindowsPort53Conflict, 101)
            .expect("confirmed finding");
        let mut service_owner = ipc_owner();
        service_owner.process_name = "dnscrypt-proxy.exe".to_string();
        service_owner.service_name = Some("dnscrypt-proxy".to_string());
        let mut helper = FakeRunner::new(vec![
            Ok(Response::PortOwners {
                port: RECOVERY_PORT,
                owners: vec![service_owner],
            }),
            Ok(Response::ServiceStopped {
                service_name: "dnscrypt-proxy".to_string(),
            }),
            Ok(Response::PortOwners {
                port: RECOVERY_PORT,
                owners: Vec::new(),
            }),
        ]);
        let repair = apply_confirmed_repair(&finding, &mut helper);
        assert!(
            repair
                .as_deref()
                .is_ok_and(|detail| detail.contains("dnscrypt-proxy"))
        );
        assert!(helper.requests.iter().any(|request| {
            matches!(
                request,
                Request::StopPortService { service_name, .. }
                    if service_name == "dnscrypt-proxy"
            )
        }));
        let report = engine.finish_confirmation(
            RecoveryScenario::WindowsPort53Conflict,
            &finding.action,
            repair,
            102,
        );
        assert_eq!(report.outcome, RecoveryOutcome::Retrying);
        assert!(report.pending_confirmations.is_empty());
    }

    #[test]
    fn macos_port53_service_requires_confirmation_then_repairs() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        let mut service = owner_signal(PortOwnerKind::Service);
        service.address = "127.0.0.1:53".to_string();
        service.service_name = Some("com.example.dnscrypt-proxy".to_string());
        service.process_name = "dnscrypt-proxy".to_string();
        snapshot.conflicts.port53_owners = vec![service];
        let mut engine = RecoveryEngine::new();
        let mut runner = FakeRunner::new(Vec::new());
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Macos,
                RecoveryMode::Tun,
                "ETUNNEL",
                "DNS forwarder: loopback port 53 is already in use",
            ),
            &snapshot,
            &mut runner,
            "chain-macos",
            1,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::NeedsConfirmation);
        assert!(!result.retry);
        assert!(runner.requests.is_empty());
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::MacosPort53Conflict
        );
        let token = result.report.pending_confirmations[0]
            .confirmation_token
            .clone()
            .expect("token");
        let finding = engine
            .confirm_finding(&token, RecoveryScenario::MacosPort53Conflict, 101)
            .expect("confirmed finding");
        let mut service_owner = ipc_owner();
        service_owner.transport = PortTransport::Udp;
        service_owner.address = "127.0.0.1:53".to_string();
        service_owner.process_name = "dnscrypt-proxy".to_string();
        service_owner.service_name = Some("com.example.dnscrypt-proxy".to_string());
        let mut helper = FakeRunner::new(vec![
            Ok(Response::PortOwners {
                port: RECOVERY_PORT,
                owners: vec![service_owner],
            }),
            Ok(Response::ServiceStopped {
                service_name: "com.example.dnscrypt-proxy".to_string(),
            }),
            Ok(Response::PortOwners {
                port: RECOVERY_PORT,
                owners: Vec::new(),
            }),
        ]);
        let repair = apply_confirmed_repair(&finding, &mut helper);
        assert!(
            repair
                .as_deref()
                .is_ok_and(|detail| detail.contains("com.example.dnscrypt-proxy"))
        );
        assert!(helper.requests.iter().any(|request| matches!(
            request,
            Request::StopPortService { service_name, .. }
                if service_name == "com.example.dnscrypt-proxy"
        )));
        let report = engine.finish_confirmation(
            RecoveryScenario::MacosPort53Conflict,
            &finding.action,
            repair,
            102,
        );
        assert_eq!(report.outcome, RecoveryOutcome::Retrying);
        assert_eq!(report.platform, RecoveryPlatform::Macos);
    }

    #[test]
    fn service_owner_classification_keeps_system_hosts_protected() {
        let mut owner = ipc_owner();
        owner.process_name = "dnscrypt-proxy.exe".to_string();
        owner.service_name = Some("dnscrypt-proxy".to_string());
        assert_eq!(port_owner_kind(&owner), PortOwnerKind::Service);

        owner.process_name = "svchost.exe".to_string();
        assert_eq!(port_owner_kind(&owner), PortOwnerKind::Protected);
    }

    #[test]
    fn unsigned_macos_native_guides_instead_of_repairing() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Native);
        snapshot.signing.state = crate::recovery::snapshot::SigningState::Unsigned;
        snapshot.permissions.native_extension =
            crate::recovery::snapshot::NativeExtensionState::Unavailable;
        let mut engine = RecoveryEngine::new();
        let mut runner = FakeRunner::new(Vec::new());
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Macos,
                RecoveryMode::Native,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::GuideOnly);
        assert!(!result.retry);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::LocalSigningRequired
        );
        assert_eq!(result.report.findings[0].risk, RecoveryRisk::GuideOnly);
        assert!(runner.requests.is_empty());
    }

    #[test]
    fn failed_repair_stops_without_retrying() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.dns.cache_stale = true;
        let mut engine = RecoveryEngine::new();
        let mut runner = FakeRunner::new(vec![Err("helper connection is unavailable".to_string())]);
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Failed);
        assert!(!result.retry);
        assert_eq!(result.report.actions.len(), 1);
        assert_eq!(
            result.report.actions[0].status,
            RecoveryActionStatus::Failed
        );
        assert_eq!(result.report.finished_at, Some(100));
    }

    #[test]
    fn repeat_failure_escalates_and_skips_automatic_repair() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.dns.cache_stale = true;
        let mut engine = RecoveryEngine::new();
        let mut first = FakeRunner::new(vec![Ok(Response::Ok)]);
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut first,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert!(result.retry);
        assert_eq!(
            engine.history_count(RecoveryScenario::StaleDnsCache, 100),
            1
        );

        let mut second = FakeRunner::new(Vec::new());
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut second,
            "chain-a",
            2,
            Some("work"),
            110,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::NeedsConfirmation);
        assert!(!result.retry);
        assert!(second.requests.is_empty());
        assert!(
            result.report.findings[0]
                .evidence
                .contains("(repeated failure)")
        );
    }

    #[test]
    fn chain_budget_stops_further_rounds() {
        let mut engine = RecoveryEngine::new();
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.dns.cache_stale = true;
        let mut runner = FakeRunner::new(vec![Ok(Response::Ok)]);
        let first = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert!(first.retry);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.owned_state.stale_system_proxy = true;
        let mut runner = FakeRunner::new(vec![Ok(Response::Reconciled {
            cleared: vec!["system-proxy".to_string()],
        })]);
        let second = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            2,
            Some("work"),
            110,
        );
        assert!(second.retry);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.owned_state.stale_tunnel_state = true;
        let mut runner = FakeRunner::new(Vec::new());
        let third = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            3,
            Some("work"),
            120,
        );
        assert_eq!(third.report.outcome, RecoveryOutcome::GuideOnly);
        assert!(!third.retry);
        assert!(runner.requests.is_empty());
        assert!(third.report.summary.contains("limit"));
    }

    #[test]
    fn mark_recovered_updates_retrying_report_and_clears_history() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.dns.cache_stale = true;
        let mut engine = RecoveryEngine::new();
        let mut runner = FakeRunner::new(vec![Ok(Response::Ok)]);
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Retrying);
        engine.mark_recovered(120);
        let latest = engine.latest_report().expect("latest report");
        assert_eq!(latest.outcome, RecoveryOutcome::Recovered);
        assert_eq!(latest.finished_at, Some(120));
        assert_eq!(
            engine.history_count(RecoveryScenario::StaleDnsCache, 120),
            0
        );
    }

    #[test]
    fn confirmed_service_repair_waits_for_the_port_release() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        let mut service = owner_signal(PortOwnerKind::Service);
        service.service_name = Some("ExampleDnsService".to_string());
        snapshot.conflicts.port53_owners = vec![service];
        let report = crate::recovery::preflight::evaluate_preflight(&snapshot);
        let finding = report
            .findings
            .into_iter()
            .find(|finding| finding.scenario == RecoveryScenario::WindowsPort53Conflict)
            .expect("port finding");
        let mut service_owner = ipc_owner();
        service_owner.service_name = Some("ExampleDnsService".to_string());
        let mut helper = FakeRunner::new(vec![
            Ok(Response::PortOwners {
                port: RECOVERY_PORT,
                owners: vec![service_owner.clone()],
            }),
            Ok(Response::ServiceStopped {
                service_name: "ExampleDnsService".to_string(),
            }),
            Ok(Response::PortOwners {
                port: RECOVERY_PORT,
                owners: vec![service_owner],
            }),
            Ok(Response::PortOwners {
                port: RECOVERY_PORT,
                owners: Vec::new(),
            }),
        ]);
        let repair = apply_confirmed_repair(&finding, &mut helper);
        assert!(
            repair
                .as_deref()
                .is_ok_and(|detail| detail.contains("ExampleDnsService"))
        );
        assert_eq!(
            helper
                .requests
                .iter()
                .filter(|request| matches!(request, Request::ListPortOwners { .. }))
                .count(),
            3
        );
    }

    #[test]
    fn windows_helper_state_stale_session_and_adapter_use_typed_repairs() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.owned_state.stale_tunnel_state = true;
        let mut engine = RecoveryEngine::new();
        let mut runner = FakeRunner::new(vec![Ok(Response::Reconciled {
            cleared: vec!["routes".to_string(), "dns".to_string()],
        })]);
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Retrying);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::WindowsHelperState
        );
        assert_eq!(runner.requests, vec![Request::ReconcileOwnedState]);

        let snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        let mut routes = context(
            RecoveryPlatform::Windows,
            RecoveryMode::Tun,
            "ETUNNEL",
            "stalled",
        );
        routes.stage = Some("routes".to_string());
        let mut runner = FakeRunner::new(vec![Ok(Response::Reconciled {
            cleared: vec!["helper-session".to_string()],
        })]);
        let result = engine.recover_failed_attempt(
            &routes,
            &snapshot,
            &mut runner,
            "chain-b",
            1,
            Some("work"),
            110,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Retrying);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::WindowsStaleSession
        );
        assert_eq!(runner.requests, vec![Request::ResetHelperSession]);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.conflicts.competing_tun_adapters = vec![CompetingAdapterSignal {
            label: "Other VPN".to_string(),
            classified: true,
        }];
        let mut runner = FakeRunner::new(vec![Ok(Response::Reconciled {
            cleared: vec!["routes".to_string()],
        })]);
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-c",
            1,
            Some("work"),
            120,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Retrying);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::CompetingTunAdapter
        );
        assert_eq!(runner.requests, vec![Request::ReconcileOwnedState]);
    }

    #[test]
    fn macos_session_pf_and_dns_scenarios_use_typed_repairs() {
        let mut engine = RecoveryEngine::new();
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        snapshot.owned_state.stale_helper_snapshot = true;
        let mut runner = FakeRunner::new(vec![Ok(Response::Reconciled {
            cleared: vec!["helper-session".to_string()],
        })]);
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Macos,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Retrying);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::MacosHelperSessionReset
        );
        assert_eq!(runner.requests, vec![Request::ResetHelperSession]);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        snapshot.owned_state.stale_routes_or_pf = true;
        let mut runner = FakeRunner::new(vec![Ok(Response::Reconciled {
            cleared: vec!["pf".to_string()],
        })]);
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Macos,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-b",
            1,
            Some("work"),
            110,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Retrying);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::MacosRoutePfReconcile
        );
        assert_eq!(runner.requests, vec![Request::ReconcileOwnedState]);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        snapshot.dns.startup_check_failed = true;
        let mut runner = FakeRunner::new(vec![Ok(Response::Reconciled {
            cleared: vec!["dns".to_string()],
        })]);
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Macos,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-c",
            1,
            Some("work"),
            120,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Retrying);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::MacosDnsFallback
        );
        assert_eq!(runner.requests, vec![Request::ReconcileOwnedState]);
    }

    #[test]
    fn linux_stale_state_and_slow_startup_use_typed_actions() {
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.owned_state.stale_tunnel_state = true;
        let mut engine = RecoveryEngine::new();
        let mut runner = FakeRunner::new(vec![Ok(Response::Reconciled {
            cleared: vec!["nftables".to_string(), "routes".to_string()],
        })]);
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Retrying);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::LinuxStaleState
        );
        assert_eq!(runner.requests, vec![Request::ReconcileOwnedState]);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        snapshot.core.slow_startup = true;
        let mut runner = FakeRunner::new(Vec::new());
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-b",
            1,
            Some("work"),
            110,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Retrying);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::LinuxSlowStartup
        );
        assert!(result.report.actions[0].detail.contains("bounded startup"));
        assert!(runner.requests.is_empty());

        let snapshot = PreflightSnapshot::ready(RecoveryPlatform::Linux, RecoveryMode::Tun);
        let mut runner = FakeRunner::new(Vec::new());
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Linux,
                RecoveryMode::Tun,
                "ETUNNEL",
                "not connected; failing invariants: []; inconclusive invariants: [LI-4, LI-11, LI-13]; torn down",
            ),
            &snapshot,
            &mut runner,
            "chain-c",
            1,
            Some("work"),
            120,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Retrying);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::LinuxProbeConfiguration
        );
        assert!(runner.requests.is_empty());
    }

    #[test]
    fn distribution_and_unsigned_lifecycle_decisions_are_honest() {
        let mut engine = RecoveryEngine::new();
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Windows, RecoveryMode::Tun);
        snapshot.core.running_stale = true;
        snapshot.core.host_managed = false;
        let mut runner = FakeRunner::new(Vec::new());
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Windows,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-a",
            1,
            Some("work"),
            100,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::GuideOnly);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::CoreStale
        );
        assert_eq!(result.report.findings[0].risk, RecoveryRisk::GuideOnly);
        assert!(!result.retry);

        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        snapshot.core.bundled_present = false;
        let mut runner = FakeRunner::new(Vec::new());
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Macos,
                RecoveryMode::Tun,
                "ETUNNEL",
                "failed",
            ),
            &snapshot,
            &mut runner,
            "chain-b",
            1,
            Some("work"),
            110,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::GuideOnly);
        assert_eq!(
            result.report.findings[0].scenario,
            RecoveryScenario::CoreMissingSidecar
        );
        assert!(!result.retry);
        assert!(runner.requests.is_empty());

        // Unsigned shipped builds are normal for non-native modes.
        let mut snapshot = PreflightSnapshot::ready(RecoveryPlatform::Macos, RecoveryMode::Tun);
        snapshot.signing.state = crate::recovery::snapshot::SigningState::Unsigned;
        let mut runner = FakeRunner::new(Vec::new());
        let result = engine.recover_failed_attempt(
            &context(
                RecoveryPlatform::Macos,
                RecoveryMode::Tun,
                "EUNKNOWN",
                "unexpected",
            ),
            &snapshot,
            &mut runner,
            "chain-c",
            1,
            Some("work"),
            120,
        );
        assert_eq!(result.report.outcome, RecoveryOutcome::Skipped);
        assert!(result.report.findings.is_empty());
        assert!(!result.retry);
    }

    #[test]
    fn probe_snapshot_detects_helper_state_and_port_owner_kinds() {
        let mut runner = FakeRunner::new(vec![Ok(Response::HelperStatus(HelperStatusInfo {
            protocol: 1,
            version: "0.0.0".to_string(),
            capabilities: Vec::new(),
        }))]);
        let snapshot = probe_snapshot(RecoveryPlatform::Windows, RecoveryMode::Tun, &mut runner);
        assert_eq!(snapshot.helper.state, HelperState::VersionMismatch);

        let mut runner = FakeRunner::new(vec![Err("missing".to_string())]);
        let snapshot = probe_snapshot(RecoveryPlatform::Macos, RecoveryMode::Tun, &mut runner);
        assert_eq!(snapshot.helper.state, HelperState::Missing);

        let mut service = ipc_owner();
        service.service_name = Some("ExampleDns".to_string());
        let mut own = ipc_owner();
        own.own_product = true;
        let mut protected = ipc_owner();
        protected.protected = true;
        let mut runner = FakeRunner::new(vec![
            Ok(Response::HelperStatus(HelperStatusInfo::current())),
            Ok(Response::PortOwners {
                port: RECOVERY_PORT,
                owners: vec![ipc_owner(), service, own, protected],
            }),
        ]);
        let snapshot = probe_snapshot(RecoveryPlatform::Windows, RecoveryMode::Tun, &mut runner);
        assert_eq!(snapshot.helper.state, HelperState::Ready);
        let kinds: Vec<PortOwnerKind> = snapshot
            .conflicts
            .port53_owners
            .iter()
            .map(|owner| owner.kind)
            .collect();
        assert_eq!(
            kinds,
            vec![
                PortOwnerKind::OrdinaryApp,
                PortOwnerKind::Service,
                PortOwnerKind::OwnStale,
                PortOwnerKind::Protected
            ]
        );

        let mut service = ipc_owner();
        service.service_name = Some("com.example.dnscrypt-proxy".to_string());
        let mut runner = FakeRunner::new(vec![
            Ok(Response::HelperStatus(HelperStatusInfo::current())),
            Ok(Response::PortOwners {
                port: RECOVERY_PORT,
                owners: vec![service],
            }),
        ]);
        let snapshot = probe_snapshot(RecoveryPlatform::Macos, RecoveryMode::Tun, &mut runner);
        assert_eq!(snapshot.helper.state, HelperState::Ready);
        assert_eq!(snapshot.conflicts.port53_owners.len(), 1);
        assert_eq!(
            snapshot.conflicts.port53_owners[0].service_name.as_deref(),
            Some("com.example.dnscrypt-proxy")
        );
    }
}
