//! Recovery bounds, escalation history and confirmation tokens.
//!
//! Invariants: every rolling-window and per-chain check uses caller-supplied Unix timestamps
//! or milliseconds (no wall clock inside the pure core); denied actions mutate no counter;
//! history stores only scenario IDs and timestamps (never raw messages or paths); tokens are
//! single-use, bound to the scenario/chain/attempt and expire after the documented TTL.

use ordonnanz_control::recovery::{RecoveryFinding, RecoveryRisk, RecoveryScenario};

use super::preflight::severity_for;

/// Rolling window for automatic recovery caps (10 minutes).
pub const WINDOW_SECS: i64 = 600;
/// Maximum automatic daemon recovery rounds in one rolling window.
pub const MAX_ROUNDS_PER_WINDOW: usize = 3;
/// Maximum host core restarts in one rolling window (matches the Windows watchdog cap).
pub const MAX_HOST_RESTARTS_PER_WINDOW: usize = 2;
/// Maximum host core restarts in one shared recovery chain.
pub const MAX_HOST_RESTARTS_PER_CHAIN: u32 = 1;
/// Maximum daemon recovery rounds in one shared recovery chain.
pub const MAX_DAEMON_ROUNDS_PER_CHAIN: u32 = 2;
/// Automatic diagnosis/repair phase deadline in milliseconds (15 seconds).
pub const PHASE_DEADLINE_MS: u64 = 15_000;
/// Confirmation token lifetime in seconds (5 minutes).
pub const CONFIRMATION_TTL_SECS: i64 = 300;
/// Prior same-scenario records in the window that escalate a finding.
pub const REPEAT_ESCALATION_AT: usize = 2;
/// Maximum retained sanitized history entries.
pub const HISTORY_CAP: usize = 64;

/// Why a budget request was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDenied {
    /// This shared chain already used its single host core restart.
    ChainHostRestarts,
    /// This shared chain already used its two daemon recovery rounds.
    ChainDaemonRounds,
    /// The rolling 10-minute cap for this layer is exhausted.
    RollingWindow,
}

/// Per-chain and rolling-window recovery budget with injectable timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryBudget {
    host_restarts_in_chain: u32,
    daemon_rounds_in_chain: u32,
    host_restart_times: Vec<i64>,
    daemon_round_times: Vec<i64>,
}

impl RecoveryBudget {
    /// Create an empty budget.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a new shared recovery chain (one user Connect action). Rolling history remains.
    pub fn begin_chain(&mut self) {
        self.host_restarts_in_chain = 0;
        self.daemon_rounds_in_chain = 0;
    }

    fn prune(times: &mut Vec<i64>, now: i64) {
        times.retain(|at| now.saturating_sub(*at) < WINDOW_SECS);
    }

    /// Request one host core restart at `now`; returns the denial without mutating state if
    /// the chain or rolling-window cap is already reached.
    pub fn allow_host_restart(&mut self, now: i64) -> Result<(), BudgetDenied> {
        if self.host_restarts_in_chain >= MAX_HOST_RESTARTS_PER_CHAIN {
            return Err(BudgetDenied::ChainHostRestarts);
        }
        Self::prune(&mut self.host_restart_times, now);
        if self.host_restart_times.len() >= MAX_HOST_RESTARTS_PER_WINDOW {
            return Err(BudgetDenied::RollingWindow);
        }
        self.host_restarts_in_chain += 1;
        self.host_restart_times.push(now);
        Ok(())
    }

    /// Request one daemon recovery round at `now`; returns the denial without mutating state
    /// if the chain or rolling-window cap is already reached.
    pub fn allow_daemon_round(&mut self, now: i64) -> Result<(), BudgetDenied> {
        if self.daemon_rounds_in_chain >= MAX_DAEMON_ROUNDS_PER_CHAIN {
            return Err(BudgetDenied::ChainDaemonRounds);
        }
        Self::prune(&mut self.daemon_round_times, now);
        if self.daemon_round_times.len() >= MAX_ROUNDS_PER_WINDOW {
            return Err(BudgetDenied::RollingWindow);
        }
        self.daemon_rounds_in_chain += 1;
        self.daemon_round_times.push(now);
        Ok(())
    }

    /// Host core restarts still allowed in the current chain.
    #[must_use]
    pub fn host_restarts_remaining_in_chain(&self) -> u32 {
        MAX_HOST_RESTARTS_PER_CHAIN.saturating_sub(self.host_restarts_in_chain)
    }

    /// Daemon recovery rounds still allowed in the current chain.
    #[must_use]
    pub fn daemon_rounds_remaining_in_chain(&self) -> u32 {
        MAX_DAEMON_ROUNDS_PER_CHAIN.saturating_sub(self.daemon_rounds_in_chain)
    }
}

/// One automatic phase deadline (diagnosis/repair only, excluding OS prompts and connect).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhaseDeadline {
    started_ms: u64,
}

impl PhaseDeadline {
    /// Start a 15-second automatic phase deadline at `started_ms`.
    #[must_use]
    pub const fn new(started_ms: u64) -> Self {
        Self { started_ms }
    }

    /// Whether the phase has reached or passed its deadline at `now_ms`.
    #[must_use]
    pub const fn expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.started_ms) >= PHASE_DEADLINE_MS
    }

    /// Remaining milliseconds before the deadline (saturating at zero).
    #[must_use]
    pub const fn remaining_ms(&self, now_ms: u64) -> u64 {
        PHASE_DEADLINE_MS.saturating_sub(now_ms.saturating_sub(self.started_ms))
    }
}

/// One sanitized failure record: scenario ID and Unix seconds only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HistoryEntry {
    scenario: RecoveryScenario,
    at: i64,
}

/// Bounded sanitized per-scenario failure history used for repeat-failure escalation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryHistory {
    entries: Vec<HistoryEntry>,
}

impl RecoveryHistory {
    /// Create an empty history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one scenario occurrence at `now`, pruning entries older than the rolling
    /// window relative to `now` and keeping only the newest [`HISTORY_CAP`] records.
    pub fn record(&mut self, scenario: RecoveryScenario, now: i64) {
        self.entries
            .retain(|entry| now.saturating_sub(entry.at) < WINDOW_SECS);
        self.entries.push(HistoryEntry { scenario, at: now });
        if self.entries.len() > HISTORY_CAP {
            let excess = self.entries.len() - HISTORY_CAP;
            self.entries.drain(..excess);
        }
    }

    /// Number of in-window occurrences of `scenario` at `now`.
    #[must_use]
    pub fn count(&self, scenario: RecoveryScenario, now: i64) -> usize {
        self.entries
            .iter()
            .filter(|entry| {
                entry.scenario == scenario && now.saturating_sub(entry.at) < WINDOW_SECS
            })
            .count()
    }

    /// Clear all history (for example after a successful connection or a fresh user
    /// diagnosis).
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Escalate one finding when the same scenario already repeated in the window. Returns
    /// `true` when the risk class changed; the evidence text stays safe and static.
    pub fn escalate(&self, finding: &mut RecoveryFinding, now: i64) -> bool {
        if finding.risk == RecoveryRisk::GuideOnly {
            return false;
        }
        let count = self.count(finding.scenario, now);
        let target = if count >= REPEAT_ESCALATION_AT {
            RecoveryRisk::GuideOnly
        } else if count >= 1 && finding.risk == RecoveryRisk::AutoSafe {
            RecoveryRisk::NeedsConfirmation
        } else {
            return false;
        };
        if target == finding.risk {
            return false;
        }
        finding.risk = target;
        finding.severity = severity_for(target);
        if !finding.evidence.contains("(repeated failure)") {
            finding.evidence.push_str(" (repeated failure)");
        }
        true
    }
}

/// Failure validations for a confirmation token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// The token was already consumed.
    Used,
    /// The token reached its expiry time.
    Expired,
    /// Scenario, chain or attempt does not match the token binding.
    Mismatch,
}

/// Single-use confirmation token bound to one finding/attempt and expiring after 5 minutes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationToken {
    scenario: RecoveryScenario,
    chain_id: String,
    attempt_generation: u64,
    expires_at: i64,
    used: bool,
}

impl ConfirmationToken {
    /// Issue a fresh token at `now`.
    #[must_use]
    pub fn issue(
        scenario: RecoveryScenario,
        chain_id: impl Into<String>,
        attempt_generation: u64,
        now: i64,
    ) -> Self {
        Self {
            scenario,
            chain_id: chain_id.into(),
            attempt_generation,
            expires_at: now.saturating_add(CONFIRMATION_TTL_SECS),
            used: false,
        }
    }

    /// Validate that this token matches the scenario/chain/attempt and has not expired or
    /// been used.
    pub fn validate(
        &self,
        scenario: RecoveryScenario,
        chain_id: &str,
        attempt_generation: u64,
        now: i64,
    ) -> Result<(), TokenError> {
        if self.used {
            return Err(TokenError::Used);
        }
        if now >= self.expires_at {
            return Err(TokenError::Expired);
        }
        if self.scenario != scenario
            || self.chain_id != chain_id
            || self.attempt_generation != attempt_generation
        {
            return Err(TokenError::Mismatch);
        }
        Ok(())
    }

    /// Validate and consume the token in one step.
    pub fn consume(
        &mut self,
        scenario: RecoveryScenario,
        chain_id: &str,
        attempt_generation: u64,
        now: i64,
    ) -> Result<(), TokenError> {
        self.validate(scenario, chain_id, attempt_generation, now)?;
        self.used = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_control::recovery::{RecoverySeverity, RecoveryTrigger};

    fn make_finding(scenario: RecoveryScenario, risk: RecoveryRisk) -> RecoveryFinding {
        RecoveryFinding {
            scenario,
            severity: severity_for(risk),
            evidence: "example evidence".to_string(),
            owner: None,
            risk,
            action: "example-action".to_string(),
            confirmation_token: None,
        }
    }

    #[test]
    fn daemon_rounds_honor_chain_and_rolling_caps() {
        let mut budget = RecoveryBudget::new();
        assert!(budget.allow_daemon_round(0).is_ok());
        assert_eq!(budget.daemon_rounds_remaining_in_chain(), 1);
        assert!(budget.allow_daemon_round(1).is_ok());
        assert_eq!(budget.daemon_rounds_remaining_in_chain(), 0);
        assert_eq!(
            budget.allow_daemon_round(2),
            Err(BudgetDenied::ChainDaemonRounds)
        );
        assert!(budget.allow_daemon_round(599).is_err());

        budget.begin_chain();
        assert_eq!(budget.daemon_rounds_remaining_in_chain(), 2);
        assert!(budget.allow_daemon_round(3).is_ok());
        assert_eq!(
            budget.allow_daemon_round(4),
            Err(BudgetDenied::RollingWindow)
        );

        let mut fresh = RecoveryBudget::new();
        assert!(fresh.allow_daemon_round(0).is_ok());
        assert!(fresh.allow_daemon_round(1).is_ok());
        fresh.begin_chain();
        assert!(fresh.allow_daemon_round(2).is_ok());
        assert_eq!(
            fresh.allow_daemon_round(599),
            Err(BudgetDenied::RollingWindow)
        );
        assert!(fresh.allow_daemon_round(600).is_ok());
    }

    #[test]
    fn host_restarts_honor_chain_and_rolling_caps() {
        let mut budget = RecoveryBudget::new();
        assert!(budget.allow_host_restart(0).is_ok());
        assert_eq!(budget.host_restarts_remaining_in_chain(), 0);
        assert_eq!(
            budget.allow_host_restart(1),
            Err(BudgetDenied::ChainHostRestarts)
        );

        budget.begin_chain();
        assert!(budget.allow_host_restart(2).is_ok());
        budget.begin_chain();
        assert_eq!(
            budget.allow_host_restart(3),
            Err(BudgetDenied::RollingWindow)
        );
        assert_eq!(budget.allow_host_restart(600), Ok(()));
    }

    #[test]
    fn denied_requests_do_not_mutate_budget() {
        let mut budget = RecoveryBudget::new();
        assert!(budget.allow_daemon_round(0).is_ok());
        assert!(budget.allow_daemon_round(1).is_ok());
        assert_eq!(
            budget.allow_daemon_round(2),
            Err(BudgetDenied::ChainDaemonRounds)
        );
        assert_eq!(budget.daemon_rounds_remaining_in_chain(), 0);
        assert_eq!(budget, {
            let mut expected = RecoveryBudget::new();
            assert!(expected.allow_daemon_round(0).is_ok());
            assert!(expected.allow_daemon_round(1).is_ok());
            expected
        });
    }

    #[test]
    fn phase_deadline_expires_after_fifteen_seconds() {
        let deadline = PhaseDeadline::new(1_000);
        assert!(!deadline.expired(15_999));
        assert_eq!(deadline.remaining_ms(15_999), 1);
        assert!(deadline.expired(16_000));
        assert_eq!(deadline.remaining_ms(16_000), 0);
        assert_eq!(deadline.remaining_ms(20_000), 0);
        let zero = PhaseDeadline::new(0);
        assert!(!zero.expired(14_999));
        assert!(zero.expired(15_000));
    }

    #[test]
    fn history_is_windowed_and_bounded() {
        let mut history = RecoveryHistory::new();
        let scenario = RecoveryScenario::StaleDnsCache;
        history.record(scenario, 0);
        history.record(scenario, 10);
        assert_eq!(history.count(scenario, 20), 2);
        assert_eq!(history.count(scenario, 610), 0);
        assert_eq!(history.count(scenario, 609), 1);

        let other = RecoveryScenario::CoreUnavailable;
        history.record(other, 100);
        assert_eq!(history.count(scenario, 100), 2);
        assert_eq!(history.count(other, 100), 1);
        history.clear();
        assert_eq!(history.count(other, 100), 0);
    }

    #[test]
    fn history_cap_drops_oldest_entries() {
        let mut history = RecoveryHistory::new();
        let scenario = RecoveryScenario::StaleDnsCache;
        for offset in 0..(HISTORY_CAP as i64 + 20) {
            history.record(scenario, offset);
        }
        assert_eq!(
            history.count(scenario, HISTORY_CAP as i64 + 19),
            HISTORY_CAP
        );
    }

    #[test]
    fn escalation_moves_auto_safe_to_confirmation_then_guidance() {
        let mut history = RecoveryHistory::new();
        let scenario = RecoveryScenario::WindowsPort53Conflict;
        let mut finding = make_finding(scenario, RecoveryRisk::AutoSafe);
        assert!(!history.escalate(&mut finding, 100));
        assert_eq!(finding.risk, RecoveryRisk::AutoSafe);
        assert_eq!(finding.evidence, "example evidence");

        history.record(scenario, 50);
        assert!(history.escalate(&mut finding, 100));
        assert_eq!(finding.risk, RecoveryRisk::NeedsConfirmation);
        assert_eq!(finding.severity, RecoverySeverity::Warning);
        assert!(finding.evidence.ends_with("(repeated failure)"));

        history.record(scenario, 60);
        assert!(history.escalate(&mut finding, 100));
        assert_eq!(finding.risk, RecoveryRisk::GuideOnly);
        assert_eq!(finding.severity, RecoverySeverity::Error);
        assert_eq!(finding.evidence.matches("(repeated failure)").count(), 1);

        let mut guided = make_finding(scenario, RecoveryRisk::GuideOnly);
        assert!(!history.escalate(&mut guided, 100));
        assert_eq!(guided.risk, RecoveryRisk::GuideOnly);

        let mut other = make_finding(
            RecoveryScenario::CoreUnavailable,
            RecoveryRisk::NeedsConfirmation,
        );
        history.record(RecoveryScenario::CoreUnavailable, 70);
        history.record(RecoveryScenario::CoreUnavailable, 80);
        assert!(history.escalate(&mut other, 100));
        assert_eq!(other.risk, RecoveryRisk::GuideOnly);
    }

    #[test]
    fn confirmation_token_is_single_use_bound_and_expiring() {
        let scenario = RecoveryScenario::WindowsPort53Conflict;
        let mut token = ConfirmationToken::issue(scenario, "chain-1", 7, 1_000);
        assert_eq!(token.validate(scenario, "chain-1", 7, 1_299), Ok(()));
        assert_eq!(
            token.validate(scenario, "chain-1", 7, 1_300),
            Err(TokenError::Expired)
        );
        assert_eq!(
            token.validate(RecoveryScenario::CoreUnavailable, "chain-1", 7, 1_001),
            Err(TokenError::Mismatch)
        );
        assert_eq!(
            token.validate(scenario, "chain-2", 7, 1_001),
            Err(TokenError::Mismatch)
        );
        assert_eq!(
            token.validate(scenario, "chain-1", 8, 1_001),
            Err(TokenError::Mismatch)
        );
        assert_eq!(token.consume(scenario, "chain-1", 7, 1_001), Ok(()));
        assert_eq!(
            token.consume(scenario, "chain-1", 7, 1_002),
            Err(TokenError::Used)
        );
    }

    #[test]
    fn triggers_serialize_as_documented() {
        assert_eq!(
            serde_json::to_string(&RecoveryTrigger::FailedConnect).expect("trigger"),
            "\"failed_connect\""
        );
    }
}
