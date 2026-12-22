//! Shared live traffic accounting for the daemon control API.
//!
//! Invariants: byte counters are monotonic lifetime totals persisted with daemon state until
//! an explicit reset; session counters start at zero on every connect; accounting callbacks
//! add only byte counts (never payloads or credentials) and never block on disk; every byte
//! of attributed traffic is recorded under the active profile and UTC calendar month.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use ordonnanz_control::daemon::{
    FlowByteTotals, FlowSessionBytes, TrafficMonthUsage, TrafficProfileUsage, TrafficUsageResponse,
};
use ordonnanz_observe::FlowDecision;
use serde::{Deserialize, Serialize};

/// Callback that adds live byte deltas as `(uploaded, downloaded)`.
pub(crate) type TrafficSink = Arc<dyn Fn(u64, u64) + Send + Sync>;
/// Callback that adds live byte deltas tagged with their route decision.
pub(crate) type DecisionTrafficSink = Arc<dyn Fn(FlowDecision, u64, u64) + Send + Sync>;

/// Callback that applies a live open-connection delta (+1 on accept, -1 on close).
pub(crate) type ConnectionSink = Arc<dyn Fn(i64) + Send + Sync>;

/// Upload/download byte totals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TrafficTotals {
    /// Bytes uploaded.
    pub(crate) bytes_up: u64,
    /// Bytes downloaded.
    pub(crate) bytes_down: u64,
}

impl TrafficTotals {
    fn add(&mut self, bytes_up: u64, bytes_down: u64) {
        self.bytes_up = self.bytes_up.saturating_add(bytes_up);
        self.bytes_down = self.bytes_down.saturating_add(bytes_down);
    }
}

/// Per-profile breakdown for one media month.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TrafficMonthlyTotals {
    /// Total bytes uploaded during the month.
    pub(crate) bytes_up: u64,
    /// Total bytes downloaded during the month.
    pub(crate) bytes_down: u64,
    /// Per-profile byte totals during the month.
    #[serde(default)]
    pub(crate) profiles: BTreeMap<String, TrafficTotals>,
}

impl TrafficMonthlyTotals {
    fn add(&mut self, bytes_up: u64, bytes_down: u64, profile: Option<&str>) {
        self.bytes_up = self.bytes_up.saturating_add(bytes_up);
        self.bytes_down = self.bytes_down.saturating_add(bytes_down);
        if let Some(profile) = profile {
            self.profiles
                .entry(profile.to_string())
                .or_default()
                .add(bytes_up, bytes_down);
        }
    }
}

/// Persisted traffic ledger stored in the daemon state file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedTraffic {
    /// Cumulative lifetime bytes uploaded.
    #[serde(default)]
    pub(crate) lifetime_bytes_up: u64,
    /// Cumulative lifetime bytes downloaded.
    #[serde(default)]
    pub(crate) lifetime_bytes_down: u64,
    /// Lifetime usage keyed by profile/configuration name.
    #[serde(default)]
    pub(crate) by_profile: BTreeMap<String, TrafficTotals>,
    /// Monthly totals keyed by UTC `YYYY-MM`.
    #[serde(default)]
    pub(crate) monthly: BTreeMap<String, TrafficMonthlyTotals>,
}

#[derive(Debug)]
struct TrafficLedger {
    lifetime: TrafficTotals,
    by_profile: BTreeMap<String, TrafficTotals>,
    monthly: BTreeMap<String, TrafficMonthlyTotals>,
    session_by_decision: FlowSessionBytes,
    active_profile: Option<String>,
}

/// Shared live traffic counters and per-profile/monthly ledger for the daemon.
#[derive(Debug)]
pub(crate) struct TrafficCounters {
    session_up: AtomicU64,
    session_down: AtomicU64,
    active_connections: AtomicI64,
    ledger: Mutex<TrafficLedger>,
}

impl Default for TrafficCounters {
    fn default() -> Self {
        Self::from_persisted(PersistedTraffic::default())
    }
}

impl TrafficCounters {
    /// Build counters from a persisted ledger; session counters start at zero.
    pub(crate) fn from_persisted(persisted: PersistedTraffic) -> Self {
        Self {
            session_up: AtomicU64::new(0),
            session_down: AtomicU64::new(0),
            active_connections: AtomicI64::new(0),
            ledger: Mutex::new(TrafficLedger {
                lifetime: TrafficTotals {
                    bytes_up: persisted.lifetime_bytes_up,
                    bytes_down: persisted.lifetime_bytes_down,
                },
                by_profile: persisted.by_profile,
                monthly: persisted.monthly,
                session_by_decision: FlowSessionBytes::default(),
                active_profile: None,
            }),
        }
    }

    /// Reset current-session counters when a new connect attempt starts.
    pub(crate) fn start_session(&self) {
        self.session_up.store(0, Ordering::Relaxed);
        self.session_down.store(0, Ordering::Relaxed);
        let mut ledger = self.lock();
        ledger.active_profile = None;
        ledger.session_by_decision = FlowSessionBytes::default();
    }

    /// Mark the profile that should receive live byte attribution for this session.
    pub(crate) fn activate_profile(&self, profile: &str) {
        self.lock().active_profile = Some(profile.to_string());
    }

    /// Stop attributing new bytes to a profile while keeping final session totals visible.
    pub(crate) fn deactivate_profile(&self) {
        self.lock().active_profile = None;
    }

    /// Add live byte deltas to session, lifetime, per-profile and monthly totals.
    ///
    /// Untagged callers are counted under the visible `unknown` decision bucket so the
    /// per-decision session totals always reconcile with the total session bytes.
    pub(crate) fn add(&self, bytes_up: u64, bytes_down: u64) {
        self.add_decision(FlowDecision::Unknown, bytes_up, bytes_down);
    }

    /// Add live byte deltas tagged with their route decision.
    pub(crate) fn add_decision(&self, decision: FlowDecision, bytes_up: u64, bytes_down: u64) {
        if bytes_up == 0 && bytes_down == 0 {
            return;
        }
        if bytes_up > 0 {
            self.session_up.fetch_add(bytes_up, Ordering::Relaxed);
        }
        if bytes_down > 0 {
            self.session_down.fetch_add(bytes_down, Ordering::Relaxed);
        }
        let month = current_month_key();
        let mut ledger = self.lock();
        ledger.lifetime.add(bytes_up, bytes_down);
        add_decision_bytes(
            &mut ledger.session_by_decision,
            decision,
            bytes_up,
            bytes_down,
        );
        let profile = ledger.active_profile.clone();
        if let Some(profile) = profile.as_deref() {
            ledger
                .by_profile
                .entry(profile.to_string())
                .or_default()
                .add(bytes_up, bytes_down);
        }
        ledger
            .monthly
            .entry(month)
            .or_default()
            .add(bytes_up, bytes_down, profile.as_deref());
    }

    /// Current session byte totals grouped by route decision.
    pub(crate) fn session_bytes_by_decision(&self) -> FlowSessionBytes {
        self.lock().session_by_decision.clone()
    }

    /// Current session `(uploaded, downloaded)` totals.
    pub(crate) fn session_snapshot(&self) -> (u64, u64) {
        (
            self.session_up.load(Ordering::Relaxed),
            self.session_down.load(Ordering::Relaxed),
        )
    }

    /// Current lifetime `(uploaded, downloaded)` totals.
    pub(crate) fn snapshot(&self) -> (u64, u64) {
        let ledger = self.lock();
        (ledger.lifetime.bytes_up, ledger.lifetime.bytes_down)
    }

    /// Clone the ledger for persistence.
    pub(crate) fn persisted_snapshot(&self) -> PersistedTraffic {
        let ledger = self.lock();
        PersistedTraffic {
            lifetime_bytes_up: ledger.lifetime.bytes_up,
            lifetime_bytes_down: ledger.lifetime.bytes_down,
            by_profile: ledger.by_profile.clone(),
            monthly: ledger.monthly.clone(),
        }
    }

    /// Build the public traffic usage response with sorted profiles and months.
    pub(crate) fn usage(&self) -> TrafficUsageResponse {
        let ledger = self.lock();
        let (session_bytes_up, session_bytes_down) = self.session_snapshot();
        let mut profiles: Vec<TrafficProfileUsage> = ledger
            .by_profile
            .iter()
            .map(|(profile, totals)| TrafficProfileUsage {
                profile: profile.clone(),
                bytes_up: totals.bytes_up,
                bytes_down: totals.bytes_down,
            })
            .collect();
        sort_profile_usage(&mut profiles);
        let mut months: Vec<TrafficMonthUsage> = ledger
            .monthly
            .iter()
            .map(|(month, totals)| {
                let mut entries: Vec<TrafficProfileUsage> = totals
                    .profiles
                    .iter()
                    .map(|(profile, totals)| TrafficProfileUsage {
                        profile: profile.clone(),
                        bytes_up: totals.bytes_up,
                        bytes_down: totals.bytes_down,
                    })
                    .collect();
                sort_profile_usage(&mut entries);
                TrafficMonthUsage {
                    month: month.clone(),
                    bytes_up: totals.bytes_up,
                    bytes_down: totals.bytes_down,
                    profiles: entries,
                }
            })
            .collect();
        months.sort_by(|left, right| right.month.cmp(&left.month));
        TrafficUsageResponse {
            active_profile: ledger.active_profile.clone(),
            session_bytes_up,
            session_bytes_down,
            lifetime_bytes_up: ledger.lifetime.bytes_up,
            lifetime_bytes_down: ledger.lifetime.bytes_down,
            current_month: current_month_key(),
            profiles,
            months,
        }
    }

    /// Current open local-proxy connection count (legacy guard tests).
    #[cfg(test)]
    pub(crate) fn active_connections(&self) -> u64 {
        u64::try_from(self.active_connections.load(Ordering::Relaxed).max(0)).unwrap_or(0)
    }

    /// Build a callback that tracks live open connections from the local proxy.
    pub(crate) fn connection_sink(self: &Arc<Self>) -> ConnectionSink {
        let counters = Arc::clone(self);
        Arc::new(move |delta| {
            if delta >= 0 {
                counters
                    .active_connections
                    .fetch_add(delta, Ordering::Relaxed);
            } else {
                let _ = counters.active_connections.fetch_update(
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                    |current| Some((current + delta).max(0)),
                );
            }
        })
    }

    /// Build a callback that feeds this counter from a data-plane component.
    pub(crate) fn sink(self: &Arc<Self>) -> TrafficSink {
        let counters = Arc::clone(self);
        Arc::new(move |bytes_up, bytes_down| counters.add(bytes_up, bytes_down))
    }

    /// Build a callback that tags live byte deltas with their route decision.
    pub(crate) fn decision_sink(self: &Arc<Self>) -> DecisionTrafficSink {
        let counters = Arc::clone(self);
        Arc::new(move |decision, bytes_up, bytes_down| {
            counters.add_decision(decision, bytes_up, bytes_down);
        })
    }

    fn lock(&self) -> MutexGuard<'_, TrafficLedger> {
        match self.ledger.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

fn add_decision_bytes(bytes: &mut FlowSessionBytes, decision: FlowDecision, up: u64, down: u64) {
    let bucket: &mut FlowByteTotals = match decision {
        FlowDecision::Direct => &mut bytes.direct,
        FlowDecision::Proxy => &mut bytes.proxy,
        FlowDecision::Block => &mut bytes.blocked,
        FlowDecision::Pending | FlowDecision::Unknown => &mut bytes.unknown,
    };
    bucket.up = bucket.up.saturating_add(up);
    bucket.down = bucket.down.saturating_add(down);
}

fn sort_profile_usage(entries: &mut [TrafficProfileUsage]) {
    entries.sort_by(|left, right| {
        right
            .bytes_up
            .saturating_add(right.bytes_down)
            .cmp(&left.bytes_up.saturating_add(left.bytes_down))
            .then_with(|| left.profile.cmp(&right.profile))
    });
}

fn current_month_key() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64);
    month_key_from_seconds(seconds)
}

fn month_key_from_seconds(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate_lifetime_session_profile_and_monthly_totals() {
        let persisted = PersistedTraffic {
            lifetime_bytes_up: 10,
            lifetime_bytes_down: 20,
            ..PersistedTraffic::default()
        };
        let counters = Arc::new(TrafficCounters::from_persisted(persisted));
        let sink = counters.sink();
        sink(5, 0);
        sink(0, 7);
        assert_eq!(counters.snapshot(), (15, 27));
        assert_eq!(counters.session_snapshot(), (5, 7));

        counters.start_session();
        assert_eq!(counters.session_snapshot(), (0, 0));
        counters.activate_profile("work");
        sink(1, 2);
        counters.activate_profile("gaming");
        sink(3, 4);
        assert_eq!(counters.session_snapshot(), (4, 6));
        assert_eq!(counters.snapshot(), (19, 33));

        let usage = counters.usage();
        assert_eq!(usage.active_profile.as_deref(), Some("gaming"));
        assert_eq!(usage.session_bytes_up, 4);
        assert_eq!(usage.lifetime_bytes_up, 19);
        assert_eq!(usage.profiles.len(), 2);
        assert_eq!(usage.profiles[0].profile, "gaming");
        assert_eq!(usage.profiles[0].bytes_up, 3);
        assert_eq!(usage.profiles[1].profile, "work");
        assert_eq!(usage.profiles[1].bytes_down, 2);
        assert_eq!(usage.current_month.len(), 7);
        assert_eq!(usage.months.len(), 1);
        assert_eq!(usage.months[0].month, usage.current_month);
        assert_eq!(usage.months[0].bytes_up, 9);
        assert_eq!(usage.months[0].bytes_down, 13);
    }

    #[test]
    fn persisted_ledger_round_trips_and_session_resets_on_restore() {
        let counters = Arc::new(TrafficCounters::from_persisted(PersistedTraffic::default()));
        counters.start_session();
        counters.activate_profile("direct");
        counters.add(100, 200);
        let persisted = counters.persisted_snapshot();
        let restored = Arc::new(TrafficCounters::from_persisted(persisted));
        let usage = restored.usage();
        assert_eq!(usage.session_bytes_up, 0);
        assert_eq!(usage.lifetime_bytes_up, 100);
        assert_eq!(usage.lifetime_bytes_down, 200);
        assert_eq!(usage.profiles[0].profile, "direct");
        assert_eq!(usage.profiles[0].bytes_down, 200);
        assert_eq!(usage.months[0].profiles[0].bytes_up, 100);
    }

    #[test]
    fn decision_sink_tags_session_bytes_and_resets_with_session() {
        use ordonnanz_control::daemon::FlowByteTotals;
        use ordonnanz_observe::FlowDecision;

        let counters = Arc::new(TrafficCounters::default());
        let sink = counters.decision_sink();
        sink(FlowDecision::Direct, 5, 7);
        sink(FlowDecision::Proxy, 11, 13);
        sink(FlowDecision::Unknown, 1, 2);
        sink(FlowDecision::Block, 0, 0);
        let bytes = counters.session_bytes_by_decision();
        assert_eq!(bytes.direct, FlowByteTotals { up: 5, down: 7 });
        assert_eq!(bytes.proxy, FlowByteTotals { up: 11, down: 13 });
        assert_eq!(bytes.unknown, FlowByteTotals { up: 1, down: 2 });
        assert_eq!(bytes.blocked, FlowByteTotals { up: 0, down: 0 });
        assert_eq!(counters.session_snapshot(), (17, 22));
        assert_eq!(counters.snapshot(), (17, 22));

        counters.start_session();
        let reset = counters.session_bytes_by_decision();
        assert_eq!(
            reset,
            ordonnanz_control::daemon::FlowSessionBytes::default()
        );
        assert_eq!(counters.session_snapshot(), (0, 0));
        assert_eq!(
            counters.snapshot(),
            (17, 22),
            "lifetime survives session reset"
        );
    }

    #[test]
    fn month_key_uses_utc_calendar_month() {
        assert_eq!(month_key_from_seconds(0), "1970-01");
        assert_eq!(month_key_from_seconds(1_767_225_600), "2026-01");
    }
}
