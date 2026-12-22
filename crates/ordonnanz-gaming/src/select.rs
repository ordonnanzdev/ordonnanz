//! G-04 path scoring and hysteresis: weighted comparison of direct, exit and relay
//! candidates with disqualification, sustained-switch rules and session pinning.

use serde::{Deserialize, Serialize};

use crate::measure::Stats;
use crate::profile::{Disqualify, Hysteresis, SelectionProfile, Weights};

/// Minimum samples required before a candidate is eligible.
pub const MIN_ELIGIBLE_SAMPLES: u32 = 300;

/// One measured candidate path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    /// Candidate name (`direct`, `exit:auto`, ...).
    pub name: String,
    /// Condition statistics.
    pub stats: Stats,
    /// Hop count for the hop penalty.
    pub hops: u8,
    /// Whether PMTUD found a black hole.
    #[serde(default)]
    pub mtu_blackhole: bool,
    /// Whether the candidate regressed the NAT type for a peer-hosted title.
    #[serde(default)]
    pub nat_regression: bool,
}

/// Scored eligible candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedCandidate {
    /// Candidate name.
    pub name: String,
    /// Lower is better.
    pub score: f64,
}

/// Clamp `v` into `lo..=hi` as a unit interval.
pub fn normalise(value: f64, lo: f64, hi: f64) -> f64 {
    ((value - lo) / (hi - lo)).clamp(0.0, 1.0)
}

/// Score one candidate; `None` means ineligible, never "bad".
pub fn score_candidate(
    candidate: &Candidate,
    weights: &Weights,
    disqualify: &Disqualify,
    hop_penalty_ms: f64,
) -> Option<f64> {
    let stats = &candidate.stats;
    if stats.n < MIN_ELIGIBLE_SAMPLES
        || stats.loss_pct >= disqualify.loss_pct
        || (disqualify.mtu_blackhole && candidate.mtu_blackhole)
        || (disqualify.nat_type_regression && candidate.nat_regression)
    {
        return None;
    }
    let base = weights.median * normalise(stats.median_ms, 0.0, 150.0)
        + weights.p95 * normalise(stats.p95_ms, 0.0, 250.0)
        + weights.loss * (stats.loss_pct / 2.0)
        + weights.jitter * normalise(stats.jitter_ms, 0.0, 40.0);
    Some(base + hop_penalty_ms / 100.0 * f64::from(candidate.hops))
}

/// Rank eligible candidates from best (lowest score) to worst; ineligible candidates are
/// omitted. Ties break on candidate name for deterministic output.
pub fn rank_candidates(
    candidates: &[Candidate],
    selection: &SelectionProfile,
    hop_penalty_ms: f64,
) -> Vec<RankedCandidate> {
    let mut ranked: Vec<RankedCandidate> = candidates
        .iter()
        .filter_map(|candidate| {
            score_candidate(
                candidate,
                &selection.weights,
                &selection.disqualify,
                hop_penalty_ms,
            )
            .map(|score| RankedCandidate {
                name: candidate.name.clone(),
                score,
            })
        })
        .collect();
    ranked.sort_by(|left, right| {
        left.score
            .partial_cmp(&right.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| left.name.cmp(&right.name))
    });
    ranked
}

/// The stateless hysteresis predicate from the spec.
pub fn should_switch(
    current: &Stats,
    best: &Stats,
    hysteresis: &Hysteresis,
    streak: u8,
    seconds_since_switch: u64,
    switches_this_hour: u32,
) -> bool {
    if seconds_since_switch < u64::from(hysteresis.cooldown_min) * 60
        || u32::from(streak) < hysteresis.windows
        || switches_this_hour >= hysteresis.max_switches_per_hour
    {
        return false;
    }
    let gain = current.median_ms - best.median_ms;
    current.median_ms > 0.0
        && gain >= hysteresis.min_gain_ms
        && gain / current.median_ms * 100.0 >= hysteresis.min_gain_pct
}

/// Stateful tracker enforcing sustained gains, cooldown, hourly cap and session pinning.
#[derive(Debug, Clone)]
pub struct SelectionTracker {
    current: String,
    challenger: Option<String>,
    streak: u32,
    cooldown_until: u64,
    switches: Vec<u64>,
    pinned: bool,
}

impl SelectionTracker {
    /// Start tracking from an initial candidate.
    pub fn new(current: impl Into<String>) -> Self {
        Self {
            current: current.into(),
            challenger: None,
            streak: 0,
            cooldown_until: 0,
            switches: Vec::new(),
            pinned: false,
        }
    }

    /// Freeze selection while a match is live.
    pub fn set_pinned(&mut self, pinned: bool) {
        self.pinned = pinned;
    }

    /// Whether the session pin is active.
    pub fn is_pinned(&self) -> bool {
        self.pinned
    }

    /// Currently selected candidate.
    pub fn current(&self) -> &str {
        &self.current
    }

    /// Observe one interleaved window; returns `Some(new)` when a switch happens.
    pub fn observe(
        &mut self,
        now_s: u64,
        current_stats: &Stats,
        best_name: &str,
        best_stats: &Stats,
        hysteresis: &Hysteresis,
    ) -> Option<String> {
        if self.pinned || best_name == self.current {
            self.challenger = None;
            self.streak = 0;
            return None;
        }
        self.switches
            .retain(|switch| switch.saturating_add(3600) > now_s);
        let gain = current_stats.median_ms - best_stats.median_ms;
        let gain_ok = current_stats.median_ms > 0.0
            && gain >= hysteresis.min_gain_ms
            && gain / current_stats.median_ms * 100.0 >= hysteresis.min_gain_pct;
        if !gain_ok {
            self.challenger = None;
            self.streak = 0;
            return None;
        }
        if self.challenger.as_deref() == Some(best_name) {
            self.streak = self.streak.saturating_add(1);
        } else {
            self.challenger = Some(best_name.to_string());
            self.streak = 1;
        }
        if self.streak < hysteresis.windows
            || now_s < self.cooldown_until
            || self.switches.len() >= hysteresis.max_switches_per_hour as usize
        {
            return None;
        }
        self.current = best_name.to_string();
        self.challenger = None;
        self.streak = 0;
        self.cooldown_until = now_s.saturating_add(u64::from(hysteresis.cooldown_min) * 60);
        self.switches.push(now_s);
        Some(self.current.clone())
    }
}
