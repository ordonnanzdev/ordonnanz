//! Resolver scoring and hysteresis (`D-04`).
//!
//! Scores are deterministic functions of one observation window and the best p95 among the
//! candidates, so two runs over the same fixture rank identically. Switching away from the
//! incumbent requires three consecutive wins of at least 0.08, separated by at least 15
//! minutes; a loss resets the streak so noisy single samples cannot flap selection.
//!
//! Invariants: invalid observations (negative RTT, NaN, rates outside 0..=1) are refused
//! rather than scored; ties break by resolver id; an incumbent absent from a sample keeps its
//! last known score; a switch is reported only when the streak reaches three.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Required score margin over the incumbent.
pub const SWITCH_MARGIN: f64 = 0.08;
/// Consecutive wins required before switching.
pub const SWITCH_WINS: u8 = 3;
/// Minimum seconds between counted wins.
pub const SWITCH_INTERVAL_SECS: u64 = 15 * 60;

/// ECS behaviour observed for a resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecs {
    /// ECS option absent.
    None,
    /// ECS stripped upstream.
    Stripped,
    /// ECS forwarded as received.
    Forwarded,
    /// Behaviour could not be determined.
    Unknown,
}

impl Ecs {
    /// Privacy contribution to the score.
    pub const fn privacy(self) -> f64 {
        match self {
            Self::Stripped | Self::None => 1.0,
            Self::Forwarded => 0.0,
            Self::Unknown => 0.5,
        }
    }
}

/// One measurement window for a resolver.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    /// 95th-percentile round-trip time in milliseconds.
    pub rtt_p95_ms: f64,
    /// Failure rate in `0.0..=1.0`.
    pub fail_rate: f64,
    /// Fraction of answers matching the sample median in `0.0..=1.0`.
    pub consistency: f64,
    /// Whether DNSSEC validation was observed.
    pub dnssec: bool,
    /// ECS behaviour.
    pub ecs: Ecs,
}

/// Why an observation could not be scored.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScoringError {
    /// A numeric field is negative, non-finite, or outside its range.
    #[error("invalid observation for `{id}`: {reason}")]
    InvalidObservation {
        /// Resolver id.
        id: String,
        /// What is wrong.
        reason: &'static str,
    },
    /// Two observations carry the same resolver id.
    #[error("duplicate observation for `{0}`")]
    DuplicateId(String),
}

impl Observation {
    /// Validate the window before scoring.
    ///
    /// # Errors
    ///
    /// Returns [`ScoringError::InvalidObservation`] for a negative or non-finite RTT or a
    /// rate outside `0.0..=1.0`.
    pub fn validate(&self, id: &str) -> Result<(), ScoringError> {
        if !self.rtt_p95_ms.is_finite() || self.rtt_p95_ms < 0.0 {
            return Err(ScoringError::InvalidObservation {
                id: id.to_string(),
                reason: "rtt_p95_ms must be finite and non-negative",
            });
        }
        for (value, reason) in [
            (self.fail_rate, "fail_rate must be between 0 and 1"),
            (self.consistency, "consistency must be between 0 and 1"),
        ] {
            if !value.is_finite() || !(0.0..=1.0).contains(&value) {
                return Err(ScoringError::InvalidObservation {
                    id: id.to_string(),
                    reason,
                });
            }
        }
        Ok(())
    }
}

/// Compute the deterministic resolver score from one observation and the best p95.
#[must_use]
pub fn score(observation: &Observation, best_p95_ms: f64) -> f64 {
    let best = best_p95_ms.max(1.0);
    let rtt_term = (1.0 - (observation.rtt_p95_ms - best) / (2.0 * best)).clamp(0.0, 1.0);
    0.40 * rtt_term
        + 0.25 * (1.0 - observation.fail_rate)
        + 0.15 * observation.consistency
        + 0.10 * if observation.dnssec { 1.0 } else { 0.0 }
        + 0.10 * observation.ecs.privacy()
}

/// The hysteresis rule: a challenger needs three counted wins of at least 0.08.
pub fn should_switch(incumbent: f64, challenger: f64, wins: u8) -> bool {
    challenger - incumbent >= SWITCH_MARGIN && wins >= SWITCH_WINS
}

/// One ranked resolver.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedResolver {
    /// Resolver id.
    pub id: String,
    /// Score in `0.0..=1.0`.
    pub score: f64,
}

/// Rank observations deterministically by descending score, then id.
///
/// # Errors
///
/// Returns [`ScoringError`] for an invalid or duplicate observation.
pub fn rank(observations: &[(String, Observation)]) -> Result<Vec<RankedResolver>, ScoringError> {
    let mut seen = BTreeMap::new();
    for (id, observation) in observations {
        observation.validate(id)?;
        if seen.insert(id.as_str(), observation).is_some() {
            return Err(ScoringError::DuplicateId(id.clone()));
        }
    }
    let best_p95 = observations
        .iter()
        .map(|(_, observation)| observation.rtt_p95_ms)
        .fold(f64::INFINITY, f64::min)
        .max(1.0);
    let mut ranked: Vec<RankedResolver> = observations
        .iter()
        .map(|(id, observation)| RankedResolver {
            id: id.clone(),
            score: score(observation, best_p95),
        })
        .collect();
    ranked.sort_by(|left, right| {
        right
            .score
            .partial_cmp(&left.score)
            .unwrap_or(Ordering::Equal)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(ranked)
}

/// A completed switch.
#[derive(Debug, Clone, PartialEq)]
pub struct Switch {
    /// Previous incumbent.
    pub from: String,
    /// New incumbent.
    pub to: String,
    /// Challenger score when selected.
    pub score: f64,
    /// Score advantage over the incumbent.
    pub margin: f64,
    /// Timestamp of the deciding sample.
    pub at: u64,
}

#[derive(Debug, Clone)]
struct PendingSwitch {
    challenger: String,
    wins: u8,
    last_at: u64,
}

/// Hysteresis state for one resolver selection.
#[derive(Debug, Clone)]
pub struct Hysteresis {
    incumbent: String,
    incumbent_score: f64,
    pending: Option<PendingSwitch>,
}

impl Hysteresis {
    /// Start with an incumbent and its current score.
    pub fn new(incumbent: impl Into<String>, incumbent_score: f64) -> Self {
        Self {
            incumbent: incumbent.into(),
            incumbent_score,
            pending: None,
        }
    }

    /// Current incumbent id.
    pub fn incumbent(&self) -> &str {
        &self.incumbent
    }

    /// Current incumbent score.
    pub fn incumbent_score(&self) -> f64 {
        self.incumbent_score
    }

    /// Consecutive counted wins of the current pending challenger, if any.
    pub fn pending_wins(&self) -> u8 {
        self.pending.as_ref().map_or(0, |pending| pending.wins)
    }

    /// Feed one sample of candidate scores at `at` Unix seconds.
    ///
    /// Only the highest-scoring challenger is considered. A win must exceed the incumbent by
    /// at least 0.08, and subsequent wins for the same challenger must be at least 15 minutes
    /// after the last counted win. A sample without a qualifying win resets the streak.
    pub fn record(&mut self, at: u64, scores: &[(String, f64)]) -> Option<Switch> {
        for (id, score) in scores {
            if id == &self.incumbent && score.is_finite() {
                self.incumbent_score = *score;
            }
        }
        let challenger = scores
            .iter()
            .filter(|(id, score)| id != &self.incumbent && score.is_finite())
            .max_by(|(left_id, left_score), (right_id, right_score)| {
                left_score
                    .partial_cmp(right_score)
                    .unwrap_or(Ordering::Equal)
                    .then_with(|| right_id.cmp(left_id))
            })
            .map(|(id, score)| (id.clone(), *score));

        let Some((challenger_id, challenger_score)) = challenger else {
            self.pending = None;
            return None;
        };
        let margin = challenger_score - self.incumbent_score;
        if margin < SWITCH_MARGIN {
            self.pending = None;
            return None;
        }

        let mut wins = 1_u8;
        if let Some(pending) = &mut self.pending
            && pending.challenger == challenger_id
        {
            if at.saturating_sub(pending.last_at) < SWITCH_INTERVAL_SECS {
                return None;
            }
            pending.wins = pending.wins.saturating_add(1);
            pending.last_at = at;
            wins = pending.wins;
        } else {
            self.pending = Some(PendingSwitch {
                challenger: challenger_id.clone(),
                wins: 1,
                last_at: at,
            });
        }

        if should_switch(self.incumbent_score, challenger_score, wins) {
            let from = std::mem::replace(&mut self.incumbent, challenger_id.clone());
            self.incumbent_score = challenger_score;
            self.pending = None;
            return Some(Switch {
                from,
                to: challenger_id,
                score: challenger_score,
                margin,
                at,
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct Fixture {
        observations: Vec<FixtureObservation>,
        expected_ranking: Vec<String>,
        incumbent: String,
        incumbent_score: f64,
        samples: Vec<FixtureSample>,
        expected_switches: Vec<Option<String>>,
    }

    #[derive(Debug, Deserialize)]
    struct FixtureObservation {
        id: String,
        observation: Observation,
    }

    #[derive(Debug, Deserialize)]
    struct FixtureSample {
        at: u64,
        scores: BTreeMap<String, f64>,
    }

    #[test]
    fn fixture_ranking_and_hysteresis_are_deterministic() {
        let raw = include_str!("../../../tests/fixtures/dns/scoring.json");
        let fixture: Fixture = serde_json::from_str(raw).expect("fixture parses");
        let observations: Vec<(String, Observation)> = fixture
            .observations
            .into_iter()
            .map(|entry| (entry.id, entry.observation))
            .collect();
        let ranked = rank(&observations).expect("ranks");
        let ids: Vec<String> = ranked.iter().map(|resolver| resolver.id.clone()).collect();
        assert_eq!(ids, fixture.expected_ranking);
        let again = rank(&observations).expect("ranks again");
        assert_eq!(ranked, again);

        let mut hysteresis = Hysteresis::new(fixture.incumbent, fixture.incumbent_score);
        for (sample, expected) in fixture.samples.iter().zip(fixture.expected_switches.iter()) {
            let scores: Vec<(String, f64)> = sample
                .scores
                .iter()
                .map(|(id, score)| (id.clone(), *score))
                .collect();
            let switched = hysteresis
                .record(sample.at, &scores)
                .map(|switch| switch.to);
            assert_eq!(&switched, expected, "at {}", sample.at);
            if let Some(expected_id) = expected {
                assert_eq!(hysteresis.incumbent(), expected_id);
            }
        }
    }

    #[test]
    fn invalid_observations_are_refused() {
        let mut observation = Observation {
            rtt_p95_ms: 20.0,
            fail_rate: 0.0,
            consistency: 1.0,
            dnssec: true,
            ecs: Ecs::None,
        };
        observation.rtt_p95_ms = -1.0;
        assert!(matches!(
            rank(&[("a".to_string(), observation.clone())]),
            Err(ScoringError::InvalidObservation { .. })
        ));
        observation.rtt_p95_ms = 20.0;
        observation.fail_rate = 1.5;
        assert!(matches!(
            rank(&[("a".to_string(), observation.clone())]),
            Err(ScoringError::InvalidObservation { .. })
        ));
        observation.fail_rate = 0.0;
        assert!(matches!(
            rank(&[
                ("a".to_string(), observation.clone()),
                ("a".to_string(), observation)
            ]),
            Err(ScoringError::DuplicateId(_))
        ));
    }
}
