//! Resolver measurement aggregation (`D-03`).
//!
//! Turns one candidate's probe samples into the report the scoring stage consumes: RTT
//! percentiles over successful exchanges, failure rate over every sample, answer consistency
//! against the most common answer set, DNSSEC validation evidence (AD bit plus a bogus name
//! returning SERVFAIL), identity from CHAOS TXT and ECS behaviour.
//!
//! Invariants: a success sample must carry a finite non-negative RTT; percentiles use
//! nearest-rank on sorted successful RTTs so repeated runs are identical; an empty sample set
//! is refused rather than reported as a zero-failure resolver; consistency is `0.0` when no
//! successful sample carries answers.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::scoring::Ecs;

/// One probe exchange against a resolver.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeSample {
    /// Whether the exchange completed with a response.
    pub success: bool,
    /// Round-trip time in milliseconds for a successful exchange.
    pub rtt_ms: Option<f64>,
    /// A/AAAA answers returned, for consistency comparison.
    #[serde(default)]
    pub answers: Vec<IpAddr>,
}

/// Evidence collected outside the per-query samples.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MeasurementEvidence {
    /// AD bit was set for the DNSSEC-enabled query.
    pub dnssec_ad: bool,
    /// The deliberately bogus name returned SERVFAIL.
    pub dnssec_bogus_servfail: bool,
    /// ECS behaviour observed with and without a client-subnet option.
    pub ecs: Option<Ecs>,
    /// Identity from CHAOS-class `HOSTNAME.BIND` TXT, when answered.
    pub identity: Option<String>,
}

/// The aggregated measurement report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeasurementReport {
    /// Total samples offered.
    pub samples: usize,
    /// Successful exchanges.
    pub responses: usize,
    /// Failed exchanges.
    pub failures: usize,
    /// Failure rate in `0.0..=1.0`.
    pub fail_rate: f64,
    /// Median RTT in milliseconds over successful exchanges.
    pub rtt_p50_ms: f64,
    /// 95th-percentile RTT in milliseconds over successful exchanges.
    pub rtt_p95_ms: f64,
    /// Fraction of successful responses matching the most common answer set.
    pub consistency: f64,
    /// Whether both DNSSEC checks passed.
    pub dnssec: bool,
    /// ECS behaviour, defaulting to unknown when not measured.
    pub ecs: Ecs,
    /// Resolver identity, when reported.
    pub identity: Option<String>,
}

/// Why measurement aggregation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MeasurementError {
    /// No samples were provided.
    #[error("at least one probe sample is required")]
    Empty,
    /// A successful sample had a missing or invalid RTT.
    #[error("sample {index} is marked successful without a finite non-negative rtt_ms")]
    InvalidRtt {
        /// Sample index.
        index: usize,
    },
}

fn nearest_rank(sorted: &[f64], percentile: f64) -> f64 {
    let rank = ((percentile * sorted.len() as f64).ceil() as usize).max(1);
    sorted[rank.min(sorted.len()) - 1]
}

fn answer_key(answers: &[IpAddr]) -> Vec<IpAddr> {
    let mut sorted = answers.to_vec();
    sorted.sort();
    sorted.dedup();
    sorted
}

/// Aggregate probe samples and evidence into a deterministic report.
///
/// # Errors
///
/// Returns [`MeasurementError::Empty`] when no samples are present or
/// [`MeasurementError::InvalidRtt`] when a successful sample lacks a valid RTT.
pub fn measure(
    samples: &[ProbeSample],
    evidence: &MeasurementEvidence,
) -> Result<MeasurementReport, MeasurementError> {
    if samples.is_empty() {
        return Err(MeasurementError::Empty);
    }
    let mut rtts = Vec::with_capacity(samples.len());
    let mut failures = 0_usize;
    let mut answers_seen = 0_usize;
    let mut frequencies: BTreeMap<Vec<IpAddr>, usize> = BTreeMap::new();
    for (index, sample) in samples.iter().enumerate() {
        if !sample.success {
            failures += 1;
            continue;
        }
        let Some(rtt) = sample.rtt_ms else {
            return Err(MeasurementError::InvalidRtt { index });
        };
        if !rtt.is_finite() || rtt < 0.0 {
            return Err(MeasurementError::InvalidRtt { index });
        }
        rtts.push(rtt);
        if !sample.answers.is_empty() {
            answers_seen += 1;
            *frequencies.entry(answer_key(&sample.answers)).or_insert(0) += 1;
        }
    }
    rtts.sort_by(|left, right| left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal));
    let mode_count = frequencies.values().copied().max().unwrap_or(0);
    let consistency = if answers_seen == 0 {
        0.0
    } else {
        mode_count as f64 / answers_seen as f64
    };
    let (rtt_p50_ms, rtt_p95_ms) = if rtts.is_empty() {
        (0.0, 0.0)
    } else {
        (nearest_rank(&rtts, 0.50), nearest_rank(&rtts, 0.95))
    };
    let responses = rtts.len();
    Ok(MeasurementReport {
        samples: samples.len(),
        responses,
        failures,
        fail_rate: failures as f64 / samples.len() as f64,
        rtt_p50_ms,
        rtt_p95_ms,
        consistency,
        dnssec: evidence.dnssec_ad && evidence.dnssec_bogus_servfail,
        ecs: evidence.ecs.unwrap_or(Ecs::Unknown),
        identity: evidence.identity.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct Fixture {
        samples: Vec<ProbeSample>,
        evidence: MeasurementEvidence,
        expected: Expected,
        empty_is_error: bool,
    }

    #[derive(Debug, Deserialize)]
    struct Expected {
        samples: usize,
        responses: usize,
        failures: usize,
        fail_rate: f64,
        rtt_p50_ms: f64,
        rtt_p95_ms: f64,
        consistency: f64,
        dnssec: bool,
        ecs: Ecs,
        identity: Option<String>,
    }

    fn assert_close(left: f64, right: f64) {
        assert!((left - right).abs() < 1e-9, "{left} != {right}");
    }

    #[test]
    fn measurement_fixture_matches_percentiles_and_consistency() {
        let raw = include_str!("../../../tests/fixtures/dns/measurement.json");
        let fixture: Fixture = serde_json::from_str(raw).expect("fixture parses");
        let report = measure(&fixture.samples, &fixture.evidence).expect("measures");
        assert_eq!(report.samples, fixture.expected.samples);
        assert_eq!(report.responses, fixture.expected.responses);
        assert_eq!(report.failures, fixture.expected.failures);
        assert_close(report.fail_rate, fixture.expected.fail_rate);
        assert_close(report.rtt_p50_ms, fixture.expected.rtt_p50_ms);
        assert_close(report.rtt_p95_ms, fixture.expected.rtt_p95_ms);
        assert_close(report.consistency, fixture.expected.consistency);
        assert_eq!(report.dnssec, fixture.expected.dnssec);
        assert_eq!(report.ecs, fixture.expected.ecs);
        assert_eq!(report.identity, fixture.expected.identity);
        assert!(fixture.empty_is_error);
        assert_eq!(
            measure(&[], &fixture.evidence),
            Err(MeasurementError::Empty)
        );
    }

    #[test]
    fn successful_samples_require_a_valid_rtt() {
        let sample = ProbeSample {
            success: true,
            rtt_ms: None,
            answers: Vec::new(),
        };
        assert_eq!(
            measure(&[sample], &MeasurementEvidence::default()),
            Err(MeasurementError::InvalidRtt { index: 0 })
        );
        let negative = ProbeSample {
            success: true,
            rtt_ms: Some(-1.0),
            answers: Vec::new(),
        };
        assert_eq!(
            measure(&[negative], &MeasurementEvidence::default()),
            Err(MeasurementError::InvalidRtt { index: 0 })
        );
    }
}
