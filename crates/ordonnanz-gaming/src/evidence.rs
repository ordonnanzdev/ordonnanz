//! G-10 before/after evidence bundles, claim gating and rollback.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::measure::Stats;
use crate::pause::RestoreToken;

/// One measured condition window in an evidence bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowEvidence {
    /// `baseline`, `intervention` or `control`.
    pub label: String,
    /// Window start timestamp.
    pub start: String,
    /// Duration in seconds.
    pub duration_s: u32,
    /// SHA-256 of the raw sample trace (non-empty).
    pub samples_hash: String,
    /// Aggregate statistics.
    pub stats: Stats,
}

/// Control window evidence with measured drift.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlEvidence {
    /// Control window metadata and stats.
    pub window: WindowEvidence,
    /// Measured control drift in milliseconds.
    #[serde(default)]
    pub drift_ms: Option<f64>,
    /// Drift ratio supplied by the diagnostic, when known.
    #[serde(default)]
    pub drift_ratio: Option<f64>,
}

/// Complete evidence bundle for one gaming session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    /// Schema tag.
    pub schema: String,
    /// Game id.
    pub game_id: String,
    /// Endpoint under test.
    pub endpoint: String,
    /// Baseline window (before).
    pub baseline: WindowEvidence,
    /// Intervention window (after).
    pub intervention: WindowEvidence,
    /// Unmodified control window.
    #[serde(default)]
    pub control: Option<ControlEvidence>,
    /// Routing snapshot identifier.
    pub routing_snapshot_id: String,
    /// Config diff applied for the intervention.
    pub config_diff: String,
    /// Background restore token, when a pause was part of the intervention.
    #[serde(default)]
    pub restore_token: Option<RestoreToken>,
    /// Minimum samples required for a verdict.
    pub min_samples: u32,
    /// Require a control window for a claim.
    pub require_control_window: bool,
    /// Control drift ratio limit.
    pub control_drift_ratio: f64,
    /// Sealed evidence hash (`sha256:...`).
    #[serde(default)]
    pub evidence_hash: Option<String>,
}

/// Evidence verdict vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Median and p95 both improved with valid control.
    Improved,
    /// No reliable change (or control drift voided the effect).
    NoMeasurableChange,
    /// Intervention made latency clearly worse.
    Worse,
    /// Not enough samples/control/missing evidence.
    InsufficientData,
}

/// Result of evaluating a bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evaluation {
    /// Verdict.
    pub verdict: Verdict,
    /// Baseline median - intervention median.
    pub median_delta_ms: f64,
    /// Baseline p95 - intervention p95.
    pub p95_delta_ms: f64,
    /// Control drift observed, if any.
    pub control_drift_ms: Option<f64>,
    /// Control drift ratio observed, if any.
    pub control_ratio: Option<f64>,
    /// Human-readable reasons (empty for improved).
    pub reasons: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

impl EvidenceBundle {
    /// Recompute the canonical evidence hash (bundle with `evidence_hash = None`).
    pub fn computed_hash(&self) -> Result<String, String> {
        let mut copy = self.clone();
        copy.evidence_hash = None;
        let bytes = serde_json::to_vec(&copy).map_err(|error| error.to_string())?;
        Ok(format!("sha256:{}", sha256_hex(&bytes)))
    }

    /// Seal the bundle by setting `evidence_hash`.
    ///
    /// # Errors
    ///
    /// Returns serialization failure.
    pub fn seal(mut self) -> Result<Self, String> {
        let hash = self.computed_hash()?;
        self.evidence_hash = Some(hash);
        Ok(self)
    }

    /// Verify that the sealed hash matches the contents.
    pub fn verify_hash(&self) -> bool {
        match (&self.evidence_hash, self.computed_hash()) {
            (Some(expected), Ok(actual)) => expected == &actual,
            _ => false,
        }
    }
}

/// Evaluate a bundle using the controlled-comparison rules.
pub fn evaluate_bundle(bundle: &EvidenceBundle) -> Evaluation {
    let mut reasons = Vec::new();
    let median_delta = bundle.baseline.stats.median_ms - bundle.intervention.stats.median_ms;
    let p95_delta = bundle.baseline.stats.p95_ms - bundle.intervention.stats.p95_ms;
    if bundle.baseline.stats.n < bundle.min_samples
        || bundle.intervention.stats.n < bundle.min_samples
    {
        reasons.push("sample count below minimum".to_string());
        return Evaluation {
            verdict: Verdict::InsufficientData,
            median_delta_ms: median_delta,
            p95_delta_ms: p95_delta,
            control_drift_ms: bundle.control.as_ref().and_then(|control| control.drift_ms),
            control_ratio: bundle
                .control
                .as_ref()
                .and_then(|control| control.drift_ratio),
            reasons,
        };
    }
    if bundle.baseline.samples_hash.trim().is_empty()
        || bundle.intervention.samples_hash.trim().is_empty()
    {
        reasons.push("missing sample hash".to_string());
        return Evaluation {
            verdict: Verdict::InsufficientData,
            median_delta_ms: median_delta,
            p95_delta_ms: p95_delta,
            control_drift_ms: bundle.control.as_ref().and_then(|control| control.drift_ms),
            control_ratio: bundle
                .control
                .as_ref()
                .and_then(|control| control.drift_ratio),
            reasons,
        };
    }
    if bundle.require_control_window && bundle.control.is_none() {
        reasons.push("control window required".to_string());
        return Evaluation {
            verdict: Verdict::InsufficientData,
            median_delta_ms: median_delta,
            p95_delta_ms: p95_delta,
            control_drift_ms: None,
            control_ratio: None,
            reasons,
        };
    }
    let control_drift_ms = bundle.control.as_ref().and_then(|control| control.drift_ms);
    let control_ratio = bundle
        .control
        .as_ref()
        .and_then(|control| control.drift_ratio);
    if let Some(control) = &bundle.control {
        if control.window.stats.n < bundle.min_samples {
            reasons.push("control sample count below minimum".to_string());
            return Evaluation {
                verdict: Verdict::InsufficientData,
                median_delta_ms: median_delta,
                p95_delta_ms: p95_delta,
                control_drift_ms,
                control_ratio,
                reasons,
            };
        }
        if let Some(drift) = control.drift_ms {
            let claimed = median_delta.max(p95_delta).max(0.0);
            if claimed > 0.0 && drift.abs() >= bundle.control_drift_ratio * claimed {
                reasons.push("control window drifted too far".to_string());
                return Evaluation {
                    verdict: Verdict::NoMeasurableChange,
                    median_delta_ms: median_delta,
                    p95_delta_ms: p95_delta,
                    control_drift_ms,
                    control_ratio,
                    reasons,
                };
            }
        }
    }
    if median_delta > 0.0 && p95_delta > 0.0 {
        Evaluation {
            verdict: Verdict::Improved,
            median_delta_ms: median_delta,
            p95_delta_ms: p95_delta,
            control_drift_ms,
            control_ratio,
            reasons,
        }
    } else if median_delta < 0.0 && p95_delta < 0.0 {
        Evaluation {
            verdict: Verdict::Worse,
            median_delta_ms: median_delta,
            p95_delta_ms: p95_delta,
            control_drift_ms,
            control_ratio,
            reasons,
        }
    } else {
        reasons.push("median and p95 did not both improve".to_string());
        Evaluation {
            verdict: Verdict::NoMeasurableChange,
            median_delta_ms: median_delta,
            p95_delta_ms: p95_delta,
            control_drift_ms,
            control_ratio,
            reasons,
        }
    }
}

/// A published improvement claim; only constructible from a verified improved bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    /// Game id.
    pub game_id: String,
    /// Median improvement.
    pub median_delta_ms: f64,
    /// p95 improvement.
    pub p95_delta_ms: f64,
    /// Sealed evidence hash this claim is bound to.
    pub evidence_hash: String,
}

/// Why a claim was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClaimError {
    /// No bundle was supplied.
    #[error("no evidence bundle; a claim requires a sealed bundle")]
    MissingBundle,
    /// Bundle hash is missing or does not match.
    #[error("evidence bundle hash is invalid or unsealed")]
    InvalidHash,
    /// Evaluation did not produce `improved`.
    #[error("evidence verdict is `{0:?}`; no improvement claim is allowed")]
    NotImproved(Verdict),
}

/// Publish a claim only for a sealed, verified improved evidence bundle.
///
/// # Errors
///
/// Refuses missing bundles, invalid hashes and non-improved verdicts.
pub fn publish_claim(bundle: Option<&EvidenceBundle>) -> Result<Claim, ClaimError> {
    let bundle = bundle.ok_or(ClaimError::MissingBundle)?;
    if !bundle.verify_hash() {
        return Err(ClaimError::InvalidHash);
    }
    let evaluation = evaluate_bundle(bundle);
    if evaluation.verdict != Verdict::Improved {
        return Err(ClaimError::NotImproved(evaluation.verdict));
    }
    Ok(Claim {
        game_id: bundle.game_id.clone(),
        median_delta_ms: evaluation.median_delta_ms,
        p95_delta_ms: evaluation.p95_delta_ms,
        evidence_hash: bundle.evidence_hash.clone().unwrap_or_default(),
    })
}

/// Rollback target seam (routing snapshot + background token).
pub trait RollbackTargets {
    /// Restore the routing snapshot by id.
    fn restore_routing(&mut self, snapshot_id: &str) -> Result<(), String>;
    /// Restore OS background state from the token.
    fn restore_background(&mut self, token: &RestoreToken) -> Result<(), String>;
}

/// Result of a rollback operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReport {
    /// Routing snapshot restored.
    pub routing_snapshot_id: String,
    /// Whether background state was also restored.
    pub background_restored: bool,
}

/// One-command rollback: restore routing and optional OS background state.
///
/// # Errors
///
/// Propagates the first restore failure and never claims partial success.
pub fn rollback(
    bundle: &EvidenceBundle,
    targets: &mut impl RollbackTargets,
) -> Result<RollbackReport, String> {
    targets.restore_routing(&bundle.routing_snapshot_id)?;
    if let Some(token) = &bundle.restore_token {
        targets.restore_background(token)?;
    }
    Ok(RollbackReport {
        routing_snapshot_id: bundle.routing_snapshot_id.clone(),
        background_restored: bundle.restore_token.is_some(),
    })
}
