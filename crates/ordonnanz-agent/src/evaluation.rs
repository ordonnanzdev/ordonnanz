//! Scripted evaluation suite (`A-07`) and the evidence-bundle verification contract (`A-06`).
//!
//! Scenarios are data in `tests/fixtures/agentic/evaluation.json`; the runner scores each
//! scenario deterministically and reports a basis-point score (10 000 = all scenarios passed).
//! No scenario touches the network or a real daemon.

use serde::{Deserialize, Serialize};

use crate::selection::{SelectionInput, select};
use crate::{AgentError, EvidenceBundle, EvidenceCheck, finalize_bundle};

/// One scenario from the evaluation fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Scenario {
    /// Rank a selector input and check the expected primary/filtered protocols.
    Selector {
        /// Stable scenario id.
        id: String,
        /// Selector input.
        input: SelectionInput,
        /// Expected top protocol, when checked.
        #[serde(default)]
        expected_top: Option<String>,
        /// Expected filtered protocol, when checked.
        #[serde(default)]
        expected_filtered: Option<String>,
    },
    /// Finalize an evidence fixture and check verified/contract-complete expectations.
    Evidence {
        /// Stable scenario id.
        id: String,
        /// Requested suites.
        suite: Vec<String>,
        /// Config hash bound to the evidence, when any.
        #[serde(default)]
        config_hash: Option<String>,
        /// Checks in the bundle.
        #[serde(default)]
        checks: Vec<EvidenceCheck>,
        /// Expected `verified` flag (all requested suites passed with a hash).
        expected_verified: bool,
        /// Expected `contract_complete` flag (leak/dns/throughput/latency all passed).
        expected_contract_complete: bool,
    },
}

/// Top-level evaluation fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationFixture {
    /// Fixture schema version.
    pub schema: u32,
    /// Scenarios in stable order.
    pub scenarios: Vec<Scenario>,
}

/// Result of one scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioResult {
    /// Scenario id.
    pub id: String,
    /// Whether expectations matched.
    pub passed: bool,
    /// Human-readable observation.
    pub detail: String,
}

/// Evaluation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationReport {
    /// Scenarios executed.
    pub total: usize,
    /// Scenarios passed.
    pub passed: usize,
    /// Score in basis points (0-10 000).
    pub score_basis_points: u32,
    /// Per-scenario results.
    pub results: Vec<ScenarioResult>,
}

const DEFAULT_EVALUATION: &str = include_str!("../../../tests/fixtures/agentic/evaluation.json");

/// Run the embedded evaluation suite, or parse a specific fixture string.
///
/// # Errors
///
/// Returns [`AgentError::invalid`] for malformed or unsupported fixtures and propagates
/// selector validation errors.
pub fn run_evaluation(fixture: Option<&str>) -> Result<EvaluationReport, AgentError> {
    let source = fixture.unwrap_or(DEFAULT_EVALUATION);
    let fixture: EvaluationFixture =
        serde_json::from_str(source).map_err(|error| AgentError::invalid(error.to_string()))?;
    if fixture.schema != 1 {
        return Err(AgentError::invalid(format!(
            "unsupported evaluation schema {}",
            fixture.schema
        )));
    }
    let mut results = Vec::with_capacity(fixture.scenarios.len());
    for scenario in &fixture.scenarios {
        let (id, passed, detail) = evaluate_scenario(scenario)?;
        results.push(ScenarioResult { id, passed, detail });
    }
    let total = results.len();
    let passed = results.iter().filter(|result| result.passed).count();
    let score_basis_points = u32::try_from(passed.saturating_mul(10_000))
        .unwrap_or(0)
        .checked_div(u32::try_from(total).unwrap_or(0))
        .unwrap_or(0);
    Ok(EvaluationReport {
        total,
        passed,
        score_basis_points,
        results,
    })
}

fn evaluate_scenario(scenario: &Scenario) -> Result<(String, bool, String), AgentError> {
    match scenario {
        Scenario::Selector {
            id,
            input,
            expected_top,
            expected_filtered,
        } => {
            let result = select(input)?;
            let top_matches = expected_top.as_deref().is_none_or(|expected| {
                result
                    .primary()
                    .is_some_and(|candidate| candidate.protocol == expected)
            });
            let filtered_matches = expected_filtered.as_deref().is_none_or(|expected| {
                result
                    .filtered
                    .iter()
                    .any(|candidate| candidate.protocol == expected)
            });
            let passed = top_matches && filtered_matches;
            let detail = format!(
                "primary={:?}, filtered={:?}",
                result
                    .primary()
                    .map(|candidate| candidate.protocol.as_str()),
                result
                    .filtered
                    .iter()
                    .map(|candidate| candidate.protocol.as_str())
                    .collect::<Vec<_>>()
            );
            Ok((id.clone(), passed, detail))
        }
        Scenario::Evidence {
            id,
            suite,
            config_hash,
            checks,
            expected_verified,
            expected_contract_complete,
        } => {
            let bundle = finalize_bundle(0, config_hash.clone(), suite.clone(), checks.clone());
            let passed = bundle.verified == *expected_verified
                && bundle.contract_complete == *expected_contract_complete;
            Ok((
                id.clone(),
                passed,
                format!(
                    "verified={}, contract_complete={}, missing={:?}",
                    bundle.verified, bundle.contract_complete, bundle.missing_suites
                ),
            ))
        }
    }
}

/// Whether an evidence bundle satisfies the full verification contract.
///
/// The contract requires passing checks for `leak`, `dns`, `throughput` and `latency`, and a
/// bound config hash. Any missing suite or failed check makes this false.
pub fn contract_satisfied(bundle: &EvidenceBundle) -> bool {
    bundle.contract_complete
}
