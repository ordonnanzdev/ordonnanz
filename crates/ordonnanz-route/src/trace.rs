//! The route trace: one flow's rule checks and final decision as a stable record.
//!
//! Invariants: the trace is produced by the same evaluation that `Router::decide` uses, so
//! the explanation cannot disagree with the decision; a rule appears in `matches` exactly
//! when the engine considered it; timings and stages the engine does not implement are
//! omitted rather than reported as zero.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Version of the trace record schema.
pub const TRACE_VERSION: u32 = 1;

/// One flow's evaluation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RouteTrace {
    /// Schema version.
    pub version: u32,
    /// Router generation the decision came from.
    pub generation: u64,
    /// The flow that was evaluated.
    pub flow: TraceFlow,
    /// Every rule the engine tested, in evaluation order.
    pub matches: Vec<TraceMatch>,
    /// The final decision.
    pub decision: TraceDecision,
    /// Evaluation counters.
    pub counters: TraceCounters,
}

/// The evaluated flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceFlow {
    /// Hostname, when known.
    pub domain: Option<String>,
    /// Destination address, when known.
    pub ip: Option<String>,
    /// Destination port.
    pub port: u16,
    /// `tcp` or `udp`.
    pub network: String,
    /// Process name, when known.
    pub process: Option<String>,
    /// Sniffed protocol, when known.
    pub protocol: Option<String>,
}

/// The stage that tested a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TraceStage {
    /// Domain matching.
    Domain,
    /// Address or catch-all matching.
    Ip,
    /// No rule matched.
    Final,
}

/// What testing a rule produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TraceResult {
    /// The rule matched.
    Hit,
    /// The rule was tested and did not match.
    Miss,
    /// The rule's gates (network, process, protocol) excluded it.
    Skipped,
}

/// One rule's check, or its exclusion by gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceMatch {
    /// Zero-based rule index, the same index `explain` reports.
    pub rule: usize,
    /// Outbound the rule would select.
    pub outbound: String,
    /// Stage that tested the rule.
    pub stage: TraceStage,
    /// Hit, miss or skipped.
    pub result: TraceResult,
}

/// What the engine decided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceDecision {
    /// Action name; currently always `route`.
    pub action: String,
    /// Outbound the rule or the final action selected.
    pub outbound: String,
    /// Matched rule index, when a rule answered.
    pub rule: Option<usize>,
    /// Stage that answered.
    pub stage: TraceStage,
    /// Whether the final outbound answered instead of a rule.
    #[serde(rename = "final")]
    pub is_final: bool,
}

/// Evaluation counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceCounters {
    /// Rules the indexes or scan offered for evaluation.
    pub candidates: usize,
    /// Rules actually compared against the flow, not counting skipped gates.
    pub rules_checked: usize,
}

/// The generated JSON Schema for [`RouteTrace`] (draft 2020-12).
pub fn schema() -> schemars::Schema {
    schemars::schema_for!(RouteTrace)
}

/// The generated JSON Schema, pretty-printed with a trailing newline for stable diffs.
///
/// # Errors
///
/// Returns a serialization error only if the generated schema cannot be rendered as JSON.
pub fn schema_json() -> Result<String, serde_json::Error> {
    let mut rendered = serde_json::to_string_pretty(&schema())?;
    rendered.push('\n');
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Network, Query, Router, Rule, Stage};

    fn query<'a>(domain: Option<&'a str>, ip: Option<&'a str>) -> Query<'a> {
        Query {
            domain,
            ip: ip.map(|ip| ip.parse().expect("ip")),
            port: 443,
            network: Network::Tcp,
            process: None,
            protocol: None,
        }
    }

    #[test]
    fn a_domain_hit_records_the_candidate_and_stops() {
        let router = Router::compile(
            &[
                Rule::new("direct").with_suffixes(&["ir"]),
                Rule::new("other").with_domains(&["cdn.example.ir"]),
            ],
            "proxy",
        )
        .expect("compiles");
        let flow = query(Some("cdn.example.ir"), None);
        let trace = router.trace(&flow);

        assert_eq!(trace.version, TRACE_VERSION);
        assert_eq!(trace.generation, 1);
        assert_eq!(trace.flow.domain.as_deref(), Some("cdn.example.ir"));
        assert_eq!(trace.flow.port, 443);
        assert_eq!(trace.flow.network, "tcp");
        assert_eq!(
            trace.matches,
            vec![TraceMatch {
                rule: 0,
                outbound: "direct".to_string(),
                stage: TraceStage::Domain,
                result: TraceResult::Hit,
            }]
        );
        assert_eq!(
            trace.decision,
            TraceDecision {
                action: "route".to_string(),
                outbound: "direct".to_string(),
                rule: Some(0),
                stage: TraceStage::Domain,
                is_final: false,
            }
        );
        assert_eq!(
            trace.counters,
            TraceCounters {
                candidates: 2,
                rules_checked: 1,
            }
        );
        assert_eq!(router.decide(&flow).rule, Some(0));
    }

    #[test]
    fn an_address_stage_records_misses_before_the_hit() {
        let router = Router::compile(
            &[
                Rule::new("direct").with_domains(&["only.example"]),
                Rule::new("blocked").with_cidrs(&["10.0.0.0/8"]),
            ],
            "proxy",
        )
        .expect("compiles");
        let flow = query(Some("example.net"), Some("10.1.2.3"));
        let trace = router.trace(&flow);

        assert_eq!(trace.matches.len(), 2);
        assert_eq!(trace.matches[0].rule, 0);
        assert_eq!(trace.matches[0].stage, TraceStage::Ip);
        assert_eq!(trace.matches[0].result, TraceResult::Miss);
        assert_eq!(trace.matches[1].rule, 1);
        assert_eq!(trace.matches[1].result, TraceResult::Hit);
        assert_eq!(trace.decision.rule, Some(1));
        assert_eq!(trace.decision.outbound, "blocked");
        assert_eq!(trace.decision.stage, TraceStage::Ip);
        assert_eq!(trace.counters.candidates, 2);
        assert_eq!(trace.counters.rules_checked, 2);

        let decision = router.decide(&flow);
        assert_eq!(decision.rule, Some(1));
        assert_eq!(decision.stage, Stage::Ip);
        assert_eq!(decision.outbound, "blocked");
    }

    #[test]
    fn gate_exclusions_are_skipped_and_the_final_outbound_answers() {
        let router = Router::compile(
            &[Rule::new("udp-only")
                .with_suffixes(&["example.com"])
                .with_network(Network::Udp)],
            "proxy",
        )
        .expect("compiles");
        let flow = query(Some("api.example.com"), None);
        let trace = router.trace(&flow);

        // The rule is candidate in the domain stage and again in the catch-all scan.
        assert_eq!(trace.matches.len(), 2);
        assert!(
            trace
                .matches
                .iter()
                .all(|entry| entry.result == TraceResult::Skipped)
        );
        assert_eq!(trace.matches[0].stage, TraceStage::Domain);
        assert_eq!(trace.matches[1].stage, TraceStage::Ip);
        assert_eq!(
            trace.decision,
            TraceDecision {
                action: "route".to_string(),
                outbound: "proxy".to_string(),
                rule: None,
                stage: TraceStage::Final,
                is_final: true,
            }
        );
        assert_eq!(trace.counters.candidates, 2);
        assert_eq!(trace.counters.rules_checked, 0);
        assert_eq!(router.decide(&flow).stage, Stage::Final);
    }

    #[test]
    fn a_trace_serializes_with_the_stable_field_names() {
        let router = Router::compile(&[Rule::new("direct").with_suffixes(&["ir"])], "proxy")
            .expect("compiles");
        let trace = router.trace(&query(Some("example.ir"), None));
        let value = serde_json::to_value(&trace).expect("serializes");
        assert_eq!(value["version"], 1);
        assert_eq!(value["decision"]["action"], "route");
        assert_eq!(value["decision"]["outbound"], "direct");
        assert_eq!(value["decision"]["rule"], 0);
        assert_eq!(value["decision"]["stage"], "domain");
        assert_eq!(value["decision"]["final"], false);
        assert_eq!(value["matches"][0]["result"], "hit");
        assert_eq!(value["counters"]["rules_checked"], 1);
    }
}
