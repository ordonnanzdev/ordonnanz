//! Deterministic protocol selection (`A-05`).
//!
//! The selector filters candidates by server support and hard path constraints, scores the
//! survivors with configured integer weights over reachability, leak resistance, performance
//! fit and resource cost, and returns a ranked list with the runner-up preserved as
//! fallback. It never calls a model and never reads the network; the same input and catalog
//! always produce the same ranking.

use serde::{Deserialize, Serialize};

/// Threat model influencing leak-resistance scores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThreatModel {
    /// IP leaks are unacceptable; prefer TLS-shaped transports.
    IpLeakSensitive,
    /// Balanced privacy against reachability.
    Balanced,
    /// Latency/throughput first, privacy still ordinary.
    Performance,
}

/// Device class influencing resource-cost penalty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceClass {
    /// Server or desktop host.
    Laptop,
    /// Battery/memory constrained mobile device.
    Mobile,
}

/// Path measurements/observations supplied to the selector.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathObservation {
    /// Whether UDP egress is permitted end to end.
    #[serde(default)]
    pub udp_permitted: bool,
    /// Measured round-trip time in milliseconds.
    #[serde(default)]
    pub rtt_ms: u32,
    /// Measured loss percentage (0-100).
    #[serde(default)]
    pub loss_percent: u32,
    /// Whether only TLS port 443 is likely to pass.
    #[serde(default)]
    pub port_443_only: bool,
}

/// Workload requirements supplied to the selector.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionRequirements {
    /// Desired throughput in Mbps; informational performance pressure.
    #[serde(default)]
    pub throughput_mbps: u32,
    /// Maximum acceptable latency in milliseconds, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_latency_ms: Option<u32>,
    /// Server capability identifiers; when empty all core-supported protocols qualify.
    #[serde(default)]
    pub server_supports: Vec<String>,
}

/// Configuration weights (configuration data, never model output).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionWeights {
    /// Weight for reachability score.
    pub reach: i64,
    /// Weight for leak-resistance score.
    pub leak: i64,
    /// Weight for performance-fit score.
    pub perf: i64,
    /// Weight subtracted for resource cost.
    pub cost: i64,
}

impl Default for SelectionWeights {
    fn default() -> Self {
        Self {
            reach: 3,
            leak: 2,
            perf: 2,
            cost: 1,
        }
    }
}

/// Complete selector input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionInput {
    /// Observed regime condition identifiers, for example `condition.sni-filtering`.
    #[serde(default)]
    pub conditions: Vec<String>,
    /// Threat model.
    pub threat_model: ThreatModel,
    /// Device class.
    pub device: DeviceClass,
    /// Path observations.
    #[serde(default)]
    pub path: PathObservation,
    /// Workload requirements and server capabilities.
    #[serde(default)]
    pub requirements: SelectionRequirements,
    /// Scoring weights.
    #[serde(default)]
    pub weights: SelectionWeights,
}

/// Only measurements and capabilities cross the local tool boundary.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recommendation {
    server_supports: Vec<String>,
    udp_permitted: bool,
    #[serde(default)]
    port_443_only: bool,
    #[serde(default)]
    rtt_ms: u32,
    #[serde(default)]
    loss_percent: u32,
}

pub(super) fn recommend(args: &serde_json::Value) -> Result<serde_json::Value, crate::AgentError> {
    let request: Recommendation = serde_json::from_value(args.clone()).map_err(|_| {
        crate::AgentError::invalid(
            "provide server_supports, udp_permitted and optional path measurements only",
        )
    })?;
    if !(1..=32).contains(&request.server_supports.len()) {
        return Err(crate::AgentError::invalid(
            "provide 1 to 32 available server protocol IDs",
        ));
    }
    let result = select(&SelectionInput {
        conditions: if request.udp_permitted {
            vec!["condition.udp-permitted".into()]
        } else {
            Vec::new()
        },
        threat_model: ThreatModel::IpLeakSensitive,
        device: DeviceClass::Laptop,
        path: PathObservation {
            udp_permitted: request.udp_permitted,
            port_443_only: request.port_443_only,
            rtt_ms: request.rtt_ms,
            loss_percent: request.loss_percent,
        },
        requirements: SelectionRequirements {
            server_supports: request.server_supports,
            ..Default::default()
        },
        weights: SelectionWeights::default(),
    })?;
    if result.primary().is_none() {
        return Err(crate::AgentError::invalid(
            "no supported protocol fits these observations",
        ));
    }
    serde_json::to_value(result)
        .map_err(|_| crate::AgentError::backend("cannot encode recommendation"))
}

/// One protocol's selector attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolProfile {
    /// Knowledge-base record identifier.
    pub id: String,
    /// Conditions where the protocol is strong.
    #[serde(default)]
    pub strong_conditions: Vec<String>,
    /// Conditions where the protocol is weak or exposed.
    #[serde(default)]
    pub weak_conditions: Vec<String>,
    /// Conditions that must be present for the candidate to survive (hard constraints).
    #[serde(default)]
    pub required_conditions: Vec<String>,
    /// Whether the protocol requires UDP egress.
    #[serde(default)]
    pub requires_udp: bool,
    /// Whether the transport is TLS-shaped on port 443.
    #[serde(default)]
    pub tls_shaped: bool,
    /// Leak-resistance score under IP-leak-sensitive threat model.
    pub leak_ip_sensitive: i64,
    /// Leak-resistance score under balanced model.
    pub leak_balanced: i64,
    /// Leak-resistance score under performance model.
    pub leak_performance: i64,
    /// Performance fit base score.
    pub perf_base: i64,
    /// Loss sensitivity penalty per loss percent.
    pub loss_penalty: i64,
    /// Resource cost base score.
    pub cost: i64,
    /// Primary source URL from the knowledge base.
    pub source_url: String,
}

/// A candidate excluded by a hard constraint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilteredCandidate {
    /// Protocol identifier.
    pub protocol: String,
    /// Why it was excluded.
    pub reason: String,
}

/// One surviving candidate with component scores and total.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankedCandidate {
    /// Protocol identifier.
    pub protocol: String,
    /// Total weighted score.
    pub score: i64,
    /// Reachability component (0-100).
    pub reach: i64,
    /// Leak-resistance component (0-100).
    pub leak_resistance: i64,
    /// Performance-fit component (0-100).
    pub perf_fit: i64,
    /// Resource-cost component (0-100).
    pub cost: i64,
    /// Primary source URL for provenance.
    pub source_url: String,
    /// One-line explanation of the main scoring factors.
    pub rationale: String,
}

/// Selector output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionResult {
    /// Number of catalog candidates considered.
    pub considered: usize,
    /// Candidates rejected by hard constraints.
    pub filtered: Vec<FilteredCandidate>,
    /// Every surviving candidate, best first and deterministic on ties by protocol id.
    pub ranked: Vec<RankedCandidate>,
    /// Top candidates (up to 3) with the primary first and runner-ups kept.
    pub top: Vec<RankedCandidate>,
    /// Runner-up fallback when at least two candidates survive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_up: Option<RankedCandidate>,
}

impl SelectionResult {
    /// The primary recommendation, when any candidate survived.
    pub fn primary(&self) -> Option<&RankedCandidate> {
        self.top.first()
    }
}

/// The built-in protocol catalog aligned with the bundled knowledge-base records.
pub fn default_catalog() -> Vec<ProtocolProfile> {
    vec![
        ProtocolProfile {
            id: "proto.vless.reality".to_string(),
            strong_conditions: vec![
                "condition.sni-filtering".to_string(),
                "condition.active-probing".to_string(),
            ],
            weak_conditions: Vec::new(),
            required_conditions: Vec::new(),
            requires_udp: false,
            tls_shaped: true,
            leak_ip_sensitive: 100,
            leak_balanced: 85,
            leak_performance: 65,
            perf_base: 82,
            loss_penalty: 1,
            cost: 70,
            source_url: "https://github.com/XTLS/REALITY".to_string(),
        },
        ProtocolProfile {
            id: "proto.vless.xhttp".to_string(),
            strong_conditions: vec!["condition.http-egress-only".to_string()],
            weak_conditions: vec!["condition.active-probing".to_string()],
            required_conditions: Vec::new(),
            requires_udp: false,
            tls_shaped: true,
            leak_ip_sensitive: 90,
            leak_balanced: 82,
            leak_performance: 68,
            perf_base: 76,
            loss_penalty: 1,
            cost: 55,
            source_url: "https://github.com/XTLS/Xray-core".to_string(),
        },
        ProtocolProfile {
            id: "proto.shadowsocks-2022".to_string(),
            strong_conditions: vec![
                "condition.udp-permitted".to_string(),
                "condition.tls-not-required".to_string(),
            ],
            weak_conditions: vec!["condition.sni-filtering".to_string()],
            required_conditions: Vec::new(),
            requires_udp: false,
            tls_shaped: false,
            leak_ip_sensitive: 55,
            leak_balanced: 68,
            leak_performance: 78,
            perf_base: 88,
            loss_penalty: 1,
            cost: 30,
            source_url: "https://github.com/shadowsocks/shadowsocks-rust".to_string(),
        },
        ProtocolProfile {
            id: "proto.wireguard".to_string(),
            strong_conditions: vec![
                "condition.udp-permitted".to_string(),
                "condition.tls-not-required".to_string(),
            ],
            weak_conditions: vec![
                "condition.sni-filtering".to_string(),
                "condition.active-probing".to_string(),
            ],
            required_conditions: vec!["condition.udp-permitted".to_string()],
            requires_udp: true,
            tls_shaped: false,
            leak_ip_sensitive: 45,
            leak_balanced: 60,
            leak_performance: 92,
            perf_base: 95,
            loss_penalty: 2,
            cost: 25,
            source_url: "https://www.wireguard.com/protocol/".to_string(),
        },
    ]
}

fn clamp100(value: i64) -> i64 {
    value.clamp(0, 100)
}

fn reach_score(profile: &ProtocolProfile, input: &SelectionInput) -> i64 {
    let mut score = 40_i64;
    for condition in &input.conditions {
        if profile.strong_conditions.contains(condition) {
            score += 30;
        } else if profile.weak_conditions.contains(condition) {
            score -= 25;
        } else {
            score += 5;
        }
    }
    if input.path.port_443_only {
        if profile.tls_shaped {
            score += 15;
        } else {
            score -= 40;
        }
    }
    if profile.requires_udp && !input.path.udp_permitted {
        score -= 50;
    }
    clamp100(score)
}

fn leak_score(profile: &ProtocolProfile, threat_model: ThreatModel) -> i64 {
    match threat_model {
        ThreatModel::IpLeakSensitive => profile.leak_ip_sensitive,
        ThreatModel::Balanced => profile.leak_balanced,
        ThreatModel::Performance => profile.leak_performance,
    }
}

fn perf_score(profile: &ProtocolProfile, input: &SelectionInput) -> i64 {
    let mut score = profile.perf_base;
    score -= i64::from(input.path.loss_percent) * profile.loss_penalty;
    if input.path.rtt_ms > 150 {
        score -= i64::from((input.path.rtt_ms - 150) / 50);
    }
    if let Some(max_latency) = input.requirements.max_latency_ms
        && input.path.rtt_ms > max_latency
    {
        score -= 20;
    }
    if input.requirements.throughput_mbps >= 100 && profile.perf_base >= 90 {
        score += 5;
    }
    clamp100(score)
}

fn cost_score(profile: &ProtocolProfile, device: DeviceClass) -> i64 {
    match device {
        DeviceClass::Laptop => profile.cost,
        DeviceClass::Mobile => clamp100(profile.cost + 15),
    }
}

/// Run the deterministic selector over the default catalog.
///
/// # Errors
///
/// Returns [`crate::AgentError::invalid`] when the input is malformed (for example loss above
/// 100 percent or empty server capability list containing an empty id).
pub fn select(input: &SelectionInput) -> Result<SelectionResult, crate::AgentError> {
    select_with_catalog(input, &default_catalog())
}

/// Run the deterministic selector over an explicit catalog.
///
/// # Errors
///
/// Returns [`crate::AgentError::invalid`] when input values are outside their valid range.
pub fn select_with_catalog(
    input: &SelectionInput,
    catalog: &[ProtocolProfile],
) -> Result<SelectionResult, crate::AgentError> {
    if input.path.loss_percent > 100 {
        return Err(crate::AgentError::invalid(
            "path.loss_percent must be between 0 and 100",
        ));
    }
    let mut filtered = Vec::new();
    let mut ranked = Vec::new();
    for profile in catalog {
        if !input.requirements.server_supports.is_empty()
            && !input
                .requirements
                .server_supports
                .iter()
                .any(|supported| supported == &profile.id)
        {
            filtered.push(FilteredCandidate {
                protocol: profile.id.clone(),
                reason: "server does not expose this protocol".to_string(),
            });
            continue;
        }
        let missing: Vec<&str> = profile
            .required_conditions
            .iter()
            .filter(|required| !input.conditions.contains(required))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            filtered.push(FilteredCandidate {
                protocol: profile.id.clone(),
                reason: format!("missing required condition(s): {}", missing.join(", ")),
            });
            continue;
        }
        if profile.requires_udp && !input.path.udp_permitted {
            filtered.push(FilteredCandidate {
                protocol: profile.id.clone(),
                reason: "UDP egress is not permitted".to_string(),
            });
            continue;
        }
        let reach = reach_score(profile, input);
        let leak_resistance = leak_score(profile, input.threat_model);
        let perf_fit = perf_score(profile, input);
        let cost = cost_score(profile, input.device);
        let score = input.weights.reach * reach
            + input.weights.leak * leak_resistance
            + input.weights.perf * perf_fit
            - input.weights.cost * cost;
        let rationale = format!(
            "reach {reach}, leak {leak_resistance}, perf {perf_fit}, cost {cost} with weights {}/{}/{}/{}",
            input.weights.reach, input.weights.leak, input.weights.perf, input.weights.cost
        );
        ranked.push(RankedCandidate {
            protocol: profile.id.clone(),
            score,
            reach,
            leak_resistance,
            perf_fit,
            cost,
            source_url: profile.source_url.clone(),
            rationale,
        });
    }
    ranked.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.protocol.cmp(&right.protocol))
    });
    let top: Vec<RankedCandidate> = ranked.iter().take(3).cloned().collect();
    let runner_up = top.get(1).cloned();
    Ok(SelectionResult {
        considered: catalog.len(),
        filtered,
        ranked,
        top,
        runner_up,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluation::run_evaluation;

    #[test]
    fn selector_is_deterministic_and_keeps_a_runner_up() {
        let input = SelectionInput {
            conditions: vec![
                "condition.sni-filtering".to_string(),
                "condition.active-probing".to_string(),
            ],
            threat_model: ThreatModel::IpLeakSensitive,
            device: DeviceClass::Laptop,
            path: PathObservation {
                udp_permitted: true,
                rtt_ms: 40,
                loss_percent: 0,
                port_443_only: true,
            },
            requirements: SelectionRequirements::default(),
            weights: SelectionWeights::default(),
        };
        let first = select(&input).expect("select");
        let second = select(&input).expect("select again");
        assert_eq!(first, second);
        assert_eq!(
            first.primary().expect("primary").protocol,
            "proto.vless.reality"
        );
        assert!(first.runner_up.is_some(), "runner-up fallback is kept");
        assert!(
            first
                .ranked
                .windows(2)
                .all(|pair| pair[0].score >= pair[1].score)
        );

        let blocked_udp = SelectionInput {
            conditions: vec!["condition.sni-filtering".to_string()],
            path: PathObservation {
                udp_permitted: false,
                ..input.path
            },
            ..input
        };
        let result = select(&blocked_udp).expect("select");
        assert!(
            result
                .filtered
                .iter()
                .any(|entry| entry.protocol == "proto.wireguard")
        );
        assert!(
            result
                .ranked
                .iter()
                .all(|entry| entry.protocol != "proto.wireguard")
        );

        let mut bad = blocked_udp;
        bad.path.loss_percent = 101;
        assert!(select(&bad).is_err());
    }

    #[test]
    fn agent_skill_file_names_every_procedure_phase_and_dry_run() {
        let skill = include_str!("../../../skills/ordonnanz-agent/SKILL.md");
        for phase in [
            "## 1. Gather",
            "## 2. Select",
            "## 3. Validate",
            "## 4. Apply",
            "## 5. Verify",
            "## 6. Report",
        ] {
            assert!(skill.contains(phase), "missing {phase}");
        }
        assert!(skill.contains("ordonnanz-mcp --eval"));
        assert!(skill.contains("claimed_success"));
    }

    #[test]
    fn scripted_evaluation_suite_passes_with_expected_scores() {
        let report = run_evaluation(None).expect("evaluation runs");
        assert!(report.total >= 4, "{report:?}");
        assert_eq!(report.passed, report.total, "{report:?}");
        assert_eq!(report.score_basis_points, 10_000);
    }
}
