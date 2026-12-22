//! Typed settings for outbound groups and their probes. Parsing performs no I/O.

use std::time::Duration;

use ordonnanz_route::balancer::{Balancer, CompileError, Cost, LeastLoad, Membership, Strategy};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Number;

/// Why an outbound group could not be compiled from the profile.
#[derive(Debug, thiserror::Error)]
pub enum BalancerConfigError {
    /// The group must use one form of membership.
    #[error("choose one of members or selector")]
    Membership,
    /// This strategy does not read least-load settings.
    #[error("settings are available only for least_load")]
    StrategySettings,
    /// A duration is invalid or exceeds the supported range.
    #[error("invalid duration in {0}")]
    Duration(&'static str),
    /// The shared engine rejected the group.
    #[error(transparent)]
    Engine(#[from] CompileError),
}

impl BalancerConfig {
    /// Compile the group using configured outbound tags in profile order.
    ///
    /// # Errors
    ///
    /// Returns an error when membership, fallback or strategy settings are invalid.
    pub fn compile(&self, outbounds: &[String]) -> Result<Balancer, BalancerConfigError> {
        let membership = match (self.members.is_empty(), self.selector.is_empty()) {
            (false, true) => Membership::Members(&self.members),
            (true, false) => Membership::Selectors(&self.selector),
            _ => return Err(BalancerConfigError::Membership),
        };
        if self.settings.is_some() && self.strategy != BalancerStrategy::LeastLoad {
            return Err(BalancerConfigError::StrategySettings);
        }
        let strategy = match self.strategy {
            BalancerStrategy::Random => Strategy::Random,
            BalancerStrategy::RoundRobin => Strategy::RoundRobin,
            BalancerStrategy::LeastPing => Strategy::LeastPing,
            BalancerStrategy::LeastLoad => Strategy::LeastLoad(match &self.settings {
                Some(settings) => settings.lower()?,
                None => LeastLoad::default(),
            }),
        };
        Ok(Balancer::compile(
            outbounds,
            membership,
            strategy,
            self.fallback.clone(),
        )?)
    }
}

/// A named group that chooses an outbound for each new flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BalancerConfig {
    /// Name used by routing rules and the final routing action.
    pub tag: String,
    /// Exact outbound tags, in preferred order. Choose members or selectors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    /// Case-sensitive outbound tag prefixes. Choose selectors or members.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selector: Vec<String>,
    /// Rule for choosing among group members.
    #[serde(default)]
    pub strategy: BalancerStrategy,
    /// Extra ranking controls for the least-load strategy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<LeastLoadConfig>,
    /// Explicit outbound to use if the group cannot select an eligible member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
}

/// Strategy used to pick an outbound from a group.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BalancerStrategy {
    /// Distribute new flows randomly across eligible members.
    #[default]
    Random,
    /// Take turns among eligible members in order.
    RoundRobin,
    /// Use the healthy member with the lowest observed round-trip time.
    LeastPing,
    /// Distribute flows among members with the most stable measured connections.
    LeastLoad,
}

/// Optional limits for deciding which observed outbounds are stable enough.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeastLoadConfig {
    /// Preferred number of outbounds in the selection pool.
    #[serde(default)]
    pub expected: usize,
    /// Latest RTT limit, for example "1s". Zero disables the limit.
    #[serde(default, alias = "maxRTT", skip_serializing_if = "Option::is_none")]
    pub max_rtt: Option<String>,
    /// Maximum fraction of failed probes, between zero and one. Zero disables the limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tolerance: Option<Number>,
    /// Maximum RTT deviation thresholds, for example ["50ms", "150ms"].
    #[serde(default)]
    pub baselines: Vec<String>,
    /// Outbound-specific ranking adjustments. The first matching entry applies.
    #[serde(default)]
    pub costs: Vec<OutboundCost>,
}

impl LeastLoadConfig {
    fn lower(&self) -> Result<LeastLoad, BalancerConfigError> {
        let max_rtt = match self.max_rtt.as_deref() {
            None | Some("") => Duration::ZERO,
            Some(duration) => {
                parse_duration(duration).ok_or(BalancerConfigError::Duration("max_rtt"))?
            }
        };
        let baselines = self
            .baselines
            .iter()
            .map(|value| parse_duration(value).ok_or(BalancerConfigError::Duration("baselines")))
            .collect::<Result<_, _>>()?;
        Ok(LeastLoad {
            expected: self.expected,
            max_rtt,
            tolerance: self
                .tolerance
                .as_ref()
                .and_then(Number::as_f64)
                .unwrap_or_default(),
            baselines,
            costs: self
                .costs
                .iter()
                .map(|cost| Cost {
                    pattern: cost.pattern.clone(),
                    regexp: cost.regexp,
                    value: cost
                        .value
                        .as_ref()
                        .and_then(Number::as_f64)
                        .unwrap_or_default(),
                })
                .collect(),
        })
    }
}

pub use ordonnanz_route::balancer::parse_duration;

/// Adjust how least-load ranks outbounds whose tags match a pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OutboundCost {
    /// Tag substring or regular expression to match.
    #[serde(rename = "match")]
    pub pattern: String,
    /// Interpret the match as a regular expression when enabled.
    #[serde(default)]
    pub regexp: bool,
    /// Cost weight. Higher values penalize the outbound. Zero derives the weight from the match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Number>,
}

/// Active probe settings for measuring outbound health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservatoryConfig {
    /// Periodic health checks for the selected outbounds.
    Background {
        /// Case-sensitive tag prefixes of the outbounds to probe.
        #[serde(alias = "subjectSelector")]
        subject_selector: Vec<String>,
        /// Probe destination URL.
        #[serde(default, alias = "probeUrl", skip_serializing_if = "Option::is_none")]
        probe_url: Option<String>,
        /// Pause between probe rounds, for example "10s".
        #[serde(
            default,
            alias = "probeInterval",
            skip_serializing_if = "Option::is_none"
        )]
        probe_interval: Option<String>,
        /// Allow observations of multiple outbounds to run concurrently.
        #[serde(default, alias = "enableConcurrency")]
        enable_concurrency: bool,
    },
    /// A bounded rolling sample of latency and failure rate per outbound.
    Burst {
        /// Case-sensitive tag prefixes of the outbounds to probe.
        #[serde(alias = "subjectSelector")]
        subject_selector: Vec<String>,
        /// Probe destination and sampling limits.
        #[serde(default, alias = "pingConfig")]
        probe: BurstProbe,
    },
}

impl ObservatoryConfig {
    /// Tag prefixes of outbounds observed by this probe configuration.
    pub fn subject_selector(&self) -> &[String] {
        match self {
            Self::Background {
                subject_selector, ..
            }
            | Self::Burst {
                subject_selector, ..
            } => subject_selector,
        }
    }
}

/// Destination and sampling settings for burst observation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BurstProbe {
    /// URL reached through each outbound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// Optional URL for diagnosing loss of local connectivity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connectivity: Option<String>,
    /// Average spacing between samples from an outbound, for example "1m".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    /// Number of recent results to retain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling: Option<usize>,
    /// Maximum time allowed per probe, for example "5s".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    /// HTTP method used for each probe.
    #[serde(default, alias = "httpMethod", skip_serializing_if = "Option::is_none")]
    pub http_method: Option<String>,
}
