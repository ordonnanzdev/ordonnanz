//! Server routing policy persistence (`serve` routing, API-validated).
//!
//! The policy is stored as one validated JSON document with a monotonically increasing
//! generation. Every save compiles the document into an [`ordonnanz_route::ServerRouter`]
//! before touching the database; an invalid egress, rule, balancer or CIDR fails and leaves
//! both the row and its generation unchanged, so callers can swap the compiled router in
//! atomically after a successful save.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::time::Duration;

use ordonnanz_route::balancer::{Cost, LeastLoad, parse_duration};
use ordonnanz_route::server::ServerObservatory;

use ordonnanz_route::{
    Balancer, BalancerStrategy, Egress, EgressEntry, Network, ServerAction, ServerPolicy,
    ServerRouteError, ServerRouter, ServerRule,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Number;
use utoipa::ToSchema;

/// Transport a routing rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum RoutingNetwork {
    /// TCP streams.
    Tcp,
    /// UDP datagrams.
    Udp,
}

impl From<RoutingNetwork> for Network {
    fn from(network: RoutingNetwork) -> Self {
        match network {
            RoutingNetwork::Tcp => Self::Tcp,
            RoutingNetwork::Udp => Self::Udp,
        }
    }
}

/// What a matching server routing rule does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoutingAction {
    /// Send the flow to a named outbound tag such as `direct`.
    Route {
        /// Outbound tag.
        outbound: String,
    },
    /// Exit through a named egress.
    Egress {
        /// Egress tag.
        egress: String,
    },
    /// Let a balancer select a member.
    Balancer {
        /// Balancer tag.
        tag: String,
    },
    /// Close the connection without dialing.
    Reject,
}

impl From<RoutingAction> for ServerAction {
    fn from(action: RoutingAction) -> Self {
        match action {
            RoutingAction::Route { outbound } => Self::Route { outbound },
            RoutingAction::Egress { egress } => Self::Egress { egress },
            RoutingAction::Balancer { tag } => Self::Balancer { tag },
            RoutingAction::Reject => Self::Reject,
        }
    }
}

/// One server routing rule; empty conditions match everything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoutingRule {
    /// Client emails the rule applies to; empty means any user.
    #[serde(default)]
    pub users: Vec<String>,
    /// Inbound tags the rule applies to; empty means any inbound.
    #[serde(default)]
    pub inbounds: Vec<String>,
    /// Exact hostnames.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Hostname suffixes matched on label boundaries.
    #[serde(default)]
    pub domain_suffixes: Vec<String>,
    /// Destination CIDRs.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Transport, when the rule is limited to one.
    #[serde(default)]
    pub network: Option<RoutingNetwork>,
    /// Action on a match.
    pub action: RoutingAction,
}

impl From<RoutingRule> for ServerRule {
    fn from(rule: RoutingRule) -> Self {
        Self {
            users: rule.users,
            inbounds: rule.inbounds,
            domains: rule.domains,
            domain_suffixes: rule.domain_suffixes,
            cidrs: rule.cidrs,
            network: rule.network.map(Into::into),
            action: rule.action.into(),
        }
    }
}

/// A named egress entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoutingEgress {
    /// Egress tag referenced by rules.
    pub tag: String,
    /// Source address to bind outgoing connections to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Interface name bound by the server dialer where the OS supports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Firewall mark applied on Linux (SO_MARK); unsupported elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<u32>,
}

/// Server outbound transport kind; only direct is implemented.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoutingOutboundKind {
    /// Direct TCP dial with optional fixed egress options.
    #[default]
    Direct,
}

/// A named server outbound tag usable by route rules and balancer members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoutingOutbound {
    /// Unique outbound tag; direct is reserved for the built-in dialer.
    pub tag: String,
    /// Outbound transport kind.
    #[serde(default)]
    pub kind: RoutingOutboundKind,
    /// Fixed source address to bind before dialing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Fixed interface name to bind before dialing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Fixed Linux firewall mark to apply before dialing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<u32>,
}

impl RoutingOutbound {
    /// Validate and lower this named outbound to its direct egress settings.
    ///
    /// # Errors
    ///
    /// Returns ServerPolicyError::Invalid for an empty/control-character tag or
    /// interface, an unparsable/local source address or an unsupported kind.
    pub fn to_egress(&self) -> Result<Egress, ServerPolicyError> {
        if self.tag.trim().is_empty() || self.tag.chars().any(char::is_control) {
            return Err(ServerPolicyError::Invalid(
                "outbound tag must be non-empty and contain no control characters".to_string(),
            ));
        }
        let source = match &self.source {
            Some(text) => Some(text.parse::<IpAddr>().map_err(|_| {
                ServerPolicyError::Invalid(format!(
                    "outbound '{}' has invalid source address '{}'",
                    self.tag, text
                ))
            })?),
            None => None,
        };
        let interface = match &self.interface {
            Some(raw) => {
                let name = raw.trim();
                if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
                    return Err(ServerPolicyError::Invalid(format!(
                        "outbound '{}' has an invalid interface name",
                        self.tag
                    )));
                }
                Some(name.to_string())
            }
            None => None,
        };
        let egress = Egress {
            source,
            interface,
            mark: self.mark,
        };
        if egress.source.is_some() || egress.interface.is_some() || egress.mark.is_some() {
            egress.validate(&self.tag)?;
        }
        Ok(egress)
    }
}

/// How a balancer selects among healthy members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoutingStrategy {
    /// Rotate through healthy members.
    #[serde(alias = "roundRobin")]
    RoundRobin,
    /// Always pick the first healthy member.
    Failover,
    /// Choose a healthy member at random.
    Random,
    /// Choose the member with the lowest recent observed RTT.
    #[serde(alias = "leastPing")]
    LeastPing,
    /// Rank members by the stability of recent probe results.
    #[serde(alias = "leastLoad")]
    LeastLoad,
}

/// A named balancer group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoutingBalancer {
    /// Stable tag rules reference.
    pub tag: String,
    /// Selection strategy.
    pub strategy: RoutingStrategy,
    /// Exact member outbound tags in preference order. Use this or selector.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    /// Case-sensitive outbound prefixes, resolved in declaration order. Use this or members.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selector: Vec<String>,
    /// Optional thresholds and costs for the least-load strategy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<RoutingLeastLoad>,
    /// Outbound used when no member is eligible.
    #[serde(
        default,
        alias = "fallbackTag",
        skip_serializing_if = "Option::is_none"
    )]
    pub fallback: Option<String>,
}

/// Optional limits for deciding which observed outbounds are stable enough.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoutingLeastLoad {
    /// Preferred size of the selection pool.
    #[serde(default)]
    pub expected: usize,
    /// Latest RTT limit, such as "1s". Zero disables the limit.
    #[serde(default, alias = "maxRTT", skip_serializing_if = "Option::is_none")]
    pub max_rtt: Option<String>,
    /// Maximum fraction of failed probes. Zero disables the limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<f64>)]
    pub tolerance: Option<Number>,
    /// Exclusive thresholds for RTT deviation, such as ["50ms", "150ms"].
    #[serde(default)]
    pub baselines: Vec<String>,
    /// Outbound ranking adjustments in first-match order.
    #[serde(default)]
    pub costs: Vec<RoutingOutboundCost>,
}

/// Adjust how least-load ranks outbounds whose tags match a pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoutingOutboundCost {
    /// Tag substring or regular expression to match.
    #[serde(rename = "match")]
    pub pattern: String,
    /// Interpret the match as a regular expression when enabled.
    #[serde(default)]
    pub regexp: bool,
    /// Higher values penalize the outbound. Zero derives the weight from the match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<f64>)]
    pub value: Option<Number>,
}

impl RoutingBalancer {
    fn lower(&self, outbounds: &[String]) -> Result<Balancer, ServerPolicyError> {
        let invalid = |field: &str| {
            ServerPolicyError::Invalid(format!("balancer '{}' has invalid {}", self.tag, field))
        };
        let members = match (self.members.is_empty(), self.selector.is_empty()) {
            (false, true) => self.members.clone(),
            (true, false) if self.selector.iter().all(|prefix| !prefix.trim().is_empty()) => {
                outbounds
                    .iter()
                    .filter(|tag| self.selector.iter().any(|prefix| tag.starts_with(prefix)))
                    .cloned()
                    .collect()
            }
            _ => return Err(invalid("membership, provide either members or selector")),
        };
        for outbound in members.iter().chain(self.fallback.iter()) {
            if !outbounds.contains(outbound) {
                return Err(ServerPolicyError::Invalid(format!(
                    "balancer '{}' references unknown outbound '{}'",
                    self.tag, outbound
                )));
            }
        }
        let strategy = match self.strategy {
            RoutingStrategy::RoundRobin => BalancerStrategy::RoundRobin,
            RoutingStrategy::Failover => BalancerStrategy::Failover,
            RoutingStrategy::Random => BalancerStrategy::Random,
            RoutingStrategy::LeastPing => BalancerStrategy::LeastPing,
            RoutingStrategy::LeastLoad => {
                let settings = self.settings.clone().unwrap_or_default();
                let max_rtt = match settings.max_rtt.as_deref() {
                    None | Some("") => Duration::ZERO,
                    Some(text) => parse_duration(text).ok_or_else(|| invalid("max_rtt"))?,
                };
                let baselines = settings
                    .baselines
                    .iter()
                    .map(|text| parse_duration(text).ok_or_else(|| invalid("baselines")))
                    .collect::<Result<_, _>>()?;
                BalancerStrategy::LeastLoad(LeastLoad {
                    expected: settings.expected,
                    max_rtt,
                    tolerance: settings
                        .tolerance
                        .and_then(|number| number.as_f64())
                        .unwrap_or_default(),
                    baselines,
                    costs: settings
                        .costs
                        .into_iter()
                        .map(|cost| Cost {
                            pattern: cost.pattern,
                            regexp: cost.regexp,
                            value: cost
                                .value
                                .and_then(|number| number.as_f64())
                                .unwrap_or_default(),
                        })
                        .collect(),
                })
            }
        };
        if self.settings.is_some() && self.strategy != RoutingStrategy::LeastLoad {
            return Err(invalid("settings, which require least_load"));
        }
        Ok(Balancer {
            tag: self.tag.clone(),
            strategy,
            members,
            fallback: self.fallback.clone(),
        })
    }
}

/// Active outbound probes configured in a server routing policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum RoutingObservatory {
    /// Keep the latest attempt for each outbound.
    Background {
        /// Case-sensitive prefixes of outbound tags to probe.
        #[serde(alias = "subjectSelector")]
        subject_selector: Vec<String>,
        /// HTTP or HTTPS destination reached through each outbound.
        #[serde(alias = "probeUrl")]
        probe_url: String,
        /// Pause between rounds, such as "10s".
        #[serde(
            default,
            alias = "probeInterval",
            skip_serializing_if = "Option::is_none"
        )]
        probe_interval: Option<String>,
        /// Allow up to eight concurrent attempts.
        #[serde(default, alias = "enableConcurrency")]
        enable_concurrency: bool,
    },
    /// Keep a bounded window of attempts for each outbound.
    Burst {
        /// Case-sensitive prefixes of outbound tags to probe.
        #[serde(alias = "subjectSelector")]
        subject_selector: Vec<String>,
        /// Destination and sampling settings.
        #[serde(alias = "pingConfig")]
        probe: RoutingBurstProbe,
    },
}

/// Destination and sampling settings for the burst observatory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoutingBurstProbe {
    /// HTTP or HTTPS destination reached through each outbound.
    pub destination: String,
    /// Pause between rounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    /// Maximum attempts retained per outbound, between 1 and 1024.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling: Option<usize>,
    /// Deadline per attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    /// HTTP method, GET or HEAD.
    #[serde(default, alias = "httpMethod", skip_serializing_if = "Option::is_none")]
    pub http_method: Option<String>,
}

impl RoutingObservatory {
    fn lower(
        &self,
        outbounds: &BTreeMap<String, Egress>,
    ) -> Result<ServerObservatory, ServerPolicyError> {
        let invalid =
            |field: &str| ServerPolicyError::Invalid(format!("observatory has invalid {field}"));
        let (prefixes, destination, interval, timeout, concurrency, window, method) = match self {
            Self::Background {
                subject_selector,
                probe_url,
                probe_interval,
                enable_concurrency,
            } => (
                subject_selector,
                probe_url,
                probe_interval.as_deref(),
                None,
                if *enable_concurrency { 8 } else { 1 },
                1,
                "GET",
            ),
            Self::Burst {
                subject_selector,
                probe,
            } => (
                subject_selector,
                &probe.destination,
                probe.interval.as_deref(),
                probe.timeout.as_deref(),
                8,
                probe.sampling.unwrap_or(10),
                probe.http_method.as_deref().unwrap_or("HEAD"),
            ),
        };
        let subjects: Vec<_> = outbounds
            .keys()
            .filter(|tag| prefixes.iter().any(|prefix| tag.starts_with(prefix)))
            .cloned()
            .collect();
        if subjects.is_empty() || prefixes.iter().any(|prefix| prefix.trim().is_empty()) {
            return Err(invalid("subject_selector"));
        }
        let uri = destination
            .parse::<axum::http::Uri>()
            .map_err(|_| invalid("probe URL"))?;
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(invalid("probe URL scheme")),
        };
        let authority = uri.authority().ok_or_else(|| invalid("probe URL host"))?;
        if authority.as_str().contains('@') || destination.contains('#') {
            return Err(invalid(
                "probe URL, which cannot contain credentials or a fragment",
            ));
        }
        let suffix = &authority.as_str()[authority.host().len()..];
        let port = if suffix.is_empty() {
            if https { 443 } else { 80 }
        } else {
            uri.port_u16().ok_or_else(|| invalid("probe port"))?
        };
        if port == 0 || !matches!(method, "GET" | "HEAD") {
            return Err(invalid("probe port or HTTP method"));
        }
        let limit = |text, field, default, min, max| -> Result<Duration, ServerPolicyError> {
            let duration = match text {
                Some(text) => parse_duration(text).ok_or_else(|| invalid(field))?,
                None => Duration::from_secs(default),
            };
            (min..=max)
                .contains(&duration)
                .then_some(duration)
                .ok_or_else(|| invalid(field))
        };
        let interval = limit(
            interval,
            "probe interval",
            10,
            Duration::from_millis(100),
            Duration::from_secs(86_400),
        )?;
        let timeout = limit(
            timeout,
            "probe timeout",
            5,
            Duration::from_millis(1),
            Duration::from_secs(60),
        )?;
        let window = NonZeroUsize::new(window)
            .filter(|window| window.get() <= 1024)
            .ok_or_else(|| invalid("sampling window"))?;
        Ok(ServerObservatory {
            subjects,
            host: authority.host().trim_matches(['[', ']']).to_string(),
            port,
            authority: authority.to_string(),
            path_and_query: match uri.query() {
                Some(query) => format!("{}?{query}", uri.path()),
                None => uri.path().to_string(),
            },
            https,
            method: method.to_string(),
            interval,
            timeout,
            concurrency: NonZeroUsize::new(concurrency).unwrap_or(NonZeroUsize::MIN),
            window,
            retain_samples: matches!(self, Self::Burst { .. }),
        })
    }
}

/// The server routing policy document accepted and returned by the control API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoutingPolicy {
    /// Rules in evaluation order.
    #[serde(default)]
    pub rules: Vec<RoutingRule>,
    /// Action when no rule matches; defaults to `route` with outbound `direct`.
    #[serde(default)]
    pub final_action: RoutingAction,
    /// Named egresses referenced by rules.
    #[serde(default)]
    pub egresses: Vec<RoutingEgress>,
    /// Named balancers referenced by rules.
    #[serde(default)]
    pub balancers: Vec<RoutingBalancer>,
    /// Named server outbounds; direct is always built in and cannot be redefined.
    #[serde(default)]
    pub outbounds: Vec<RoutingOutbound>,
    /// Optional per-outbound active probing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observatory: Option<RoutingObservatory>,
}

impl Default for RoutingAction {
    fn default() -> Self {
        Self::Route {
            outbound: "direct".to_string(),
        }
    }
}

/// Why a routing policy load, validation or save failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServerPolicyError {
    /// The policy does not compile.
    #[error("invalid routing policy: {0}")]
    Invalid(String),
    /// The stored document could not be decoded.
    #[error("cannot decode routing policy: {0}")]
    Decode(String),
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(String),
}

impl From<rusqlite::Error> for ServerPolicyError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error.to_string())
    }
}

impl From<ServerRouteError> for ServerPolicyError {
    fn from(error: ServerRouteError) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl RoutingPolicy {
    /// Validate and lower the document into the route crate's policy shape.
    ///
    /// # Errors
    ///
    /// Returns [`ServerPolicyError::Invalid`] for an unparsable egress source address.
    pub fn to_route_policy(&self) -> Result<ServerPolicy, ServerPolicyError> {
        let outbounds = self.validate_outbound_references()?;
        let mut egresses = Vec::with_capacity(self.egresses.len());
        for entry in &self.egresses {
            let source = match &entry.source {
                Some(text) => Some(text.parse::<IpAddr>().map_err(|_| {
                    ServerPolicyError::Invalid(format!(
                        "egress `{}` has invalid source address `{text}`",
                        entry.tag
                    ))
                })?),
                None => None,
            };
            let interface = match &entry.interface {
                Some(raw) => {
                    let name = raw.trim();
                    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
                        return Err(ServerPolicyError::Invalid(format!(
                            "egress '{}' has an invalid interface name",
                            entry.tag
                        )));
                    }
                    Some(name.to_string())
                }
                None => None,
            };
            egresses.push(EgressEntry {
                tag: entry.tag.clone(),
                egress: Egress {
                    source,
                    interface,
                    mark: entry.mark,
                },
            });
        }
        Ok(ServerPolicy {
            rules: self.rules.iter().cloned().map(ServerRule::from).collect(),
            final_action: self.final_action.clone().into(),
            egresses,
            balancers: self
                .balancers
                .iter()
                .map(|balancer| balancer.lower(&outbounds))
                .collect::<Result<_, _>>()?,
        })
    }

    fn validate_outbound_references(&self) -> Result<Vec<String>, ServerPolicyError> {
        let mut known = BTreeSet::new();
        known.insert("direct".to_string());
        for outbound in &self.outbounds {
            let tag = outbound.tag.as_str();
            if tag.trim().is_empty() || tag.trim() != tag || tag.chars().any(char::is_control) {
                return Err(ServerPolicyError::Invalid(format!(
                    "outbound tag '{}' is invalid",
                    tag
                )));
            }
            if !known.insert(tag.to_string()) {
                let message = if tag == "direct" {
                    "outbound tag 'direct' is reserved for the built-in direct dialer".to_string()
                } else {
                    format!("duplicate outbound tag '{}'", tag)
                };
                return Err(ServerPolicyError::Invalid(message));
            }
            outbound.to_egress()?;
        }
        check_outbound_action(&self.final_action, &known, "final action")?;
        for (index, rule) in self.rules.iter().enumerate() {
            check_outbound_action(&rule.action, &known, &format!("rule {index}"))?;
        }
        Ok(std::iter::once("direct".to_string())
            .chain(self.outbounds.iter().map(|outbound| outbound.tag.clone()))
            .collect())
    }
}

fn check_outbound_action(
    action: &RoutingAction,
    known: &BTreeSet<String>,
    context: &str,
) -> Result<(), ServerPolicyError> {
    match action {
        RoutingAction::Route { outbound } if !known.contains(outbound) => {
            Err(ServerPolicyError::Invalid(format!(
                "{} references unknown outbound '{}'",
                context, outbound
            )))
        }
        _ => Ok(()),
    }
}

/// Compile a policy document into a router labelled with `generation`.
///
/// # Errors
///
/// Returns [`ServerPolicyError`] when the document does not compile.
pub fn compile(policy: &RoutingPolicy, generation: u64) -> Result<ServerRouter, ServerPolicyError> {
    let route_policy = policy.to_route_policy()?;
    let named = std::iter::once(Ok(("direct".to_string(), Egress::default())))
        .chain(policy.outbounds.iter().map(|outbound| {
            outbound
                .to_egress()
                .map(|egress| (outbound.tag.clone(), egress))
        }))
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let observatory = policy
        .observatory
        .as_ref()
        .map(|settings| settings.lower(&named))
        .transpose()?;
    for group in &route_policy.balancers {
        if matches!(
            group.strategy,
            BalancerStrategy::LeastPing | BalancerStrategy::LeastLoad(_)
        ) && !observatory.as_ref().is_some_and(|settings| {
            group
                .members
                .iter()
                .any(|tag| settings.subjects.contains(tag))
        }) {
            return Err(ServerPolicyError::Invalid(format!(
                "balancer '{}' requires an observatory that monitors a member",
                group.tag,
            )));
        }
    }
    let router = ServerRouter::compile_policy(&route_policy)?
        .with_named_outbounds(named)
        .with_generation(generation);
    Ok(match observatory {
        Some(settings) => router.with_observatory(settings),
        None => router,
    })
}

/// A stored routing policy row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRoutingPolicy {
    /// Active generation.
    pub generation: u64,
    /// Last save time, Unix seconds.
    pub updated_at: i64,
    /// Stored document.
    pub policy: RoutingPolicy,
}

/// A policy that compiled and was committed, ready to swap into a hot router.
#[derive(Debug)]
pub struct SavedRoutingPolicy {
    /// New active generation.
    pub generation: u64,
    /// Save time, Unix seconds.
    pub updated_at: i64,
    /// Compiled router at the new generation.
    pub router: ServerRouter,
}

/// Load the stored server routing policy, if any.
///
/// # Errors
///
/// Returns [`ServerPolicyError`] for SQLite errors or a corrupt stored document.
pub fn load(connection: &Connection) -> Result<Option<StoredRoutingPolicy>, ServerPolicyError> {
    let row = connection
        .query_row(
            "SELECT document, generation, updated_at FROM server_policy WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((document, generation, updated_at)) = row else {
        return Ok(None);
    };
    let generation = u64::try_from(generation)
        .map_err(|_| ServerPolicyError::Decode("negative generation".to_string()))?;
    let policy: RoutingPolicy = serde_json::from_str(&document)
        .map_err(|error| ServerPolicyError::Decode(error.to_string()))?;
    Ok(Some(StoredRoutingPolicy {
        generation,
        updated_at,
        policy,
    }))
}

/// Validate, compile and atomically store a policy, bumping the generation.
///
/// Compilation happens before the write transaction; an invalid document leaves the stored
/// row, generation and any live router untouched.
///
/// # Errors
///
/// Returns [`ServerPolicyError::Invalid`] when the document does not compile, or a SQLite
/// error when the write fails (the transaction rolls back).
pub fn save(
    connection: &Connection,
    policy: &RoutingPolicy,
    updated_at: i64,
) -> Result<SavedRoutingPolicy, ServerPolicyError> {
    let compiled = compile(policy, 0)?;
    let document = serde_json::to_string(policy)
        .map_err(|error| ServerPolicyError::Decode(error.to_string()))?;
    let transaction = connection.unchecked_transaction()?;
    let previous: Option<i64> = transaction
        .query_row(
            "SELECT generation FROM server_policy WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let generation = previous
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| ServerPolicyError::Invalid("generation overflow".to_string()))?;
    transaction.execute(
        "INSERT INTO server_policy (id, document, generation, updated_at)
         VALUES (1, ?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET
             document = excluded.document,
             generation = excluded.generation,
             updated_at = excluded.updated_at",
        params![document, generation, updated_at],
    )?;
    transaction.commit()?;
    Ok(SavedRoutingPolicy {
        generation: u64::try_from(generation).unwrap_or(1),
        updated_at,
        router: compiled.with_generation(u64::try_from(generation).unwrap_or(1)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    fn reject_alice() -> RoutingPolicy {
        RoutingPolicy {
            rules: vec![RoutingRule {
                users: vec!["alice@example".to_string()],
                inbounds: Vec::new(),
                domains: Vec::new(),
                domain_suffixes: Vec::new(),
                cidrs: Vec::new(),
                network: None,
                action: RoutingAction::Reject,
            }],
            final_action: RoutingAction::Route {
                outbound: "direct".to_string(),
            },
            egresses: Vec::new(),
            balancers: Vec::new(),
            outbounds: Vec::new(),
            observatory: None,
        }
    }

    #[test]
    fn save_bumps_generation_and_load_returns_the_same_policy() {
        let database = Database::open_in_memory().expect("migrates");
        assert!(load(database.connection()).expect("load").is_none());
        let first = save(database.connection(), &reject_alice(), 10).expect("saves");
        assert_eq!(first.generation, 1);
        assert_eq!(first.router.generation(), 1);
        let stored = load(database.connection()).expect("loads").expect("row");
        assert_eq!(stored.generation, 1);
        assert_eq!(stored.updated_at, 10);
        assert_eq!(stored.policy, reject_alice());
        let second = save(database.connection(), &RoutingPolicy::default(), 20).expect("saves");
        assert_eq!(second.generation, 2);
        assert_eq!(
            load(database.connection())
                .expect("loads")
                .expect("row")
                .generation,
            2
        );
    }

    #[test]
    fn invalid_policy_fails_compile_and_rolls_back_generation() {
        let database = Database::open_in_memory().expect("migrates");
        save(database.connection(), &reject_alice(), 10).expect("saves");
        let mut invalid = reject_alice();
        invalid.rules[0].action = RoutingAction::Egress {
            egress: "missing".to_string(),
        };
        let error = save(database.connection(), &invalid, 20).expect_err("must fail");
        assert!(matches!(error, ServerPolicyError::Invalid(_)), "{error:?}");
        let stored = load(database.connection()).expect("loads").expect("row");
        assert_eq!(stored.generation, 1);
        assert_eq!(stored.updated_at, 10);
        assert_eq!(stored.policy, reject_alice());

        let mut bad_source = reject_alice();
        bad_source.egresses.push(RoutingEgress {
            tag: "egress".to_string(),
            source: Some("not-an-ip".to_string()),
            interface: None,
            mark: None,
        });
        assert!(matches!(
            save(database.connection(), &bad_source, 20),
            Err(ServerPolicyError::Invalid(_))
        ));
        assert_eq!(
            load(database.connection())
                .expect("loads")
                .expect("row")
                .generation,
            1
        );
    }

    #[test]
    fn policy_validation_keeps_route_error_messages_actionable() {
        let database = Database::open_in_memory().expect("migrates");
        let invalid = RoutingPolicy {
            rules: vec![RoutingRule {
                users: Vec::new(),
                inbounds: Vec::new(),
                domains: Vec::new(),
                domain_suffixes: Vec::new(),
                cidrs: vec!["not-a-cidr".to_string()],
                network: None,
                action: RoutingAction::Route {
                    outbound: "direct".to_string(),
                },
            }],
            final_action: RoutingAction::Reject,
            egresses: Vec::new(),
            balancers: Vec::new(),
            outbounds: Vec::new(),
            observatory: None,
        };
        let error = save(database.connection(), &invalid, 1).expect_err("invalid CIDR");
        assert!(error.to_string().contains("not-a-cidr"), "{error}");
    }

    #[test]
    fn named_outbounds_validate_tags_references_and_egress() {
        let database = Database::open_in_memory().expect("migrates");
        let mut policy = reject_alice();
        policy.outbounds = vec![RoutingOutbound {
            tag: "via-if".to_string(),
            kind: RoutingOutboundKind::Direct,
            source: None,
            interface: Some("eth0".to_string()),
            mark: Some(7),
        }];
        policy.rules.push(RoutingRule {
            users: Vec::new(),
            inbounds: Vec::new(),
            domains: Vec::new(),
            domain_suffixes: Vec::new(),
            cidrs: Vec::new(),
            network: None,
            action: RoutingAction::Route {
                outbound: "via-if".to_string(),
            },
        });
        policy.balancers.push(RoutingBalancer {
            tag: "group".to_string(),
            strategy: RoutingStrategy::Failover,
            selector: Vec::new(),
            settings: None,
            members: vec!["via-if".to_string(), "direct".to_string()],
            fallback: Some("direct".to_string()),
        });
        let saved = save(database.connection(), &policy, 10).expect("named outbound saves");
        assert_eq!(saved.generation, 1);
        assert_eq!(
            load(database.connection())
                .expect("load")
                .expect("row")
                .policy
                .outbounds
                .len(),
            1
        );

        let mut reserved = policy.clone();
        reserved.outbounds[0].tag = "direct".to_string();
        let error = save(database.connection(), &reserved, 20).expect_err("reserved");
        assert!(error.to_string().contains("reserved"), "{error}");

        let mut duplicate = policy.clone();
        duplicate.outbounds.push(RoutingOutbound {
            tag: "via-if".to_string(),
            kind: RoutingOutboundKind::Direct,
            source: None,
            interface: None,
            mark: None,
        });
        assert!(save(database.connection(), &duplicate, 20).is_err());

        let mut unknown = policy.clone();
        unknown.rules.push(RoutingRule {
            users: Vec::new(),
            inbounds: Vec::new(),
            domains: Vec::new(),
            domain_suffixes: Vec::new(),
            cidrs: Vec::new(),
            network: None,
            action: RoutingAction::Route {
                outbound: "missing".to_string(),
            },
        });
        let error = save(database.connection(), &unknown, 20).expect_err("unknown route");
        assert!(error.to_string().contains("unknown outbound"), "{error}");

        let mut bad_balancer = policy.clone();
        bad_balancer.balancers[0]
            .members
            .push("missing".to_string());
        let error = save(database.connection(), &bad_balancer, 20).expect_err("bad member");
        assert!(error.to_string().contains("unknown outbound"), "{error}");

        let mut local_source = policy;
        local_source.outbounds[0].source = Some("127.0.0.1".to_string());
        let error = save(database.connection(), &local_source, 20).expect_err("local source");
        assert!(error.to_string().contains("local"), "{error}");

        let mut bad_interface = reject_alice();
        bad_interface.outbounds.push(RoutingOutbound {
            tag: "bad-if".to_string(),
            kind: RoutingOutboundKind::Direct,
            source: None,
            interface: Some("bad\nif".to_string()),
            mark: None,
        });
        assert!(save(database.connection(), &bad_interface, 20).is_err());
    }

    #[test]
    fn selector_and_settings_round_trip_without_rewriting_legacy_members() {
        let database = Database::open_in_memory().expect("db");
        let policy: RoutingPolicy = serde_json::from_value(serde_json::json!({
            "outbounds": [
                {"tag": "exit-z", "kind": "direct"},
                {"tag": "exit-a", "kind": "direct"}
            ],
            "observatory": {"mode": "burst", "subject_selector": ["exit-"],
                "probe": {"destination": "https://probe.example/health"}},
            "balancers": [
                {"tag": "legacy", "strategy": "failover", "members": ["direct"]},
                {"tag": "rotate", "strategy": "round_robin", "selector": ["exit-"]},
                {"tag": "latency", "strategy": "least_ping", "selector": ["exit-"],
                    "fallback": "direct"},
                {"tag": "stable", "strategy": "least_load", "selector": ["exit-"],
                    "settings": {"expected": 2, "max_rtt": "1s", "tolerance": 0.2,
                        "baselines": ["50ms"], "costs": [{"match": "^exit-a$", "regexp": true, "value": 2}]}}
            ]
        })).expect("policy");
        let saved = save(database.connection(), &policy, 1).expect("save");
        assert_eq!(
            saved.router.select("legacy").expect("legacy").member,
            "direct"
        );
        assert_eq!(
            saved.router.select("rotate").expect("first").member,
            "exit-z"
        );
        assert_eq!(
            saved.router.select("rotate").expect("second").member,
            "exit-a"
        );
        assert!(saved.router.select("latency").expect("fallback").fallback);
        assert!(saved.router.select("stable").is_err());
        assert_eq!(
            load(database.connection())
                .expect("load")
                .expect("row")
                .policy,
            policy
        );

        let mut invalid = policy.clone();
        invalid.balancers[1].members.push("direct".into());
        assert!(save(database.connection(), &invalid, 2).is_err());
        let mut invalid = policy.clone();
        invalid.balancers[1].selector = vec!["missing".into()];
        assert!(save(database.connection(), &invalid, 2).is_err());
        let mut invalid = policy.clone();
        invalid.balancers[3]
            .settings
            .as_mut()
            .expect("settings")
            .baselines = vec!["0".into()];
        assert!(save(database.connection(), &invalid, 2).is_err());
        assert_eq!(
            load(database.connection())
                .expect("load")
                .expect("row")
                .generation,
            1
        );
    }
}
