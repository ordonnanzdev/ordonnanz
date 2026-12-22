//! Server-side routing: the same first-match rules with a server action set.
//!
//! The server has no `direct`; an exit is an [`Egress`] (source address, interface or mark),
//! a named outbound, a balancer or a reject. Validation rejects an empty egress and an egress
//! whose source is a local address, because binding an outgoing connection to loopback cannot
//! leave the host. Balancers select from generation-local observations with optional fallbacks.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::Network;
use crate::balancer::{self, LeastLoad, Membership, Observation, Outcome, Snapshot, Strategy};

/// How a server exits a connection when a rule selects an egress.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Egress {
    /// Source address to bind the outgoing connection to.
    pub source: Option<IpAddr>,
    /// Interface name; recorded in the policy and not yet applied by the dialer.
    pub interface: Option<String>,
    /// Firewall mark; recorded in the policy and not yet applied by the dialer.
    pub mark: Option<u32>,
}

impl Egress {
    /// An egress that binds outgoing connections to `source`.
    pub fn from_source(source: IpAddr) -> Self {
        Self {
            source: Some(source),
            ..Self::default()
        }
    }

    /// Check that the egress names at least one exit and that its source is not local.
    ///
    /// # Errors
    ///
    /// Returns [`ServerRouteError::EmptyEgress`] or [`ServerRouteError::LocalEgressSource`].
    pub fn validate(&self, name: &str) -> Result<(), ServerRouteError> {
        if self.source.is_none() && self.interface.is_none() && self.mark.is_none() {
            return Err(ServerRouteError::EmptyEgress {
                name: name.to_string(),
            });
        }
        if let Some(source) = self.source {
            let canonical = source.to_canonical();
            let local = canonical.is_loopback()
                || canonical.is_unspecified()
                || canonical.is_multicast()
                || matches!(canonical, IpAddr::V4(Ipv4Addr::BROADCAST))
                || matches!(canonical, IpAddr::V6(address) if address == Ipv6Addr::LOCALHOST);
            if local {
                return Err(ServerRouteError::LocalEgressSource {
                    name: name.to_string(),
                    address: source,
                });
            }
        }
        Ok(())
    }
}

/// What a matching server rule does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerAction {
    /// Send the flow to a named outbound tag.
    Route {
        /// Outbound tag.
        outbound: String,
    },
    /// Exit through a named egress (per-user egress).
    Egress {
        /// Egress tag.
        egress: String,
    },
    /// Let a balancer pick a member.
    Balancer {
        /// Balancer tag.
        tag: String,
    },
    /// End the connection without dialing anything.
    Reject,
}

/// One server routing rule. Empty condition lists match anything; every listed condition
/// group must match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRule {
    /// Client emails this rule applies to; empty means any user.
    #[serde(default)]
    pub users: Vec<String>,
    /// Inbound tags this rule applies to; empty means any inbound.
    #[serde(default)]
    pub inbounds: Vec<String>,
    /// Exact hostnames.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Hostname suffixes on label boundaries.
    #[serde(default)]
    pub domain_suffixes: Vec<String>,
    /// Destination CIDRs.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Transport, when the rule is limited to one.
    #[serde(default)]
    pub network: Option<Network>,
    /// Action on a match.
    pub action: ServerAction,
}

impl ServerRule {
    /// A rule with only an action.
    pub fn new(action: ServerAction) -> Self {
        Self {
            users: Vec::new(),
            inbounds: Vec::new(),
            domains: Vec::new(),
            domain_suffixes: Vec::new(),
            cidrs: Vec::new(),
            network: None,
            action,
        }
    }

    /// Restrict the rule to the given client emails.
    #[must_use]
    pub fn for_users(mut self, users: &[&str]) -> Self {
        self.users = users.iter().map(|user| user.to_string()).collect();
        self
    }

    /// Restrict the rule to the given inbound tags.
    #[must_use]
    pub fn from_inbounds(mut self, inbounds: &[&str]) -> Self {
        self.inbounds = inbounds.iter().map(|inbound| inbound.to_string()).collect();
        self
    }

    /// Add exact domains.
    #[must_use]
    pub fn with_domains(mut self, domains: &[&str]) -> Self {
        self.domains = domains.iter().map(|domain| domain.to_string()).collect();
        self
    }

    /// Add suffixes.
    #[must_use]
    pub fn with_suffixes(mut self, suffixes: &[&str]) -> Self {
        self.domain_suffixes = suffixes.iter().map(|suffix| suffix.to_string()).collect();
        self
    }

    /// Add CIDRs.
    #[must_use]
    pub fn with_cidrs(mut self, cidrs: &[&str]) -> Self {
        self.cidrs = cidrs.iter().map(|cidr| cidr.to_string()).collect();
        self
    }

    /// Restrict the rule to one transport.
    #[must_use]
    pub fn with_network(mut self, network: Network) -> Self {
        self.network = Some(network);
        self
    }
}

/// One flow's server-side attributes.
#[derive(Debug, Clone, Copy)]
pub struct ServerQuery<'a> {
    /// Authenticated client email, when known.
    pub user: Option<&'a str>,
    /// Inbound tag, when known.
    pub inbound: Option<&'a str>,
    /// Destination hostname, when known.
    pub domain: Option<&'a str>,
    /// Destination address, when known.
    pub ip: Option<IpAddr>,
    /// Transport.
    pub network: Network,
}

/// How a balancer picks among its healthy members.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BalancerStrategy {
    /// Rotate through healthy members in order.
    RoundRobin,
    /// Always pick the first healthy member.
    Failover,
    /// Choose a random healthy member.
    Random,
    /// Choose the member with the lowest recent observed RTT.
    LeastPing,
    /// Rank members using observation windows and policy thresholds.
    LeastLoad(LeastLoad),
}

impl From<&BalancerStrategy> for Strategy {
    fn from(strategy: &BalancerStrategy) -> Self {
        match strategy {
            BalancerStrategy::RoundRobin => Self::RoundRobin,
            BalancerStrategy::Failover => Self::Failover,
            BalancerStrategy::Random => Self::Random,
            BalancerStrategy::LeastPing => Self::LeastPing,
            BalancerStrategy::LeastLoad(settings) => Self::LeastLoad(settings.clone()),
        }
    }
}

/// A named group of outbound member tags.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Balancer {
    /// Stable tag rules reference.
    pub tag: String,
    /// Selection strategy.
    pub strategy: BalancerStrategy,
    /// Candidate member tags in preference order.
    pub members: Vec<String>,
    /// Member tag used when none is healthy.
    pub fallback: Option<String>,
}

/// Which member a balancer selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// Selected member tag.
    pub member: String,
    /// Whether the fallback was used because no member was healthy.
    pub fallback: bool,
}

/// What a server rule resolved to for one flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerOutcome {
    /// Route to a named outbound.
    Route {
        /// Outbound tag.
        outbound: String,
    },
    /// Exit through a named egress.
    Egress {
        /// Egress tag.
        egress: String,
    },
    /// A balancer selected a member.
    Balancer {
        /// Balancer tag.
        tag: String,
        /// Selected member tag.
        member: String,
        /// Whether the fallback was used.
        fallback: bool,
    },
    /// Reject the flow by policy.
    Reject,
    /// A balancer had no healthy member and no fallback.
    Unavailable {
        /// Balancer tag.
        tag: String,
    },
}

/// The server's decision for one flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerDecision {
    /// Rule index that matched, or `None` for the final action.
    pub rule: Option<usize>,
    /// Resolved outcome.
    pub outcome: ServerOutcome,
}

/// Why a server routing configuration or selection failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ServerRouteError {
    /// An egress names no source, interface or mark.
    #[error("egress `{name}` names no source, interface or mark")]
    EmptyEgress {
        /// Egress tag.
        name: String,
    },
    /// An egress source is a local address.
    #[error("egress `{name}` uses local source address {address}")]
    LocalEgressSource {
        /// Egress tag.
        name: String,
        /// Rejected source address.
        address: IpAddr,
    },
    /// Two egresses share a tag.
    #[error("egress `{0}` is defined more than once")]
    DuplicateEgress(String),
    /// Two balancers share a tag.
    #[error("balancer `{0}` is defined more than once")]
    DuplicateBalancer(String),
    /// A rule references an unknown egress.
    #[error("rule {rule} references egress `{name}`, which is not defined")]
    UnknownEgress {
        /// Rule index.
        rule: usize,
        /// Egress tag.
        name: String,
    },
    /// A rule references an unknown balancer.
    #[error("rule {rule} references balancer `{tag}`, which is not defined")]
    UnknownBalancer {
        /// Rule index.
        rule: usize,
        /// Balancer tag.
        tag: String,
    },
    /// A rule has an empty route outbound.
    #[error("rule {0} has an empty outbound")]
    EmptyOutbound(usize),
    /// A rule has an invalid CIDR.
    #[error("rule {rule} has an invalid CIDR `{value}`")]
    InvalidCidr {
        /// Rule index.
        rule: usize,
        /// The value as written.
        value: String,
    },
    /// A balancer has no members.
    #[error("balancer `{tag}` has no members")]
    EmptyBalancer {
        /// Balancer tag.
        tag: String,
    },
    /// A balancer has an empty member tag.
    #[error("balancer `{tag}` has an empty member tag")]
    EmptyBalancerMember {
        /// Balancer tag.
        tag: String,
    },
    /// A named group failed shared validation.
    #[error("balancer `{tag}`: {source}")]
    InvalidBalancer {
        /// Balancer tag.
        tag: String,
        /// Shared validation error.
        source: balancer::CompileError,
    },
    /// Selection named an unknown balancer.
    #[error("balancer `{0}` does not exist")]
    UnknownBalancerTag(String),
    /// Selection had no healthy member and no fallback.
    #[error("balancer `{0}` has no healthy member")]
    NoHealthyMember(String),
}

/// A named egress entry in a routing policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressEntry {
    /// Egress tag referenced by rules.
    pub tag: String,
    /// Source/interface/mark exit settings.
    #[serde(flatten)]
    pub egress: Egress,
}

/// A complete server routing policy document, as stored and served by the API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerPolicy {
    /// Rules in evaluation order.
    #[serde(default)]
    pub rules: Vec<ServerRule>,
    /// Action when no rule matches.
    pub final_action: ServerAction,
    /// Named egresses referenced by rules.
    #[serde(default)]
    pub egresses: Vec<EgressEntry>,
    /// Named balancer groups referenced by rules.
    #[serde(default)]
    pub balancers: Vec<Balancer>,
}

impl Default for ServerPolicy {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            final_action: ServerAction::Route {
                outbound: "direct".to_string(),
            },
            egresses: Vec::new(),
            balancers: Vec::new(),
        }
    }
}

struct CompiledServerRule {
    rule: ServerRule,
    cidrs: Vec<IpNet>,
}

/// Validated probe target and schedule for one server routing generation.
#[derive(Debug, Clone)]
pub struct ServerObservatory {
    /// Concrete outbound tags to probe.
    pub subjects: Vec<String>,
    /// DNS name or IP address without a port.
    pub host: String,
    /// Destination port.
    pub port: u16,
    /// HTTP Host header including an explicit port, when supplied.
    pub authority: String,
    /// Absolute path and optional query.
    pub path_and_query: String,
    /// Use certificate-verified TLS to reach this destination.
    pub https: bool,
    /// HTTP request method.
    pub method: String,
    /// Pause between probe rounds.
    pub interval: Duration,
    /// Maximum time for one attempt.
    pub timeout: Duration,
    /// Number of attempts allowed at once.
    pub concurrency: NonZeroUsize,
    /// Number of results retained per outbound.
    pub window: NonZeroUsize,
    /// Include window statistics for burst observations.
    pub retain_samples: bool,
}

impl ServerObservatory {
    /// Maximum age that permits an observation to affect selection.
    pub fn max_age(&self) -> Duration {
        let batches = self.subjects.len().div_ceil(self.concurrency.get());
        self.timeout
            .saturating_mul(u32::try_from(batches).unwrap_or(u32::MAX))
            .saturating_add(self.interval)
            .saturating_mul(2)
    }
}

#[derive(Default)]
struct BalancerCounters {
    member: AtomicU64,
    fallback: AtomicU64,
    unavailable: AtomicU64,
}

/// A compiled server routing policy with mutable balancer health.
pub struct ServerRouter {
    rules: Vec<CompiledServerRule>,
    final_action: ServerAction,
    egresses: HashMap<String, Egress>,
    balancers: HashMap<String, balancer::Balancer>,
    observations: Mutex<BTreeMap<String, Observation>>,
    observation_max_age: Duration,
    observatory: Option<ServerObservatory>,
    counters: Arc<BalancerCounters>,
    named_outbounds: Option<BTreeMap<String, Egress>>,
    generation: u64,
}

impl std::fmt::Debug for ServerRouter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServerRouter")
            .field("rules", &self.rules.len())
            .field("egresses", &self.egresses.len())
            .field("balancers", &self.balancers.len())
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl ServerRouter {
    /// Compile a server policy.
    ///
    /// # Errors
    ///
    /// Returns [`ServerRouteError`] for an invalid egress, a duplicate tag, an empty balancer
    /// or a rule that references something undefined.
    pub fn compile(
        rules: &[ServerRule],
        final_action: ServerAction,
        egresses: &[(&str, Egress)],
        balancers: &[Balancer],
    ) -> Result<Self, ServerRouteError> {
        let mut compiled_egresses = HashMap::new();
        for (name, egress) in egresses {
            if name.trim().is_empty() {
                return Err(ServerRouteError::EmptyEgress {
                    name: String::new(),
                });
            }
            egress.validate(name)?;
            if compiled_egresses
                .insert((*name).to_string(), egress.clone())
                .is_some()
            {
                return Err(ServerRouteError::DuplicateEgress((*name).to_string()));
            }
        }

        let mut compiled_balancers = HashMap::with_capacity(balancers.len());
        let mut balancer_tags = HashSet::new();
        for balancer in balancers {
            if balancer.tag.trim().is_empty() || !balancer_tags.insert(balancer.tag.clone()) {
                return Err(ServerRouteError::DuplicateBalancer(balancer.tag.clone()));
            }
            if balancer.members.is_empty() {
                return Err(ServerRouteError::EmptyBalancer {
                    tag: balancer.tag.clone(),
                });
            }
            if balancer
                .members
                .iter()
                .any(|member| member.trim().is_empty())
                || balancer
                    .fallback
                    .as_deref()
                    .is_some_and(|fallback| fallback.trim().is_empty())
            {
                return Err(ServerRouteError::EmptyBalancerMember {
                    tag: balancer.tag.clone(),
                });
            }
            let mut outbounds = balancer.members.clone();
            if let Some(fallback) = &balancer.fallback {
                if !outbounds.contains(fallback) {
                    outbounds.push(fallback.clone());
                }
            }
            let compiled = balancer::Balancer::compile(
                &outbounds,
                Membership::Members(&balancer.members),
                (&balancer.strategy).into(),
                balancer.fallback.clone(),
            )
            .map_err(|source| ServerRouteError::InvalidBalancer {
                tag: balancer.tag.clone(),
                source,
            })?;
            compiled_balancers.insert(balancer.tag.clone(), compiled);
        }

        let mut compiled_rules = Vec::with_capacity(rules.len());
        for (index, rule) in rules.iter().enumerate() {
            validate_action(index, &rule.action, &compiled_egresses, &balancer_tags)?;
            let mut cidrs = Vec::with_capacity(rule.cidrs.len());
            for cidr in &rule.cidrs {
                let parsed = cidr
                    .parse::<IpNet>()
                    .map_err(|_| ServerRouteError::InvalidCidr {
                        rule: index,
                        value: cidr.clone(),
                    })?;
                cidrs.push(parsed);
            }
            compiled_rules.push(CompiledServerRule {
                rule: rule.clone(),
                cidrs,
            });
        }
        validate_action(
            u32::MAX as usize,
            &final_action,
            &compiled_egresses,
            &balancer_tags,
        )?;

        Ok(Self {
            rules: compiled_rules,
            final_action,
            egresses: compiled_egresses,
            balancers: compiled_balancers,
            observations: Mutex::new(BTreeMap::new()),
            observation_max_age: Duration::MAX,
            observatory: None,
            counters: Arc::default(),
            named_outbounds: None,
            generation: 1,
        })
    }

    /// Compile a routing-policy document, spreading its egresses and balancers.
    ///
    /// # Errors
    ///
    /// Returns [`ServerRouteError`] for any invalid egress, balancer, rule or final action.
    pub fn compile_policy(policy: &ServerPolicy) -> Result<Self, ServerRouteError> {
        let egresses: Vec<(&str, Egress)> = policy
            .egresses
            .iter()
            .map(|entry| (entry.tag.as_str(), entry.egress.clone()))
            .collect();
        Self::compile(
            &policy.rules,
            policy.final_action.clone(),
            &egresses,
            &policy.balancers,
        )
    }

    /// Attach the direct outbound settings from the same validated policy.
    #[must_use]
    pub fn with_named_outbounds(mut self, named: BTreeMap<String, Egress>) -> Self {
        self.named_outbounds = Some(named);
        self
    }

    /// The validated direct outbounds, or none for a caller-managed registry.
    pub fn named_outbounds(&self) -> Option<&BTreeMap<String, Egress>> {
        self.named_outbounds.as_ref()
    }

    /// Attach the validated generation-local probe settings.
    #[must_use]
    pub fn with_observatory(mut self, settings: ServerObservatory) -> Self {
        self.observation_max_age = settings.max_age();
        self.observatory = Some(settings);
        self
    }

    /// Probe settings for this generation, when enabled.
    pub fn observatory(&self) -> Option<&ServerObservatory> {
        self.observatory.as_ref()
    }

    /// Read all configured balancers without advancing their selection state.
    pub fn balancers(&self) -> impl Iterator<Item = (&str, &balancer::Balancer)> {
        self.balancers
            .iter()
            .map(|(tag, group)| (tag.as_str(), group))
    }

    /// Read observations and the matching freshness limit for a status snapshot.
    pub fn balancer_observations(&self) -> (Duration, BTreeMap<String, Observation>) {
        let observations = self
            .observations
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        (self.observation_max_age, observations.clone())
    }

    /// Set how long observations can affect routing in this generation.
    #[must_use]
    pub fn with_observation_max_age(mut self, max_age: Duration) -> Self {
        self.observation_max_age = max_age;
        self
    }

    /// Publish an observation from this generation's probe runner.
    pub fn record_observation(&self, member: String, observation: Observation) {
        let mut observations = self
            .observations
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if observations
            .get(&member)
            .is_none_or(|current| current.observed_at <= observation.observed_at)
        {
            observations.insert(member, observation);
        }
    }

    /// Cumulative routing decisions, in member, fallback and unavailable order.
    pub fn balancer_decision_counts(&self) -> [u64; 3] {
        [
            &self.counters.member,
            &self.counters.fallback,
            &self.counters.unavailable,
        ]
        .map(|counter| counter.load(Ordering::Relaxed))
    }

    pub(crate) fn retain_balancer_counters(&mut self, previous: &Self) {
        self.counters = Arc::clone(&previous.counters);
    }

    /// The router generation, bumped by [`crate::HotServerRouter::replace`].
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Relabel this router with an explicit generation.
    #[must_use]
    pub fn with_generation(mut self, generation: u64) -> Self {
        self.generation = generation;
        self
    }

    pub(crate) fn set_generation(&mut self, generation: u64) {
        self.generation = generation;
    }

    /// The egress named `name`, when defined.
    pub fn egress(&self, name: &str) -> Option<&Egress> {
        self.egresses.get(name)
    }

    /// Mark a balancer member healthy or unhealthy; the observatory feeds this.
    pub fn set_healthy(&self, member: &str, healthy: bool) {
        let mut observations = self
            .observations
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if healthy {
            observations.remove(member);
        } else {
            observations.insert(
                member.to_string(),
                Observation {
                    observed_at: Instant::now(),
                    healthy: false,
                    rtt: None,
                    samples: None,
                },
            );
        }
    }

    /// Select a member from a named balancer.
    ///
    /// # Errors
    ///
    /// Returns [`ServerRouteError::UnknownBalancerTag`] or [`ServerRouteError::NoHealthyMember`].
    pub fn select(&self, tag: &str) -> Result<Selection, ServerRouteError> {
        let compiled = self
            .balancers
            .get(tag)
            .ok_or_else(|| ServerRouteError::UnknownBalancerTag(tag.to_string()))?;
        let observations = self
            .observations
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match compiled.select_for_server(Snapshot {
            now: Instant::now(),
            max_age: self.observation_max_age,
            observations: &observations,
        }) {
            Outcome::Member(member) => Ok(Selection {
                member: member.to_string(),
                fallback: false,
            }),
            Outcome::Fallback(member) => Ok(Selection {
                member: member.to_string(),
                fallback: true,
            }),
            Outcome::Unavailable => Err(ServerRouteError::NoHealthyMember(tag.to_string())),
        }
    }

    /// Decide where one flow goes under this policy.
    pub fn decide(&self, query: &ServerQuery<'_>) -> ServerDecision {
        for (index, compiled) in self.rules.iter().enumerate() {
            if rule_matches(compiled, query) {
                return ServerDecision {
                    rule: Some(index),
                    outcome: self.resolve(&compiled.rule.action),
                };
            }
        }
        ServerDecision {
            rule: None,
            outcome: self.resolve(&self.final_action),
        }
    }

    fn resolve(&self, action: &ServerAction) -> ServerOutcome {
        match action {
            ServerAction::Route { outbound } => ServerOutcome::Route {
                outbound: outbound.clone(),
            },
            ServerAction::Egress { egress } => ServerOutcome::Egress {
                egress: egress.clone(),
            },
            ServerAction::Reject => ServerOutcome::Reject,
            ServerAction::Balancer { tag } => match self.select(tag) {
                Ok(selection) => {
                    let counter = if selection.fallback {
                        &self.counters.fallback
                    } else {
                        &self.counters.member
                    };
                    counter.fetch_add(1, Ordering::Relaxed);
                    ServerOutcome::Balancer {
                        tag: tag.clone(),
                        member: selection.member,
                        fallback: selection.fallback,
                    }
                }
                Err(_) => {
                    self.counters.unavailable.fetch_add(1, Ordering::Relaxed);
                    ServerOutcome::Unavailable { tag: tag.clone() }
                }
            },
        }
    }
}

fn validate_action(
    rule: usize,
    action: &ServerAction,
    egresses: &HashMap<String, Egress>,
    balancers: &HashSet<String>,
) -> Result<(), ServerRouteError> {
    match action {
        ServerAction::Route { outbound } => {
            if outbound.trim().is_empty() {
                return Err(ServerRouteError::EmptyOutbound(rule));
            }
        }
        ServerAction::Egress { egress } => {
            if !egresses.contains_key(egress) {
                return Err(ServerRouteError::UnknownEgress {
                    rule,
                    name: egress.clone(),
                });
            }
        }
        ServerAction::Balancer { tag } => {
            if !balancers.contains(tag) {
                return Err(ServerRouteError::UnknownBalancer {
                    rule,
                    tag: tag.clone(),
                });
            }
        }
        ServerAction::Reject => {}
    }
    Ok(())
}

fn rule_matches(compiled: &CompiledServerRule, query: &ServerQuery<'_>) -> bool {
    let rule = &compiled.rule;
    if !rule.users.is_empty()
        && !query
            .user
            .is_some_and(|user| rule.users.iter().any(|candidate| candidate == user))
    {
        return false;
    }
    if !rule.inbounds.is_empty()
        && !query
            .inbound
            .is_some_and(|inbound| rule.inbounds.iter().any(|candidate| candidate == inbound))
    {
        return false;
    }
    if let Some(network) = rule.network {
        if network != query.network {
            return false;
        }
    }
    let has_domain_conditions = !rule.domains.is_empty() || !rule.domain_suffixes.is_empty();
    if has_domain_conditions {
        let Some(domain) = query.domain else {
            return false;
        };
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let exact = rule
            .domains
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(&domain));
        let suffix = rule.domain_suffixes.iter().any(|candidate| {
            let suffix = candidate.trim_start_matches('.').to_ascii_lowercase();
            !suffix.is_empty()
                && (domain == suffix
                    || (domain.len() > suffix.len()
                        && domain.ends_with(&suffix)
                        && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.'))
        });
        if !exact && !suffix {
            return false;
        }
    }
    if !compiled.cidrs.is_empty() {
        let Some(ip) = query.ip else {
            return false;
        };
        if !compiled.cidrs.iter().any(|cidr| cidr.contains(&ip)) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn source(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    #[test]
    fn a_user_rule_selects_its_egress_and_reject_wins_for_a_blocked_name() {
        let router = ServerRouter::compile(
            &[
                ServerRule::new(ServerAction::Egress {
                    egress: "exit-a".to_string(),
                })
                .for_users(&["alice@example"]),
                ServerRule::new(ServerAction::Reject)
                    .from_inbounds(&["vless-in"])
                    .with_suffixes(&["blocked.example"]),
            ],
            ServerAction::Egress {
                egress: "exit-b".to_string(),
            },
            &[
                ("exit-a", Egress::from_source(source(10))),
                ("exit-b", Egress::from_source(source(11))),
            ],
            &[],
        )
        .expect("compiles");

        let alice = ServerQuery {
            user: Some("alice@example"),
            inbound: Some("trojan-in"),
            domain: Some("anywhere.example"),
            ip: None,
            network: Network::Tcp,
        };
        let decision = router.decide(&alice);
        assert_eq!(decision.rule, Some(0));
        assert_eq!(
            decision.outcome,
            ServerOutcome::Egress {
                egress: "exit-a".to_string()
            }
        );
        assert_eq!(
            router.egress("exit-a").and_then(|egress| egress.source),
            Some(source(10))
        );

        let blocked = ServerQuery {
            user: Some("alice@example"),
            inbound: Some("vless-in"),
            domain: Some("blocked.example"),
            ip: None,
            network: Network::Tcp,
        };
        // Rule 0 is user-wide and comes first, so alice still takes exit-a.
        assert_eq!(router.decide(&blocked).rule, Some(0));

        let bob = ServerQuery {
            user: Some("bob@example"),
            inbound: Some("vless-in"),
            domain: Some("sub.blocked.example"),
            ip: None,
            network: Network::Tcp,
        };
        let decision = router.decide(&bob);
        assert_eq!(decision.rule, Some(1));
        assert_eq!(decision.outcome, ServerOutcome::Reject);

        let carol = ServerQuery {
            user: Some("carol@example"),
            inbound: Some("trojan-in"),
            domain: Some("example.com"),
            ip: None,
            network: Network::Tcp,
        };
        let decision = router.decide(&carol);
        assert_eq!(decision.rule, None);
        assert_eq!(
            decision.outcome,
            ServerOutcome::Egress {
                egress: "exit-b".to_string()
            }
        );
    }

    #[test]
    fn cidr_and_network_conditions_gate_a_rule() {
        let router = ServerRouter::compile(
            &[ServerRule::new(ServerAction::Reject)
                .with_cidrs(&["10.0.0.0/8"])
                .with_network(Network::Udp)],
            ServerAction::Route {
                outbound: "default".to_string(),
            },
            &[],
            &[],
        )
        .expect("compiles");
        let udp = ServerQuery {
            user: None,
            inbound: None,
            domain: None,
            ip: Some("10.1.2.3".parse().expect("ip")),
            network: Network::Udp,
        };
        let tcp = ServerQuery {
            network: Network::Tcp,
            ..udp
        };
        assert_eq!(router.decide(&udp).outcome, ServerOutcome::Reject);
        assert_eq!(
            router.decide(&tcp).outcome,
            ServerOutcome::Route {
                outbound: "default".to_string()
            }
        );
    }

    #[test]
    fn invalid_egresses_and_references_are_refused() {
        let empty = Egress::default();
        assert!(matches!(
            ServerRouter::compile(&[], ServerAction::Reject, &[("none", empty)], &[]),
            Err(ServerRouteError::EmptyEgress { name }) if name == "none"
        ));
        for local in [
            "127.0.0.1".parse().expect("ip"),
            "::1".parse().expect("ip"),
            "0.0.0.0".parse().expect("ip"),
            "ff02::1".parse().expect("ip"),
        ] {
            assert!(matches!(
                ServerRouter::compile(
                    &[],
                    ServerAction::Reject,
                    &[("local", Egress::from_source(local))],
                    &[]
                ),
                Err(ServerRouteError::LocalEgressSource { .. })
            ));
        }
        assert!(matches!(
            ServerRouter::compile(
                &[ServerRule::new(ServerAction::Egress {
                    egress: "missing".to_string()
                })],
                ServerAction::Reject,
                &[],
                &[]
            ),
            Err(ServerRouteError::UnknownEgress { rule: 0, .. })
        ));
        assert!(matches!(
            ServerRouter::compile(
                &[ServerRule::new(ServerAction::Balancer {
                    tag: "missing".to_string()
                })],
                ServerAction::Reject,
                &[],
                &[]
            ),
            Err(ServerRouteError::UnknownBalancer { rule: 0, .. })
        ));
        assert!(matches!(
            ServerRouter::compile(
                &[ServerRule::new(ServerAction::Route {
                    outbound: "  ".to_string()
                })],
                ServerAction::Reject,
                &[],
                &[]
            ),
            Err(ServerRouteError::EmptyOutbound(0))
        ));
        assert!(matches!(
            ServerRouter::compile(
                &[ServerRule::new(ServerAction::Reject).with_cidrs(&["not-a-cidr"])],
                ServerAction::Reject,
                &[],
                &[]
            ),
            Err(ServerRouteError::InvalidCidr { rule: 0, .. })
        ));
        assert!(matches!(
            ServerRouter::compile(
                &[],
                ServerAction::Reject,
                &[],
                &[Balancer {
                    tag: "pool".to_string(),
                    strategy: BalancerStrategy::Failover,
                    members: Vec::new(),
                    fallback: None,
                }]
            ),
            Err(ServerRouteError::EmptyBalancer { .. })
        ));
        assert!(
            ServerRouter::compile(
                &[],
                ServerAction::Reject,
                &[("a", Egress::from_source(source(1)))],
                &[Balancer {
                    tag: "a".to_string(),
                    strategy: BalancerStrategy::Failover,
                    members: vec!["m".to_string()],
                    fallback: None,
                }]
            )
            .is_ok()
        );
        assert!(
            ServerRouter::compile(
                &[],
                ServerAction::Reject,
                &[("dup", Egress::from_source(source(1)))],
                &[]
            )
            .is_ok()
        );
        assert!(matches!(
            ServerRouter::compile(
                &[],
                ServerAction::Reject,
                &[
                    ("dup", Egress::from_source(source(1))),
                    ("dup", Egress::from_source(source(2)))
                ],
                &[]
            ),
            Err(ServerRouteError::DuplicateEgress(name)) if name == "dup"
        ));
    }

    #[test]
    fn observed_strategies_use_fresh_generation_local_samples() {
        let compile = |strategy| {
            ServerRouter::compile(
                &[],
                ServerAction::Balancer { tag: "pool".into() },
                &[],
                &[Balancer {
                    tag: "pool".into(),
                    strategy,
                    members: vec!["a".into(), "b".into(), "stale".into()],
                    fallback: Some("backup".into()),
                }],
            )
            .expect("compiles")
            .with_observation_max_age(Duration::from_secs(30))
        };
        let hot = crate::HotServerRouter::new(compile(BalancerStrategy::LeastPing));
        let first = hot.snapshot();
        let now = Instant::now();
        for (tag, rtt, age) in [("a", 30, 0), ("b", 50, 0), ("stale", 1, 60)] {
            first.record_observation(
                tag.into(),
                Observation {
                    observed_at: now - Duration::from_secs(age),
                    healthy: true,
                    rtt: Some(Duration::from_millis(rtt)),
                    samples: None,
                },
            );
        }
        let query = ServerQuery {
            user: None,
            inbound: None,
            domain: None,
            ip: None,
            network: Network::Tcp,
        };
        assert!(matches!(
            first.decide(&query).outcome,
            ServerOutcome::Balancer { member, fallback: false, .. } if member == "a"
        ));
        hot.replace(compile(BalancerStrategy::LeastLoad(LeastLoad::default())));
        let second = hot.snapshot();
        assert!(matches!(
            second.decide(&query).outcome,
            ServerOutcome::Balancer { member, fallback: true, .. } if member == "backup"
        ));
        second.record_observation(
            "b".into(),
            Observation {
                observed_at: now,
                healthy: true,
                rtt: Some(Duration::from_millis(50)),
                samples: Some(balancer::Samples {
                    total: 4,
                    failed: 0,
                    average: Duration::from_millis(50),
                    deviation: Duration::ZERO,
                }),
            },
        );
        assert!(matches!(
            second.decide(&query).outcome,
            ServerOutcome::Balancer { member, fallback: false, .. } if member == "b"
        ));
        assert_eq!(second.balancer_decision_counts(), [2, 1, 0]);
    }

    #[test]
    fn a_round_robin_balancer_skips_unhealthy_members() {
        let router = ServerRouter::compile(
            &[],
            ServerAction::Balancer {
                tag: "pool".to_string(),
            },
            &[],
            &[Balancer {
                tag: "pool".to_string(),
                strategy: BalancerStrategy::RoundRobin,
                members: vec!["a".to_string(), "b".to_string(), "c".to_string()],
                fallback: Some("backup".to_string()),
            }],
        )
        .expect("compiles");
        assert_eq!(
            router.select("pool").expect("selects").member,
            "a".to_string()
        );
        assert_eq!(router.select("pool").expect("selects").member, "b");
        assert_eq!(router.select("pool").expect("selects").member, "c");

        router.set_healthy("b", false);
        // Cursor is at 3; healthy members are [a, c].
        let next = router.select("pool").expect("selects");
        assert_eq!(next.member, "c");
        assert!(!next.fallback);
        assert_eq!(router.select("pool").expect("selects").member, "a");

        router.set_healthy("a", false);
        router.set_healthy("c", false);
        let fallback = router.select("pool").expect("fallback");
        assert_eq!(fallback.member, "backup");
        assert!(fallback.fallback);
    }

    #[test]
    fn a_failover_balancer_uses_the_fallback_and_reports_unavailability() {
        let router = ServerRouter::compile(
            &[ServerRule::new(ServerAction::Balancer {
                tag: "edge".to_string(),
            })],
            ServerAction::Reject,
            &[],
            &[
                Balancer {
                    tag: "edge".to_string(),
                    strategy: BalancerStrategy::Failover,
                    members: vec!["primary".to_string(), "secondary".to_string()],
                    fallback: Some("backup".to_string()),
                },
                Balancer {
                    tag: "strict".to_string(),
                    strategy: BalancerStrategy::Failover,
                    members: vec!["only".to_string()],
                    fallback: None,
                },
            ],
        )
        .expect("compiles");
        let query = ServerQuery {
            user: Some("alice@example"),
            inbound: Some("trojan-in"),
            domain: Some("example.com"),
            ip: None,
            network: Network::Tcp,
        };
        assert_eq!(
            router.decide(&query).outcome,
            ServerOutcome::Balancer {
                tag: "edge".to_string(),
                member: "primary".to_string(),
                fallback: false,
            }
        );

        router.set_healthy("primary", false);
        assert_eq!(
            router.decide(&query).outcome,
            ServerOutcome::Balancer {
                tag: "edge".to_string(),
                member: "secondary".to_string(),
                fallback: false,
            }
        );

        router.set_healthy("secondary", false);
        assert_eq!(
            router.decide(&query).outcome,
            ServerOutcome::Balancer {
                tag: "edge".to_string(),
                member: "backup".to_string(),
                fallback: true,
            }
        );

        router.set_healthy("only", false);
        assert!(matches!(
            router.select("strict"),
            Err(ServerRouteError::NoHealthyMember(tag)) if tag == "strict"
        ));
        assert_eq!(
            router.decide(&query).outcome,
            ServerOutcome::Balancer {
                tag: "edge".to_string(),
                member: "backup".to_string(),
                fallback: true,
            }
        );
        assert!(matches!(
            router.select("missing"),
            Err(ServerRouteError::UnknownBalancerTag(tag)) if tag == "missing"
        ));
    }
    #[test]
    fn policy_documents_round_trip_and_compile_with_generation() {
        let policy = ServerPolicy {
            rules: vec![
                ServerRule::new(ServerAction::Egress {
                    egress: "default".to_string(),
                })
                .with_suffixes(&["example.com"]),
            ],
            final_action: ServerAction::Reject,
            egresses: vec![EgressEntry {
                tag: "default".to_string(),
                egress: Egress {
                    interface: Some("eth0".to_string()),
                    ..Egress::default()
                },
            }],
            balancers: Vec::new(),
        };
        let json = serde_json::to_string(&policy).expect("serializes");
        let parsed: ServerPolicy = serde_json::from_str(&json).expect("parses");
        assert_eq!(parsed, policy);
        let router = ServerRouter::compile_policy(&parsed).expect("compiles");
        assert_eq!(router.generation(), 1);
        assert_eq!(router.with_generation(7).generation(), 7);
        assert!(
            ServerRouter::compile_policy(&ServerPolicy {
                rules: vec![ServerRule::new(ServerAction::Egress {
                    egress: "missing".to_string(),
                })],
                ..ServerPolicy::default()
            })
            .is_err(),
            "unknown egress fails compilation"
        );
    }
}
