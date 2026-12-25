//! The routing engine shared by the client, the server and the checker.
//!
//! One compiled matcher answers every decision, and the same code renders the trace, so
//! `ordonnanz explain` cannot disagree with the data plane.
//!
//! Semantics, in order:
//!
//! 1. If a domain is known, rules with domain matchers are tried in file order. A rule
//!    matches when any of its domain conditions matches.
//! 2. If nothing matched, rules with CIDR matchers are tried in file order against the
//!    destination address. A rule with no matchers at all is a catch-all and matches here.
//! 3. Otherwise the `final` outbound answers the flow.
//!
//! Suffixes match on label boundaries: `.ir` matches `cdn.example.ir` and `ir`, never
//! `notir` or `example.ir.example`. Keywords are substrings. Every comparison is
//! case-insensitive.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use aho_corasick::AhoCorasick;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

pub mod balancer;
pub mod hot;
pub mod ruleset;
mod ruleset_import;
pub mod server;
pub mod trace;

pub use hot::{HotRouter, HotServerRouter};
pub use ruleset::{RuleSet, RuleSetCatalog, RuleSetError, RuleSetVerification};
pub use ruleset_import::sign_ordr_v2;
pub use server::{
    Balancer, BalancerStrategy, Egress, EgressEntry, Selection, ServerAction, ServerDecision,
    ServerOutcome, ServerPolicy, ServerQuery, ServerRouteError, ServerRouter, ServerRule,
};
pub use trace::{
    RouteTrace, TRACE_VERSION, TraceCounters, TraceDecision, TraceFlow, TraceMatch, TraceResult,
    TraceStage,
};

/// Transport a flow uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// A stream flow.
    Tcp,
    /// A datagram flow.
    Udp,
}

impl Network {
    /// The name used in traces.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// One routing rule, after configuration has been lowered into the engine's vocabulary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rule {
    /// Outbound tag the rule selects.
    pub outbound: String,
    /// Exact hostnames.
    pub domains: Vec<String>,
    /// Hostname suffixes, with or without a leading dot.
    pub domain_suffixes: Vec<String>,
    /// Substrings that must appear in the hostname.
    pub domain_keywords: Vec<String>,
    /// Regular expressions matched against the hostname.
    pub domain_regexes: Vec<String>,
    /// Destination CIDRs.
    pub cidrs: Vec<String>,
    /// Geosite tags resolved through a catalog.
    pub geosites: Vec<String>,
    /// Geoip tags resolved through a catalog.
    pub geoips: Vec<String>,
    /// Network the rule applies to; `None` means both.
    pub network: Option<Network>,
    /// Process names the rule applies to; empty means any.
    pub processes: Vec<String>,
    /// Sniffed protocols the rule applies to; empty means any.
    pub protocols: Vec<String>,
}

impl Rule {
    /// A rule that selects `outbound` and matches everything until conditions are added.
    pub fn new(outbound: impl Into<String>) -> Self {
        Self {
            outbound: outbound.into(),
            ..Self::default()
        }
    }

    /// Add exact domains.
    #[must_use]
    pub fn with_domains(mut self, domains: &[&str]) -> Self {
        self.domains = domains.iter().map(|name| name.to_string()).collect();
        self
    }

    /// Add suffixes.
    #[must_use]
    pub fn with_suffixes(mut self, suffixes: &[&str]) -> Self {
        self.domain_suffixes = suffixes.iter().map(|name| name.to_string()).collect();
        self
    }

    /// Add keywords.
    #[must_use]
    pub fn with_keywords(mut self, keywords: &[&str]) -> Self {
        self.domain_keywords = keywords.iter().map(|word| word.to_string()).collect();
        self
    }

    /// Add domain regular expressions.
    #[must_use]
    pub fn with_domain_regexes(mut self, regexes: &[&str]) -> Self {
        self.domain_regexes = regexes.iter().map(|value| value.to_string()).collect();
        self
    }

    /// Add CIDRs.
    #[must_use]
    pub fn with_cidrs(mut self, cidrs: &[&str]) -> Self {
        self.cidrs = cidrs.iter().map(|cidr| cidr.to_string()).collect();
        self
    }

    /// Add geosite tags.
    #[must_use]
    pub fn with_geosites(mut self, tags: &[&str]) -> Self {
        self.geosites = tags.iter().map(|tag| tag.to_string()).collect();
        self
    }

    /// Add geoip tags.
    #[must_use]
    pub fn with_geoips(mut self, tags: &[&str]) -> Self {
        self.geoips = tags.iter().map(|tag| tag.to_string()).collect();
        self
    }

    /// Restrict the rule to one network.
    #[must_use]
    pub fn with_network(mut self, network: Network) -> Self {
        self.network = Some(network);
        self
    }

    /// Restrict the rule to process names.
    #[must_use]
    pub fn with_processes(mut self, processes: &[&str]) -> Self {
        self.processes = processes.iter().map(|name| name.to_string()).collect();
        self
    }

    fn has_destination_matchers(&self) -> bool {
        !self.domains.is_empty()
            || !self.domain_suffixes.is_empty()
            || !self.domain_keywords.is_empty()
            || !self.domain_regexes.is_empty()
            || !self.geosites.is_empty()
            || !self.geoips.is_empty()
            || !self.cidrs.is_empty()
    }

    fn gates_pass(&self, query: &Query<'_>) -> bool {
        if let Some(network) = self.network {
            if network != query.network {
                return false;
            }
        }
        if !self.processes.is_empty() {
            match query.process {
                Some(process) if self.processes.iter().any(|name| name == process) => {}
                _ => return false,
            }
        }
        if !self.protocols.is_empty() {
            match query.protocol {
                Some(protocol) if self.protocols.iter().any(|name| name == protocol) => {}
                _ => return false,
            }
        }
        true
    }
}

/// The flow a decision is requested for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query<'a> {
    /// Sniffed hostname, when one is known.
    pub domain: Option<&'a str>,
    /// Destination address, when it is known.
    pub ip: Option<IpAddr>,
    /// Destination port.
    pub port: u16,
    /// Transport.
    pub network: Network,
    /// Process that opened the flow.
    pub process: Option<&'a str>,
    /// Sniffed application protocol.
    pub protocol: Option<&'a str>,
}

impl<'a> Query<'a> {
    /// Build a query for a hostname.
    pub fn domain(domain: &'a str, port: u16, network: Network) -> Self {
        Self {
            domain: Some(domain),
            ip: None,
            port,
            network,
            process: None,
            protocol: None,
        }
    }

    /// Build a query for an address.
    pub fn ip(ip: IpAddr, port: u16, network: Network) -> Self {
        Self {
            domain: None,
            ip: Some(ip),
            port,
            network,
            process: None,
            protocol: None,
        }
    }
}

/// Where the decision came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// A domain matcher answered.
    Domain,
    /// A CIDR matcher or a catch-all rule answered.
    Ip,
    /// No rule matched; the `final` outbound answered.
    Final,
}

impl Stage {
    /// The name used in traces.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Ip => "ip",
            Self::Final => "final",
        }
    }
}

/// What the engine decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Rule index that matched, if any.
    pub rule: Option<usize>,
    /// Outbound the rule or the final action selected.
    pub outbound: String,
    /// Which stage answered.
    pub stage: Stage,
}

/// Validate hostname regular expressions with the router's compile limits.
///
/// # Errors
///
/// Returns the regex compiler message when an expression is invalid or oversized.
pub fn validate_domain_regexes(patterns: &[String]) -> Result<(), String> {
    regex::RegexSetBuilder::new(patterns.iter().map(String::as_str))
        .size_limit(8 * 1024 * 1024)
        .build()
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Why a rule could not be compiled.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RouteError {
    /// A rule has no outbound.
    #[error("rule {0} has an empty outbound")]
    EmptyOutbound(usize),
    /// A CIDR did not parse.
    #[error("rule {rule} has an invalid CIDR `{value}`")]
    InvalidCidr {
        /// Rule index.
        rule: usize,
        /// The value as written.
        value: String,
    },
    /// A domain regular expression did not compile.
    #[error("rule {rule} has an invalid domain regular expression `{value}`")]
    InvalidDomainRegex {
        /// Rule index.
        rule: usize,
        /// The value as written.
        value: String,
    },
    /// A geosite or geoip tag is not in the catalog.
    #[error("rule {rule} references rule-set `{tag}`, which is not in the catalog")]
    UnknownRuleSet {
        /// Rule index.
        rule: usize,
        /// The tag as written.
        tag: String,
    },
}

struct CompiledRule {
    rule: Rule,
    cidrs: Vec<IpNet>,
}

/// A compiled, immutable rule set.
pub struct Router {
    rules: Vec<CompiledRule>,
    exact: HashMap<String, usize>,
    suffixes: HashMap<String, usize>,
    keywords: Option<(AhoCorasick, Vec<usize>)>,
    patterns: Vec<(usize, regex::RegexSet)>,
    final_outbound: String,
    first_rule_cidr_priority: bool,
    generation: u64,
    hits: Vec<AtomicU64>,
    final_hits: AtomicU64,
}

impl std::fmt::Debug for Router {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Router")
            .field("rules", &self.rules.len())
            .field("final_outbound", &self.final_outbound)
            .field("generation", &self.generation)
            .field("hits", &self.hit_counts())
            .field("final_hits", &self.final_hits())
            .finish_non_exhaustive()
    }
}

impl Router {
    /// Compile rules and the final outbound, with no rule-set catalog.
    ///
    /// # Errors
    ///
    /// Returns [`RouteError`] for an empty outbound, a CIDR that does not parse, or a rule
    /// that references a geosite or geoip tag.
    pub fn compile(rules: &[Rule], final_outbound: impl Into<String>) -> Result<Self, RouteError> {
        Self::compile_with_catalog(rules, final_outbound, &RuleSetCatalog::new())
    }

    /// Compile rules, expanding geosite and geoip tags through a catalog.
    ///
    /// # Errors
    ///
    /// Returns [`RouteError`] for an empty outbound, a CIDR that does not parse, or a tag
    /// that is not in the catalog.
    pub fn compile_with_catalog(
        rules: &[Rule],
        final_outbound: impl Into<String>,
        catalog: &RuleSetCatalog,
    ) -> Result<Self, RouteError> {
        let mut expanded = Vec::with_capacity(rules.len());
        for (index, rule) in rules.iter().enumerate() {
            expanded.push(expand_rule(index, rule, catalog)?);
        }
        Self::build(&expanded, final_outbound.into(), catalog)
    }

    fn build(
        rules: &[Rule],
        final_outbound: String,
        catalog: &RuleSetCatalog,
    ) -> Result<Self, RouteError> {
        let mut compiled = Vec::with_capacity(rules.len());
        let mut exact = HashMap::new();
        let mut suffixes = HashMap::new();
        let mut keywords: Vec<String> = Vec::new();
        let mut keyword_rules: Vec<usize> = Vec::new();
        let mut patterns = Vec::new();

        for (index, rule) in rules.iter().enumerate() {
            if rule.outbound.trim().is_empty() {
                return Err(RouteError::EmptyOutbound(index));
            }

            let mut cidrs = Vec::with_capacity(rule.cidrs.len());
            for cidr in &rule.cidrs {
                let parsed = cidr.parse::<IpNet>().map_err(|_| RouteError::InvalidCidr {
                    rule: index,
                    value: cidr.clone(),
                })?;
                cidrs.push(parsed);
            }

            for tag in &rule.geosites {
                if let Some(set) = catalog.get(tag).and_then(|set| set.patterns.as_ref()) {
                    patterns.push((index, set.0.clone()));
                }
            }
            for domain in &rule.domains {
                exact.entry(domain.to_ascii_lowercase()).or_insert(index);
            }
            for suffix in &rule.domain_suffixes {
                let suffix = suffix.trim_start_matches('.').to_ascii_lowercase();
                if !suffix.is_empty() {
                    suffixes.entry(suffix).or_insert(index);
                }
            }
            for keyword in &rule.domain_keywords {
                if !keyword.is_empty() {
                    keywords.push(keyword.to_ascii_lowercase());
                    keyword_rules.push(index);
                }
            }
            if !rule.domain_regexes.is_empty() {
                let expressions = regex::RegexSetBuilder::new(&rule.domain_regexes)
                    .size_limit(8 * 1024 * 1024)
                    .build()
                    .map_err(|_| RouteError::InvalidDomainRegex {
                        rule: index,
                        value: rule.domain_regexes.join(", "),
                    })?;
                patterns.push((index, expressions));
            }

            compiled.push(CompiledRule {
                rule: rule.clone(),
                cidrs,
            });
        }

        let keyword_index = if keywords.is_empty() {
            None
        } else {
            let matcher = AhoCorasick::new(&keywords).map_err(|_| RouteError::InvalidCidr {
                rule: 0,
                value: "keyword".to_string(),
            })?;
            Some((matcher, keyword_rules))
        };

        let hits = (0..compiled.len()).map(|_| AtomicU64::new(0)).collect();
        Ok(Self {
            rules: compiled,
            exact,
            suffixes,
            keywords: keyword_index,
            patterns,
            final_outbound,
            first_rule_cidr_priority: false,
            generation: 1,
            hits,
            final_hits: AtomicU64::new(0),
        })
    }

    /// The router generation, bumped by [`HotRouter::replace`].
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Relabel this router with the caller's generation counter.
    #[must_use]
    pub fn with_generation(mut self, generation: u64) -> Self {
        self.generation = generation;
        self
    }

    /// Give the first rule's matching CIDRs priority over hostname-based rules.
    /// The caller must put its mandatory destination-address policy first.
    #[must_use]
    pub fn with_first_rule_cidr_priority(mut self) -> Self {
        self.first_rule_cidr_priority = true;
        self
    }

    pub(crate) fn set_generation(&mut self, generation: u64) {
        self.generation = generation;
    }

    /// The configured final outbound for unmatched flows.
    pub fn final_outbound(&self) -> &str {
        &self.final_outbound
    }

    /// The number of rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether the rule set is empty.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Decide where a flow goes and count the hit against the rule or the final outbound.
    pub fn decide(&self, query: &Query<'_>) -> Decision {
        let trace = self.trace(query);
        match trace.decision.rule {
            Some(index) => {
                if let Some(counter) = self.hits.get(index) {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            }
            None => {
                self.final_hits.fetch_add(1, Ordering::Relaxed);
            }
        }
        let stage = match trace.decision.stage {
            TraceStage::Domain => Stage::Domain,
            TraceStage::Ip => Stage::Ip,
            TraceStage::Final => Stage::Final,
        };
        Decision {
            rule: trace.decision.rule,
            outbound: trace.decision.outbound,
            stage,
        }
    }

    /// Hit count per rule, indexed like the rules themselves.
    pub fn hit_counts(&self) -> Vec<u64> {
        self.hits
            .iter()
            .map(|counter| counter.load(Ordering::Relaxed))
            .collect()
    }

    /// Hits answered by the final outbound.
    pub fn final_hits(&self) -> u64 {
        self.final_hits.load(Ordering::Relaxed)
    }

    /// Hit counts aggregated per outbound tag, including the final outbound.
    pub fn outbound_hits(&self) -> BTreeMap<String, u64> {
        let mut totals = BTreeMap::new();
        for (compiled, hits) in self.rules.iter().zip(self.hit_counts()) {
            if hits > 0 {
                *totals.entry(compiled.rule.outbound.clone()).or_insert(0) += hits;
            }
        }
        let final_hits = self.final_hits();
        if final_hits > 0 {
            *totals.entry(self.final_outbound.clone()).or_insert(0) += final_hits;
        }
        totals
    }

    /// Evaluate a flow and return the full trace, the same evaluation `decide` uses.
    ///
    /// Tracing is pure: it never changes the hit counters.
    pub fn trace(&self, query: &Query<'_>) -> RouteTrace {
        let mut matches = Vec::new();
        let mut candidates = 0;
        let mut rules_checked = 0;
        let flow = TraceFlow {
            domain: query.domain.map(str::to_string),
            ip: query.ip.map(|ip| ip.to_string()),
            port: query.port,
            network: query.network.as_str().to_string(),
            process: query.process.map(str::to_string),
            protocol: query.protocol.map(str::to_string),
        };

        if self.first_rule_cidr_priority {
            if let Some(rule) = self.rules.first().filter(|rule| {
                rule.rule.gates_pass(query)
                    && query
                        .ip
                        .is_some_and(|ip| rule.cidrs.iter().any(|cidr| cidr.contains(&ip)))
            }) {
                let outbound = rule.rule.outbound.clone();
                matches.push(TraceMatch {
                    rule: 0,
                    outbound: outbound.clone(),
                    stage: TraceStage::Ip,
                    result: TraceResult::Hit,
                });
                return finish_trace(
                    self.generation,
                    flow,
                    matches,
                    1,
                    1,
                    Some(0),
                    TraceStage::Ip,
                    outbound,
                );
            }
        }

        if let Some(domain) = query.domain {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            let mut indices: Vec<usize> = Vec::new();

            if let Some(index) = self.exact.get(&domain) {
                indices.push(*index);
            }
            for suffix in parent_suffixes(&domain) {
                if let Some(index) = self.suffixes.get(&suffix) {
                    indices.push(*index);
                }
            }
            if let Some((matcher, rules)) = &self.keywords {
                for matched in matcher.find_iter(&domain) {
                    indices.push(rules[matched.pattern().as_usize()]);
                }
            }

            for (index, expressions) in &self.patterns {
                if expressions.is_match(&domain) {
                    indices.push(*index);
                }
            }
            indices.sort_unstable();
            indices.dedup();
            candidates += indices.len();

            for index in indices {
                let compiled = &self.rules[index];
                if !compiled.rule.gates_pass(query) {
                    matches.push(TraceMatch {
                        rule: index,
                        outbound: compiled.rule.outbound.clone(),
                        stage: TraceStage::Domain,
                        result: TraceResult::Skipped,
                    });
                    continue;
                }
                rules_checked += 1;
                // Each index above already proves a domain match. The first
                // candidate passing the remaining gates wins in rule order.
                matches.push(TraceMatch {
                    rule: index,
                    outbound: compiled.rule.outbound.clone(),
                    stage: TraceStage::Domain,
                    result: TraceResult::Hit,
                });
                return finish_trace(
                    self.generation,
                    flow,
                    matches,
                    candidates,
                    rules_checked,
                    Some(index),
                    TraceStage::Domain,
                    compiled.rule.outbound.clone(),
                );
            }
        }

        if let Some(ip) = query.ip {
            candidates += self.rules.len();
            for (index, compiled) in self.rules.iter().enumerate() {
                if !compiled.rule.gates_pass(query) {
                    matches.push(TraceMatch {
                        rule: index,
                        outbound: compiled.rule.outbound.clone(),
                        stage: TraceStage::Ip,
                        result: TraceResult::Skipped,
                    });
                    continue;
                }
                rules_checked += 1;
                let matched = if compiled.cidrs.is_empty() {
                    // A rule with no matchers at all is a catch-all.
                    !compiled.rule.has_destination_matchers()
                } else {
                    compiled.cidrs.iter().any(|cidr| cidr.contains(&ip))
                };
                matches.push(TraceMatch {
                    rule: index,
                    outbound: compiled.rule.outbound.clone(),
                    stage: TraceStage::Ip,
                    result: if matched {
                        TraceResult::Hit
                    } else {
                        TraceResult::Miss
                    },
                });
                if matched {
                    return finish_trace(
                        self.generation,
                        flow,
                        matches,
                        candidates,
                        rules_checked,
                        Some(index),
                        TraceStage::Ip,
                        compiled.rule.outbound.clone(),
                    );
                }
            }
        }

        // A catch-all can also answer when no address is known.
        if query.ip.is_none() {
            candidates += self.rules.len();
            for (index, compiled) in self.rules.iter().enumerate() {
                if !compiled.rule.gates_pass(query) {
                    matches.push(TraceMatch {
                        rule: index,
                        outbound: compiled.rule.outbound.clone(),
                        stage: TraceStage::Ip,
                        result: TraceResult::Skipped,
                    });
                    continue;
                }
                rules_checked += 1;
                let matched = !compiled.rule.has_destination_matchers();
                matches.push(TraceMatch {
                    rule: index,
                    outbound: compiled.rule.outbound.clone(),
                    stage: TraceStage::Ip,
                    result: if matched {
                        TraceResult::Hit
                    } else {
                        TraceResult::Miss
                    },
                });
                if matched {
                    return finish_trace(
                        self.generation,
                        flow,
                        matches,
                        candidates,
                        rules_checked,
                        Some(index),
                        TraceStage::Ip,
                        compiled.rule.outbound.clone(),
                    );
                }
            }
        }

        finish_trace(
            self.generation,
            flow,
            matches,
            candidates,
            rules_checked,
            None,
            TraceStage::Final,
            self.final_outbound.clone(),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_trace(
    generation: u64,
    flow: TraceFlow,
    matches: Vec<TraceMatch>,
    candidates: usize,
    rules_checked: usize,
    rule: Option<usize>,
    stage: TraceStage,
    outbound: String,
) -> RouteTrace {
    RouteTrace {
        version: TRACE_VERSION,
        generation,
        flow,
        matches,
        decision: TraceDecision {
            action: "route".to_string(),
            outbound,
            rule,
            stage,
            is_final: stage == TraceStage::Final,
        },
        counters: TraceCounters {
            candidates,
            rules_checked,
        },
    }
}

fn expand_rule(index: usize, rule: &Rule, catalog: &RuleSetCatalog) -> Result<Rule, RouteError> {
    if rule.geosites.is_empty() && rule.geoips.is_empty() {
        return Ok(rule.clone());
    }

    let mut expanded = rule.clone();
    for tag in &rule.geosites {
        let set = catalog.get(tag).ok_or_else(|| RouteError::UnknownRuleSet {
            rule: index,
            tag: tag.clone(),
        })?;
        expanded.domains.extend(set.domains.iter().cloned());
        expanded
            .domain_suffixes
            .extend(set.suffixes.iter().cloned());
        expanded
            .domain_keywords
            .extend(set.keywords.iter().cloned());
    }
    for tag in &rule.geoips {
        let set = catalog.get(tag).ok_or_else(|| RouteError::UnknownRuleSet {
            rule: index,
            tag: tag.clone(),
        })?;
        expanded
            .cidrs
            .extend(set.cidrs.iter().map(IpNet::to_string));
    }
    Ok(expanded)
}

/// Every label-boundary suffix of a name, from the full name down to the last label.
fn parent_suffixes(domain: &str) -> Vec<String> {
    let mut suffixes = Vec::new();
    let mut start = 0;
    loop {
        suffixes.push(domain[start..].to_string());
        match domain[start..].find('.') {
            Some(offset) => start += offset + 1,
            None => break,
        }
    }
    suffixes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_are_counted_per_rule_and_per_outbound() {
        let router = Router::compile(
            &[
                Rule::new("direct").with_suffixes(&["ir"]),
                Rule::new("direct").with_domains(&["api.example.com"]),
                Rule::new("block").with_cidrs(&["10.0.0.0/8"]),
            ],
            "proxy",
        )
        .expect("compiles");
        let ir = Query::domain("cdn.example.ir", 443, Network::Tcp);
        let api = Query::domain("api.example.com", 443, Network::Tcp);
        let blocked = Query::ip("10.1.2.3".parse().expect("ip"), 443, Network::Tcp);
        let unknown = Query::domain("example.net", 443, Network::Tcp);

        assert!(router.hit_counts().iter().all(|hits| *hits == 0));
        router.decide(&ir);
        router.decide(&ir);
        router.decide(&api);
        router.decide(&blocked);
        router.decide(&unknown);
        assert_eq!(router.hit_counts(), vec![2, 1, 1]);
        assert_eq!(router.final_hits(), 1);
        assert_eq!(router.generation(), 1);

        let outbounds = router.outbound_hits();
        assert_eq!(outbounds.get("direct"), Some(&3));
        assert_eq!(outbounds.get("block"), Some(&1));
        assert_eq!(outbounds.get("proxy"), Some(&1));

        // Tracing alone is pure: it explains without changing the counters.
        router.trace(&ir);
        assert_eq!(router.hit_counts(), vec![2, 1, 1]);
        assert_eq!(router.final_hits(), 1);
    }

    fn tcp(domain: &str) -> Query<'_> {
        Query::domain(domain, 443, Network::Tcp)
    }

    #[test]
    fn a_suffix_matches_on_label_boundaries_only() {
        let router = Router::compile(&[Rule::new("direct").with_suffixes(&[".ir"])], "proxy")
            .expect("compiles");

        assert_eq!(router.decide(&tcp("cdn.example.ir")).outbound, "direct");
        assert_eq!(router.decide(&tcp("ir")).outbound, "direct");
        assert_eq!(router.decide(&tcp("notir")).outbound, "proxy");
        assert_eq!(router.decide(&tcp("example.ir.example")).outbound, "proxy");
    }

    #[test]
    fn first_match_wins_over_a_later_rule() {
        let router = Router::compile(
            &[
                Rule::new("proxy").with_suffixes(&["example.com"]),
                Rule::new("direct").with_domains(&["a.example.com"]),
            ],
            "final",
        )
        .expect("compiles");

        let decision = router.decide(&tcp("a.example.com"));
        assert_eq!(decision.outbound, "proxy");
        assert_eq!(decision.rule, Some(0));
        assert_eq!(decision.stage, Stage::Domain);
    }

    #[test]
    fn domains_are_tried_before_addresses() {
        let router = Router::compile(
            &[
                Rule::new("direct").with_cidrs(&["203.0.113.0/24"]),
                Rule::new("proxy").with_domains(&["api.example.com"]),
            ],
            "final",
        )
        .expect("compiles");

        let mut query = tcp("api.example.com");
        query.ip = Some("203.0.113.9".parse().expect("fixture"));
        let decision = router.decide(&query);
        assert_eq!(decision.outbound, "proxy");
        assert_eq!(decision.stage, Stage::Domain);

        let address = Query::ip("203.0.113.9".parse().expect("fixture"), 443, Network::Tcp);
        assert_eq!(router.decide(&address).outbound, "direct");
        assert_eq!(router.decide(&address).stage, Stage::Ip);
    }

    #[test]
    fn domain_regexes_match_and_invalid_patterns_are_refused() {
        let router = Router::compile(
            &[Rule::new("direct").with_domain_regexes(&["^[a-z][a-z0-9_-]*$"])],
            "proxy",
        )
        .expect("compiles");
        assert_eq!(router.decide(&tcp("router")).outbound, "direct");
        assert_eq!(router.decide(&tcp("nas-1")).outbound, "direct");
        assert_eq!(router.decide(&tcp("example.com")).outbound, "proxy");
        assert!(matches!(
            Router::compile(
                &[Rule::new("direct").with_domain_regexes(&["[broken"])],
                "proxy"
            ),
            Err(RouteError::InvalidDomainRegex { rule: 0, .. })
        ));
    }

    #[test]
    fn keywords_match_substrings() {
        let router = Router::compile(&[Rule::new("proxy").with_keywords(&["telegram"])], "direct")
            .expect("compiles");
        assert_eq!(router.decide(&tcp("cdn.telegram.org")).outbound, "proxy");
        assert_eq!(router.decide(&tcp("example.org")).outbound, "direct");
    }

    #[test]
    fn network_process_and_protocol_gates_are_respected() {
        let router = Router::compile(
            &[
                Rule::new("direct")
                    .with_keywords(&["game"])
                    .with_network(Network::Udp),
                Rule::new("proxy").with_processes(&["Telegram"]),
                Rule::new("reject").with_keywords(&["ads"]),
            ],
            "final",
        )
        .expect("compiles");

        assert_eq!(router.decide(&tcp("game.example")).outbound, "final");

        let udp = Query::domain("game.example", 443, Network::Udp);
        assert_eq!(router.decide(&udp).outbound, "direct");

        let mut with_process = tcp("example.org");
        with_process.process = Some("Telegram");
        assert_eq!(router.decide(&with_process).outbound, "proxy");

        assert_eq!(router.decide(&tcp("ads.example.org")).outbound, "reject");
    }

    #[test]
    fn a_rule_without_matchers_is_a_catch_all() {
        let router = Router::compile(&[Rule::new("blackhole")], "final").expect("compiles");
        assert_eq!(
            router.decide(&tcp("anything.example")).outbound,
            "blackhole"
        );
        let address = Query::ip("198.51.100.1".parse().expect("fixture"), 53, Network::Udp);
        assert_eq!(router.decide(&address).outbound, "blackhole");
        assert_eq!(router.decide(&address).stage, Stage::Ip);
    }

    #[test]
    fn an_unmatched_flow_uses_the_final_outbound() {
        let router = Router::compile(
            &[Rule::new("proxy").with_suffixes(&["example.com"])],
            "direct",
        )
        .expect("compiles");
        let decision = router.decide(&tcp("other.test"));
        assert_eq!(decision.rule, None);
        assert_eq!(decision.outbound, "direct");
        assert_eq!(decision.stage, Stage::Final);
    }

    #[test]
    fn ipv6_cidrs_match() {
        let router = Router::compile(
            &[Rule::new("direct").with_cidrs(&["2001:db8::/32"])],
            "proxy",
        )
        .expect("compiles");
        let query = Query::ip("2001:db8::1".parse().expect("fixture"), 443, Network::Tcp);
        assert_eq!(router.decide(&query).outbound, "direct");
    }

    #[test]
    fn a_domain_list_used_as_geoip_does_not_match_unrelated_traffic() {
        let mut catalog = RuleSetCatalog::new();
        catalog
            .insert_domain_list("names", "example.test", "test")
            .expect("domains");
        let router = Router::compile_with_catalog(
            &[Rule::new("direct").with_geoips(&["names"])],
            "proxy",
            &catalog,
        )
        .expect("compile");
        let query = Query::ip([192, 0, 2, 1].into(), 443, Network::Tcp);
        assert_eq!(router.decide(&query).outbound, "proxy");
    }

    #[test]
    fn geosite_and_geoip_tags_expand_through_the_catalog() {
        let mut catalog = RuleSetCatalog::new();
        catalog
            .insert_domain_list("ir", "domain:example.ir\nfull:only.example.ir\n", "inline")
            .expect("compiles");
        catalog
            .insert_cidr_list("ir", "5.22.0.0/16\n", "inline")
            .expect("compiles");

        let router = Router::compile_with_catalog(
            &[Rule::new("direct")
                .with_geosites(&["ir"])
                .with_geoips(&["ir"])],
            "proxy",
            &catalog,
        )
        .expect("compiles");

        assert_eq!(router.decide(&tcp("cdn.example.ir")).outbound, "direct");
        assert_eq!(router.decide(&tcp("only.example.ir")).outbound, "direct");
        let address = Query::ip("5.22.1.1".parse().expect("fixture"), 443, Network::Tcp);
        assert_eq!(router.decide(&address).outbound, "direct");
        assert_eq!(router.decide(&tcp("other.example")).outbound, "proxy");
    }

    #[test]
    fn an_unknown_tag_names_the_rule_and_the_tag() {
        let error = Router::compile(&[Rule::new("direct").with_geosites(&["missing"])], "proxy")
            .expect_err("must refuse");
        assert_eq!(
            error,
            RouteError::UnknownRuleSet {
                rule: 0,
                tag: "missing".to_string()
            }
        );
    }

    #[test]
    fn invalid_rules_are_refused_at_compile_time() {
        assert_eq!(
            Router::compile(&[Rule::new("").with_domains(&["a.example"])], "final").err(),
            Some(RouteError::EmptyOutbound(0))
        );
        assert!(matches!(
            Router::compile(&[Rule::new("proxy").with_cidrs(&["not-a-cidr"])], "final"),
            Err(RouteError::InvalidCidr { rule: 0, .. })
        ));
    }
}
