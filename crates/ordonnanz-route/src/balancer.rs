//! Shared outbound selection. Membership and costs are compiled once, and each selection
//! reads one observation snapshot without opening a connection.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// How a group resolves its candidate outbound tags.
#[derive(Debug, Clone, Copy)]
pub enum Membership<'a> {
    /// Exact tags, in preference order.
    Members(&'a [String]),
    /// Case-sensitive prefixes, resolved in outbound declaration order.
    Selectors(&'a [String]),
}

/// How a group chooses among its eligible members.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum Strategy {
    /// Choose a member uniformly at random.
    #[default]
    Random,
    /// Rotate through the eligible members in order.
    RoundRobin,
    /// Choose the member with the lowest recent RTT.
    LeastPing,
    /// Choose uniformly from a pool ranked by measured stability.
    LeastLoad(LeastLoad),
    /// Choose the first healthy member, for existing server policies.
    Failover,
}

/// Thresholds and costs for the least-load strategy.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LeastLoad {
    /// Preferred pool size. Zero selects by baseline, or one member without baselines.
    pub expected: usize,
    /// Exclusive latest RTT limit. Zero disables the limit.
    pub max_rtt: Duration,
    /// Maximum failure fraction. Zero disables the limit.
    pub tolerance: f64,
    /// Exclusive thresholds for the cost-adjusted RTT deviation.
    pub baselines: Vec<Duration>,
    /// First matching entry supplies the cost for each outbound.
    pub costs: Vec<Cost>,
}

/// Parse a nonnegative duration such as "250ms", "2s", or "1m30s".
pub fn parse_duration(mut input: &str) -> Option<Duration> {
    if input == "0" {
        return Some(Duration::ZERO);
    }
    if input.is_empty() {
        return None;
    }
    let mut total = Duration::ZERO;
    while !input.is_empty() {
        let value_end = input.find(|ch: char| !ch.is_ascii_digit() && ch != '.')?;
        let (value, units) = input.split_at(value_end);
        let unit_end = units
            .find(|ch: char| ch.is_ascii_digit() || ch == '.')
            .unwrap_or(units.len());
        let (unit, remaining) = units.split_at(unit_end);
        let scale = match unit {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        let seconds = value.parse::<f64>().ok()? * scale;
        total = total.checked_add(Duration::try_from_secs_f64(seconds).ok()?)?;
        input = remaining;
    }
    Some(total)
}

/// Cost for a tag matching a substring or a regular expression.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cost {
    /// Substring or regular expression to match.
    pub pattern: String,
    /// Whether to interpret the pattern as a regular expression.
    pub regexp: bool,
    /// Cost multiplier before taking the square root. Zero derives the cost from the match.
    pub value: f64,
}

/// Aggregated probe results over a bounded sampling window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Samples {
    /// Number of attempts.
    pub total: usize,
    /// Number of failed attempts.
    pub failed: usize,
    /// Mean RTT of successful attempts.
    pub average: Duration,
    /// RTT standard deviation of successful attempts.
    pub deviation: Duration,
}

/// Most recent health state for one outbound.
#[derive(Debug, Clone, Copy)]
pub struct Observation {
    /// Observation time on the same monotonic clock as the snapshot.
    pub observed_at: Instant,
    /// Whether the observer considers this outbound reachable.
    pub healthy: bool,
    /// Most recent observed round-trip time, when available.
    pub rtt: Option<Duration>,
    /// Window statistics, when supplied by the observer.
    pub samples: Option<Samples>,
}

/// Bounded rolling probe measurements for one outbound.
#[derive(Debug, Default)]
pub struct ProbeHistory(VecDeque<(Instant, Option<Duration>)>);

impl ProbeHistory {
    /// Record a completed attempt and summarize fresh samples.
    pub fn record(
        &mut self,
        now: Instant,
        rtt: Option<Duration>,
        window: NonZeroUsize,
        sample_age: Duration,
    ) -> Observation {
        while self
            .0
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) > sample_age)
        {
            self.0.pop_front();
        }
        if self.0.len() == window.get() {
            self.0.pop_front();
        }
        self.0.push_back((now, rtt));

        let mut success = 0;
        let mut average = 0.0;
        let mut sum_squares = 0.0;
        let mut latest = None;
        for rtt in self.0.iter().filter_map(|(_, rtt)| *rtt) {
            success += 1;
            let sample = rtt.as_secs_f64();
            let delta = sample - average;
            average += delta / success as f64;
            sum_squares += delta * (sample - average);
            latest = Some(rtt);
        }

        Observation {
            observed_at: now,
            healthy: latest.is_some(),
            rtt: latest,
            samples: Some(Samples {
                total: self.0.len(),
                failed: self.0.len() - success,
                average: Duration::try_from_secs_f64(average).unwrap_or(Duration::MAX),
                deviation: Duration::try_from_secs_f64(
                    (sum_squares / success.max(1) as f64).max(0.0).sqrt(),
                )
                .unwrap_or(Duration::MAX),
            }),
        }
    }
}

/// A generation-local view of the observer's results.
#[derive(Debug, Clone, Copy)]
pub struct Snapshot<'a> {
    /// Time at which to evaluate freshness.
    pub now: Instant,
    /// Maximum accepted age of an observation.
    pub max_age: Duration,
    /// Observations indexed by outbound tag.
    pub observations: &'a BTreeMap<String, Observation>,
}

impl Snapshot<'_> {
    fn current(&self, tag: &str) -> Option<&Observation> {
        self.observations.get(tag).filter(|observation| {
            self.now
                .checked_duration_since(observation.observed_at)
                .is_some_and(|age| age <= self.max_age)
        })
    }
}

/// The result of choosing an outbound for a new flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome<'a> {
    /// An eligible group member.
    Member(&'a str),
    /// The explicitly configured fallback.
    Fallback(&'a str),
    /// No eligible member or explicit fallback. The caller must stop routing this flow.
    Unavailable,
}

/// Why an outbound group could not be compiled.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CompileError {
    /// A concrete outbound has an empty or duplicate tag.
    #[error("outbound tags must be nonempty and unique")]
    InvalidOutboundTags,
    /// No usable member could be resolved, or a selector was empty.
    #[error("balancer must resolve at least one member and may not use empty selectors")]
    EmptyMembership,
    /// An exact member tag does not resolve or is repeated.
    #[error("balancer member must name a unique configured outbound")]
    InvalidMember,
    /// The fallback tag does not resolve to a configured outbound.
    #[error("balancer fallback must name a configured outbound")]
    InvalidFallback,
    /// A least-load setting is outside its supported range.
    #[error("least-load tolerance must be between zero and one and baselines must be positive")]
    InvalidThreshold,
    /// A least-load cost is invalid.
    #[error("least-load cost {index} must have a valid pattern and a finite nonnegative value")]
    InvalidCost {
        /// Index of the cost entry in configuration order.
        index: usize,
    },
}

#[derive(Debug)]
struct Member {
    tag: String,
    cost_scale: f64,
}

#[derive(Debug)]
struct Ranked<'a> {
    member: &'a Member,
    score: f64,
    samples: Samples,
}

/// One compiled outbound group. Recompiling a policy starts a fresh rotation.
#[derive(Debug)]
pub struct Balancer {
    members: Vec<Member>,
    strategy: Strategy,
    fallback: Option<String>,
    cursor: AtomicUsize,
}

impl Balancer {
    /// Resolve members and validate settings against the concrete outbound list.
    ///
    /// # Errors
    ///
    /// Returns a compilation error for malformed membership, fallback or strategy settings.
    pub fn compile(
        outbounds: &[String],
        membership: Membership<'_>,
        mut strategy: Strategy,
        fallback: Option<String>,
    ) -> Result<Self, CompileError> {
        let known: HashSet<_> = outbounds.iter().map(String::as_str).collect();
        if known.len() != outbounds.len() || known.contains("") {
            return Err(CompileError::InvalidOutboundTags);
        }
        let tags: Vec<_> = match membership {
            Membership::Members(tags) => {
                let mut seen = HashSet::new();
                for tag in tags {
                    if !known.contains(tag.as_str()) || !seen.insert(tag) {
                        return Err(CompileError::InvalidMember);
                    }
                }
                tags.iter().collect()
            }
            Membership::Selectors(prefixes) => {
                if prefixes.iter().any(String::is_empty) {
                    return Err(CompileError::EmptyMembership);
                }
                outbounds
                    .iter()
                    .filter(|tag| prefixes.iter().any(|prefix| tag.starts_with(prefix)))
                    .collect()
            }
        };
        if tags.is_empty() {
            return Err(CompileError::EmptyMembership);
        }
        if fallback.as_deref().is_some_and(|tag| !known.contains(tag)) {
            return Err(CompileError::InvalidFallback);
        }

        let mut members: Vec<_> = tags
            .into_iter()
            .map(|tag| Member {
                tag: tag.clone(),
                cost_scale: 1.0,
            })
            .collect();
        if let Strategy::LeastLoad(settings) = &mut strategy {
            if !(0.0..=1.0).contains(&settings.tolerance)
                || settings.baselines.contains(&Duration::ZERO)
            {
                return Err(CompileError::InvalidThreshold);
            }
            settings.baselines.sort_unstable();
            apply_costs(&mut members, &settings.costs)?;
        }
        Ok(Self {
            members,
            strategy,
            fallback,
            cursor: AtomicUsize::new(0),
        })
    }

    /// Return the resolved outbound tags in selection order.
    pub fn members(&self) -> impl ExactSizeIterator<Item = &str> {
        self.members.iter().map(|member| member.tag.as_str())
    }

    /// Return the configured strategy without making a selection.
    pub fn strategy(&self) -> &Strategy {
        &self.strategy
    }

    /// Return the explicit fallback tag, when one is configured.
    pub fn fallback(&self) -> Option<&str> {
        self.fallback.as_deref()
    }

    /// Select a member from the supplied observations or use the explicit fallback.
    ///
    /// Call once per new flow. The resulting tag remains pinned for that flow.
    pub fn select(&self, snapshot: Option<Snapshot<'_>>) -> Outcome<'_> {
        self.select_with_health(snapshot, false)
    }

    /// Preserve legacy round-robin health filtering even without a configured backup.
    pub(crate) fn select_for_server(&self, snapshot: Snapshot<'_>) -> Outcome<'_> {
        self.select_with_health(Some(snapshot), self.strategy == Strategy::RoundRobin)
    }

    fn select_with_health(
        &self,
        snapshot: Option<Snapshot<'_>>,
        filter_unhealthy: bool,
    ) -> Outcome<'_> {
        let current = |member: &Member| snapshot.as_ref()?.current(&member.tag);
        let selected = match &self.strategy {
            Strategy::Random | Strategy::RoundRobin => {
                let eligible: Vec<_> = self
                    .members
                    .iter()
                    .filter(|member| {
                        (!filter_unhealthy && self.fallback.is_none())
                            || current(member).is_none_or(|entry| entry.healthy)
                    })
                    .collect();
                if eligible.is_empty() {
                    None
                } else {
                    let index = if self.strategy == Strategy::RoundRobin {
                        self.cursor.fetch_add(1, Ordering::Relaxed) % eligible.len()
                    } else {
                        fastrand::usize(..eligible.len())
                    };
                    Some(eligible[index])
                }
            }
            Strategy::LeastPing => self
                .members
                .iter()
                .filter_map(|member| {
                    let observation = current(member).filter(|entry| entry.healthy)?;
                    Some((member, observation.rtt?))
                })
                .min_by_key(|(_, rtt)| *rtt)
                .map(|(member, _)| member),
            Strategy::LeastLoad(settings) => {
                let ranked = self
                    .members
                    .iter()
                    .filter_map(|member| rank_member(member, current(member)?, settings))
                    .collect();
                least_load(ranked, settings)
            }
            Strategy::Failover => self
                .members
                .iter()
                .find(|member| current(member).is_none_or(|entry| entry.healthy)),
        };
        if let Some(member) = selected {
            Outcome::Member(&member.tag)
        } else {
            self.fallback
                .as_deref()
                .map_or(Outcome::Unavailable, Outcome::Fallback)
        }
    }
}

fn apply_costs(members: &mut [Member], costs: &[Cost]) -> Result<(), CompileError> {
    let patterns = costs
        .iter()
        .enumerate()
        .map(|(index, cost)| {
            if cost.pattern.is_empty() || !cost.value.is_finite() || cost.value < 0.0 {
                return Err(CompileError::InvalidCost { index });
            }
            let pattern = if cost.regexp {
                cost.pattern.clone()
            } else {
                regex::escape(&cost.pattern)
            };
            Regex::new(&pattern).map_err(|_| CompileError::InvalidCost { index })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let number =
        Regex::new(r"[0-9]+(?:\.[0-9]+)?").map_err(|_| CompileError::InvalidCost { index: 0 })?;
    for member in members {
        for (pattern, cost) in patterns.iter().zip(costs) {
            let Some(found) = pattern.find(&member.tag).filter(|found| !found.is_empty()) else {
                continue;
            };
            let value = if cost.value == 0.0 {
                number
                    .find(found.as_str())
                    .and_then(|digits| digits.as_str().parse::<f64>().ok())
                    .filter(|value| value.is_finite())
                    .unwrap_or(1.0)
            } else {
                cost.value
            };
            member.cost_scale = value.sqrt();
            break;
        }
    }
    Ok(())
}

fn rank_member<'a>(
    member: &'a Member,
    observation: &Observation,
    settings: &LeastLoad,
) -> Option<Ranked<'a>> {
    let rtt = observation.rtt?;
    if !observation.healthy || (!settings.max_rtt.is_zero() && rtt >= settings.max_rtt) {
        return None;
    }
    let samples = observation.samples.unwrap_or(Samples {
        total: 0,
        failed: 0,
        average: rtt,
        deviation: rtt,
    });
    if samples.failed > samples.total
        || (samples.total > 0
            && settings.tolerance > 0.0
            && samples.failed as f64 / samples.total as f64 > settings.tolerance)
    {
        return None;
    }
    Some(Ranked {
        member,
        score: samples.deviation.as_secs_f64() * member.cost_scale,
        samples,
    })
}

fn least_load<'a>(mut ranked: Vec<Ranked<'a>>, settings: &LeastLoad) -> Option<&'a Member> {
    if ranked.is_empty() {
        return None;
    }
    ranked.sort_unstable_by(|a, b| {
        a.score
            .total_cmp(&b.score)
            .then_with(|| a.samples.average.cmp(&b.samples.average))
            .then_with(|| a.samples.failed.cmp(&b.samples.failed))
            .then_with(|| b.samples.total.cmp(&a.samples.total))
            .then_with(|| a.member.tag.cmp(&b.member.tag))
    });
    let target = settings.expected.max(1).min(ranked.len());
    let mut count = 0;
    for baseline in &settings.baselines {
        count = ranked.partition_point(|entry| entry.score < baseline.as_secs_f64());
        if count >= target {
            break;
        }
    }
    if settings.baselines.is_empty() || settings.expected > 0 {
        count = count.max(target);
    }
    (count > 0).then(|| ranked[fastrand::usize(..count)].member)
}

#[cfg(test)]
mod tests;
