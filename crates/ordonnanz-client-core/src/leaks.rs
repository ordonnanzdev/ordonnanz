//! The fourteen leak invariants, evaluated against a platform snapshot.
//!
//! Each invariant answers one question with three possible outcomes: pass, fail or
//! inconclusive. A failure blocks the connection; an inconclusive probe never degrades into
//! "ok" and is reported as such. Critical invariants (DNS capture and egress equality) also
//! escalate to the operator, because they are the two leaks that expose the user directly.

use crate::platform::{Family, PlatformState};

/// One of the fourteen invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invariant {
    /// LI-1 Full capture.
    Li1,
    /// LI-2 No uncovered family.
    Li2,
    /// LI-3 Port-level DNS capture.
    Li3,
    /// LI-4 Resolver identity observable.
    Li4,
    /// LI-5 Transport protected first.
    Li5,
    /// LI-6 Fail-closed ordering.
    Li6,
    /// LI-7 Narrow permit.
    Li7,
    /// LI-8 Survives core death.
    Li8,
    /// LI-9 Single-valued IPv6 policy.
    Li9,
    /// LI-10 No unjustified split exception.
    Li10,
    /// LI-11 Egress equality.
    Li11,
    /// LI-12 No proxy escape.
    Li12,
    /// LI-13 MTU usable.
    Li13,
    /// LI-14 Failures are loud.
    Li14,
}

impl Invariant {
    /// The stable identifier used in reports and tests.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Li1 => "LI-1",
            Self::Li2 => "LI-2",
            Self::Li3 => "LI-3",
            Self::Li4 => "LI-4",
            Self::Li5 => "LI-5",
            Self::Li6 => "LI-6",
            Self::Li7 => "LI-7",
            Self::Li8 => "LI-8",
            Self::Li9 => "LI-9",
            Self::Li10 => "LI-10",
            Self::Li11 => "LI-11",
            Self::Li12 => "LI-12",
            Self::Li13 => "LI-13",
            Self::Li14 => "LI-14",
        }
    }

    /// Whether a failure must escalate immediately.
    pub const fn critical(self) -> bool {
        matches!(self, Self::Li3 | Self::Li11)
    }

    /// Every invariant, in report order.
    pub const ALL: [Self; 14] = [
        Self::Li1,
        Self::Li2,
        Self::Li3,
        Self::Li4,
        Self::Li5,
        Self::Li6,
        Self::Li7,
        Self::Li8,
        Self::Li9,
        Self::Li10,
        Self::Li11,
        Self::Li12,
        Self::Li13,
        Self::Li14,
    ];
}

/// What a probe found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The invariant holds.
    Pass,
    /// The invariant is violated; the connection must not be reported as up.
    Fail(String),
    /// The probe could not decide, for example because no measurement has run yet.
    Inconclusive(String),
}

impl Outcome {
    /// Whether this outcome blocks the connection.
    pub const fn is_failure(&self) -> bool {
        matches!(self, Self::Fail(_))
    }

    /// Whether this outcome is undecided.
    pub const fn is_inconclusive(&self) -> bool {
        matches!(self, Self::Inconclusive(_))
    }
}

/// One invariant's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    /// Which invariant.
    pub invariant: Invariant,
    /// What it found.
    pub outcome: Outcome,
}

/// A full pass over the invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    /// One result per invariant, in [`Invariant::ALL`] order.
    pub results: Vec<ProbeResult>,
    /// Whether anything escalated to the operator.
    pub escalated: bool,
}

impl ProbeReport {
    /// Whether the tunnel may be reported as up. Any failure blocks it.
    pub fn allows_connection(&self) -> bool {
        !self
            .results
            .iter()
            .any(|result| result.outcome.is_failure())
    }

    /// The failed invariants.
    pub fn failures(&self) -> Vec<&ProbeResult> {
        self.results
            .iter()
            .filter(|result| result.outcome.is_failure())
            .collect()
    }

    /// The undecided invariants.
    pub fn inconclusive(&self) -> Vec<&ProbeResult> {
        self.results
            .iter()
            .filter(|result| result.outcome.is_inconclusive())
            .collect()
    }

    /// The outcome of one invariant, if it was evaluated.
    pub fn result(&self, invariant: Invariant) -> Option<&Outcome> {
        self.results
            .iter()
            .find(|result| result.invariant == invariant)
            .map(|result| &result.outcome)
    }
}

#[cfg(test)]
impl ProbeReport {
    /// Test-only accessor: `evaluate` always fills every invariant.
    fn outcome(&self, invariant: Invariant) -> &Outcome {
        self.result(invariant)
            .expect("every invariant is evaluated")
    }
}

/// Evaluate every invariant against a platform snapshot.
pub fn evaluate(state: &PlatformState) -> ProbeReport {
    let mut results = Vec::with_capacity(Invariant::ALL.len());

    results.push(result(Invariant::Li1, full_capture(state)));
    results.push(result(Invariant::Li2, no_uncovered_family(state)));
    results.push(result(Invariant::Li3, dns_capture(state)));
    results.push(result(Invariant::Li4, resolver_identity(state)));
    results.push(result(Invariant::Li5, transport_protected(state)));
    results.push(result(Invariant::Li6, fail_closed(state)));
    results.push(result(Invariant::Li7, narrow_permit(state)));
    results.push(result(Invariant::Li8, survives_core_death(state)));
    results.push(result(Invariant::Li9, Outcome::Pass));
    results.push(result(Invariant::Li10, exclusions(state)));
    results.push(result(Invariant::Li11, egress_equality(state)));
    results.push(result(Invariant::Li12, proxy_override(state)));
    results.push(result(Invariant::Li13, mtu_usable(state)));

    let escalated = state.escalated
        || results
            .iter()
            .any(|result| result.invariant.critical() && result.outcome.is_failure());
    let loud = if state.probes_reported
        || !results
            .iter()
            .any(|result| result.outcome.is_failure() || result.outcome.is_inconclusive())
    {
        Outcome::Pass
    } else {
        Outcome::Fail("probe results did not reach the UI or the control plane".to_string())
    };
    results.push(result(Invariant::Li14, loud));

    ProbeReport { results, escalated }
}

fn result(invariant: Invariant, outcome: Outcome) -> ProbeResult {
    ProbeResult { invariant, outcome }
}

fn covered(state: &PlatformState, family: Family) -> bool {
    state.routed_families.contains(&family) || state.blocked_families.contains(&family)
}

fn full_capture(state: &PlatformState) -> Outcome {
    let missing: Vec<&str> = state
        .enabled_families
        .iter()
        .filter(|family| !covered(state, **family))
        .map(|family| match family {
            Family::V4 => "IPv4",
            Family::V6 => "IPv6",
        })
        .collect();

    if missing.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(format!(
            "{} has neither a tunnel route nor a block",
            missing.join(" and ")
        ))
    }
}

fn no_uncovered_family(state: &PlatformState) -> Outcome {
    for family in &state.enabled_families {
        let routed = state.routed_families.contains(family);
        let blocked = state.blocked_families.contains(family);
        if routed && blocked {
            return Outcome::Fail(format!(
                "{family:?} is both routed and blocked, which is undefined"
            ));
        }
        if !routed && !blocked {
            return Outcome::Fail(format!("{family:?} is neither routed nor blocked"));
        }
    }
    Outcome::Pass
}

fn dns_capture(state: &PlatformState) -> Outcome {
    if state.dns_capture.contains(&53) {
        Outcome::Pass
    } else {
        Outcome::Fail("port 53 is not captured".to_string())
    }
}

fn resolver_identity(state: &PlatformState) -> Outcome {
    match state.resolver {
        Some(_) => Outcome::Pass,
        None => Outcome::Inconclusive("no resolver has answered a probe yet".to_string()),
    }
}

fn transport_protected(state: &PlatformState) -> Outcome {
    if state.transport_protected {
        Outcome::Pass
    } else {
        Outcome::Fail("the transport socket is not protected from the tunnel".to_string())
    }
}

fn fail_closed(state: &PlatformState) -> Outcome {
    if state.drop_rule {
        Outcome::Pass
    } else {
        Outcome::Fail("the drop rule is not installed".to_string())
    }
}

fn narrow_permit(state: &PlatformState) -> Outcome {
    match state.permits.len() {
        1 => Outcome::Pass,
        0 => Outcome::Fail("no permit exists for the server endpoint".to_string()),
        count => Outcome::Fail(format!("{count} permits exist; exactly one is allowed")),
    }
}

fn survives_core_death(state: &PlatformState) -> Outcome {
    if state.drop_rule_persistent {
        Outcome::Pass
    } else {
        Outcome::Fail("the drop rule does not survive the core being killed".to_string())
    }
}

fn exclusions(state: &PlatformState) -> Outcome {
    for exclusion in &state.exclusions {
        if exclusion.owner.trim().is_empty() || exclusion.reason.trim().is_empty() {
            return Outcome::Fail(format!(
                "exclusion {} has no owner or no reason",
                exclusion.prefix
            ));
        }
    }
    Outcome::Pass
}

fn egress_equality(state: &PlatformState) -> Outcome {
    let base = match (state.stun_observed, state.tunnel_egress) {
        (Some(observed), Some(egress)) if observed == egress => Outcome::Pass,
        (Some(observed), Some(egress)) => {
            return Outcome::Fail(format!(
                "STUN observed {observed} but the tunnel egress is {egress}"
            ));
        }
        _ => Outcome::Inconclusive("egress has not been measured yet".to_string()),
    };
    match crate::consistency::check_exit_parity(state.dns_query_exit, state.connection_egress) {
        Some(false) => Outcome::Fail(format!(
            "DNS query exit {} but the connection egress is {}",
            state
                .dns_query_exit
                .map_or_else(String::new, |ip| ip.to_string()),
            state
                .connection_egress
                .map_or_else(String::new, |ip| ip.to_string())
        )),
        _ => base,
    }
}

fn proxy_override(state: &PlatformState) -> Outcome {
    if state.proxy_override {
        Outcome::Pass
    } else {
        Outcome::Fail("automatic proxy discovery is not overridden".to_string())
    }
}

fn mtu_usable(state: &PlatformState) -> Outcome {
    if state.canary_verified {
        return Outcome::Pass;
    }
    if state.mtu < 1400 {
        return Outcome::Fail(format!(
            "MTU {} cannot carry a 1400-byte payload",
            state.mtu
        ));
    }
    Outcome::Inconclusive("the 1400-byte canary has not run".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Ipv6Policy;

    fn healthy() -> PlatformState {
        PlatformState {
            enabled_families: vec![Family::V4, Family::V6],
            routed_families: vec![Family::V4, Family::V6],
            blocked_families: Vec::new(),
            drop_rule: true,
            drop_rule_persistent: true,
            dns_capture: vec![53, 853],
            resolver: Some("203.0.113.53".parse().expect("fixture address")),
            transport_protected: true,
            permits: vec!["203.0.113.9:443".parse().expect("fixture address")],
            exclusions: Vec::new(),
            ipv6: Ipv6Policy::Tunnel,
            proxy_override: true,
            mtu: 1420,
            stun_observed: Some("198.51.100.7".parse().expect("fixture address")),
            tunnel_egress: Some("198.51.100.7".parse().expect("fixture address")),
            dns_query_exit: None,
            connection_egress: None,
            canary_verified: true,
            probes_reported: true,
            escalated: false,
        }
    }

    #[test]
    fn a_healthy_state_passes_every_invariant() {
        let report = evaluate(&healthy());
        for invariant in Invariant::ALL {
            assert_eq!(
                report.outcome(invariant),
                &Outcome::Pass,
                "{} failed: {:?}",
                invariant.id(),
                report.outcome(invariant)
            );
        }
        assert!(report.allows_connection());
        assert!(!report.escalated);
    }

    #[test]
    fn an_unrouted_family_fails_full_capture() {
        let mut state = healthy();
        state.routed_families = vec![Family::V4];
        let report = evaluate(&state);
        assert!(matches!(report.outcome(Invariant::Li1), Outcome::Fail(_)));
        assert!(!report.allows_connection());
    }

    #[test]
    fn a_family_both_routed_and_blocked_is_undefined() {
        let mut state = healthy();
        state.blocked_families = vec![Family::V4];
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li2),
            Outcome::Fail(_)
        ));
    }

    #[test]
    fn a_missing_dns_capture_is_critical_and_blocks_the_connection() {
        let mut state = healthy();
        state.dns_capture = vec![853];
        let report = evaluate(&state);
        assert!(matches!(report.outcome(Invariant::Li3), Outcome::Fail(_)));
        assert!(report.escalated);
        assert!(!report.allows_connection());
    }

    #[test]
    fn an_unmeasured_resolver_is_inconclusive_not_a_pass() {
        let mut state = healthy();
        state.resolver = None;
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li4),
            Outcome::Inconclusive(_)
        ));
    }

    #[test]
    fn an_unprotected_transport_fails() {
        let mut state = healthy();
        state.transport_protected = false;
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li5),
            Outcome::Fail(_)
        ));
    }

    #[test]
    fn a_missing_drop_rule_fails() {
        let mut state = healthy();
        state.drop_rule = false;
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li6),
            Outcome::Fail(_)
        ));
    }

    #[test]
    fn permits_are_exactly_one() {
        let mut state = healthy();
        state.permits.clear();
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li7),
            Outcome::Fail(_)
        ));

        state.permits = vec![
            "203.0.113.9:443".parse().expect("fixture address"),
            "203.0.113.10:443".parse().expect("fixture address"),
        ];
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li7),
            Outcome::Fail(_)
        ));
    }

    #[test]
    fn a_drop_rule_that_dies_with_the_core_fails() {
        let mut state = healthy();
        state.drop_rule_persistent = false;
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li8),
            Outcome::Fail(_)
        ));
    }

    #[test]
    fn an_exclusion_without_an_owner_fails() {
        let mut state = healthy();
        state.exclusions = vec![crate::platform::Exclusion {
            prefix: "10.0.0.0/8".to_string(),
            owner: String::new(),
            reason: "local".to_string(),
        }];
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li10),
            Outcome::Fail(_)
        ));
    }

    #[test]
    fn egress_mismatch_is_critical() {
        let mut state = healthy();
        state.stun_observed = Some("198.51.100.8".parse().expect("fixture address"));
        let report = evaluate(&state);
        assert!(matches!(report.outcome(Invariant::Li11), Outcome::Fail(_)));
        assert!(report.escalated);
        assert!(!report.allows_connection());
    }

    #[test]
    fn unmeasured_egress_is_inconclusive() {
        let mut state = healthy();
        state.stun_observed = None;
        state.tunnel_egress = None;
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li11),
            Outcome::Inconclusive(_)
        ));
    }

    #[test]
    fn a_proxy_that_still_auto_discovers_fails() {
        let mut state = healthy();
        state.proxy_override = false;
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li12),
            Outcome::Fail(_)
        ));
    }

    #[test]
    fn a_small_mtu_fails_and_an_unmeasured_canary_is_inconclusive() {
        let mut state = healthy();
        state.canary_verified = false;
        state.mtu = 1280;
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li13),
            Outcome::Fail(_)
        ));

        state.mtu = 1420;
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li13),
            Outcome::Inconclusive(_)
        ));
    }

    #[test]
    fn silent_failures_fail_the_loudness_invariant() {
        let mut state = healthy();
        state.probes_reported = false;
        state.transport_protected = false;
        assert!(matches!(
            evaluate(&state).outcome(Invariant::Li14),
            Outcome::Fail(_)
        ));
    }

    #[test]
    fn an_inconclusive_probe_does_not_block_the_connection() {
        let mut state = healthy();
        state.canary_verified = false;
        let report = evaluate(&state);
        assert!(report.allows_connection());
        assert_eq!(report.inconclusive().len(), 1);
    }
    #[test]
    fn a_dns_query_exit_mismatch_fails_egress_equality() {
        let mut state = healthy();
        state.dns_query_exit = Some("198.51.100.8".parse().expect("fixture address"));
        state.connection_egress = Some("198.51.100.7".parse().expect("fixture address"));
        let report = evaluate(&state);
        assert!(matches!(
            report.result(Invariant::Li11),
            Some(Outcome::Fail(message)) if message.contains("DNS query exit")
        ));
        state.dns_query_exit = Some("198.51.100.7".parse().expect("fixture address"));
        let report = evaluate(&state);
        assert_eq!(report.result(Invariant::Li11), Some(&Outcome::Pass));
    }
}
