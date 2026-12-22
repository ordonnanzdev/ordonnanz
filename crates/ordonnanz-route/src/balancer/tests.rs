//! Selection tests use synthetic observations and assert the resulting outbound.

use super::*;

fn tags(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

fn group(strategy: Strategy, fallback: Option<&str>) -> Balancer {
    Balancer::compile(
        &tags(&["east", "west", "backup"]),
        Membership::Members(&tags(&["east", "west"])),
        strategy,
        fallback.map(str::to_string),
    )
    .unwrap()
}

fn observed(now: Instant, healthy: bool, millis: u64) -> Observation {
    Observation {
        observed_at: now,
        healthy,
        rtt: Some(Duration::from_millis(millis)),
        samples: None,
    }
}

fn snapshot(now: Instant, observations: &BTreeMap<String, Observation>) -> Option<Snapshot<'_>> {
    Some(Snapshot {
        now,
        max_age: Duration::from_secs(10),
        observations,
    })
}

#[test]
fn overlapping_prefixes_preserve_outbound_order_without_duplicates() {
    let group = Balancer::compile(
        &tags(&["east-b", "backup", "east-a", "other"]),
        Membership::Selectors(&tags(&["east-a", "east-"])),
        Strategy::RoundRobin,
        None,
    )
    .unwrap();

    assert_eq!(group.members().collect::<Vec<_>>(), ["east-b", "east-a"]);
    assert_eq!(group.select(None), Outcome::Member("east-b"));
    assert_eq!(group.select(None), Outcome::Member("east-a"));
    assert_eq!(group.select(None), Outcome::Member("east-b"));
}

#[test]
fn empty_selector_and_group_fallback_are_rejected() {
    let outbounds = tags(&["east"]);
    assert_eq!(
        Balancer::compile(
            &outbounds,
            Membership::Selectors(&tags(&[""])),
            Strategy::Random,
            None,
        )
        .unwrap_err(),
        CompileError::EmptyMembership
    );
    assert_eq!(
        Balancer::compile(
            &outbounds,
            Membership::Members(&outbounds),
            Strategy::Random,
            Some("another-group".to_string()),
        )
        .unwrap_err(),
        CompileError::InvalidFallback
    );
}

#[test]
fn random_uses_only_the_eligible_member_then_the_explicit_fallback() {
    let group = group(Strategy::Random, Some("backup"));
    let now = Instant::now();
    let mut observations = BTreeMap::from([("east".to_string(), observed(now, false, 1))]);

    assert_eq!(
        group.select(snapshot(now, &observations)),
        Outcome::Member("west")
    );

    observations.insert("west".to_string(), observed(now, false, 1));
    assert_eq!(
        group.select(snapshot(now, &observations)),
        Outcome::Fallback("backup")
    );
}

#[test]
fn least_ping_ignores_stale_data_and_recovers_after_a_fresh_probe() {
    let group = group(Strategy::LeastPing, None);
    let earlier = Instant::now();
    let now = earlier + Duration::from_secs(11);
    let mut observations = BTreeMap::from([
        ("east".to_string(), observed(earlier, true, 5)),
        ("west".to_string(), observed(now, false, 10)),
    ]);

    assert_eq!(
        group.select(snapshot(now, &observations)),
        Outcome::Unavailable
    );

    observations.insert("west".to_string(), observed(now, true, 10));
    assert_eq!(
        group.select(snapshot(now, &observations)),
        Outcome::Member("west")
    );

    observations.insert("east".to_string(), observed(now, true, 5));
    assert_eq!(
        group.select(snapshot(now, &observations)),
        Outcome::Member("east")
    );
}

#[test]
fn least_load_applies_regex_costs_and_exclusive_baselines() {
    let group = group(
        Strategy::LeastLoad(LeastLoad {
            baselines: vec![Duration::from_millis(10)],
            costs: vec![Cost {
                pattern: "^east$".to_string(),
                regexp: true,
                value: 4.0,
            }],
            ..LeastLoad::default()
        }),
        Some("backup"),
    );
    let now = Instant::now();
    let mut observations = BTreeMap::from([
        ("east".to_string(), observed(now, true, 5)),
        ("west".to_string(), observed(now, true, 9)),
    ]);

    assert_eq!(
        group.select(snapshot(now, &observations)),
        Outcome::Member("west")
    );

    observations.insert("west".to_string(), observed(now, true, 10));
    assert_eq!(
        group.select(snapshot(now, &observations)),
        Outcome::Fallback("backup")
    );
}

#[test]
fn least_load_rejects_high_failure_rate_and_rtt_at_the_limit() {
    let group = group(
        Strategy::LeastLoad(LeastLoad {
            tolerance: 0.25,
            max_rtt: Duration::from_millis(20),
            ..LeastLoad::default()
        }),
        None,
    );
    let now = Instant::now();
    let mut east = observed(now, true, 10);
    east.samples = Some(Samples {
        total: 4,
        failed: 2,
        average: Duration::from_millis(10),
        deviation: Duration::ZERO,
    });
    let observations = BTreeMap::from([
        ("east".to_string(), east),
        ("west".to_string(), observed(now, true, 20)),
    ]);

    assert_eq!(
        group.select(snapshot(now, &observations)),
        Outcome::Unavailable
    );
}

#[test]
fn least_load_with_expected_members_can_select_above_the_last_baseline() {
    let group = group(
        Strategy::LeastLoad(LeastLoad {
            expected: 1,
            baselines: vec![Duration::from_millis(5)],
            ..LeastLoad::default()
        }),
        Some("backup"),
    );
    let now = Instant::now();
    let observations = BTreeMap::from([
        ("east".to_string(), observed(now, true, 12)),
        ("west".to_string(), observed(now, true, 10)),
    ]);

    assert_eq!(
        group.select(snapshot(now, &observations)),
        Outcome::Member("west")
    );
}

#[test]
fn failover_prefers_the_first_member_again_after_recovery() {
    let group = group(Strategy::Failover, None);
    let now = Instant::now();
    let mut observations = BTreeMap::from([
        ("east".to_string(), observed(now, false, 1)),
        ("west".to_string(), observed(now, true, 1)),
    ]);
    assert_eq!(
        group.select(snapshot(now, &observations)),
        Outcome::Member("west")
    );

    observations.insert("east".to_string(), observed(now, true, 10));
    assert_eq!(
        group.select(snapshot(now, &observations)),
        Outcome::Member("east")
    );
}
