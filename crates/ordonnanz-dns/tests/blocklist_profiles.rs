//! Built-in blocklist profile acceptance cases (B-04, B-05, B-06).

use ordonnanz_dns::blocklist::{BlockDecision, BlockPolicy, BlockQuery};
use ordonnanz_dns::profiles::{PROFILES, default_policy, ledger, policy_from_profiles, profile};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ProfileCase {
    opt_in: bool,
    block: Vec<String>,
    allow: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct OverrideCase {
    profile: String,
    allow_exact: String,
    name: String,
    decision: String,
}

#[derive(Debug, Deserialize)]
struct Fixture {
    default_profiles: Vec<String>,
    profiles: std::collections::BTreeMap<String, ProfileCase>,
    override_cases: Vec<OverrideCase>,
}

const FIXTURE: &str = include_str!("../../../tests/fixtures/blocklists/profiles.json");

#[allow(clippy::expect_used)]
fn load() -> Fixture {
    serde_json::from_str(FIXTURE).expect("blocklist profiles fixture")
}

#[test]
fn ads_and_tracker_profile_blocks_on_label_boundaries_and_allows_controls() {
    let fixture = load();
    let case = &fixture.profiles["ads-trackers"];
    assert!(!case.opt_in);
    let policy: BlockPolicy = policy_from_profiles(&["ads-trackers"]).expect("policy");
    assert_eq!(policy.categories.len(), 1);
    assert_eq!(policy.categories[0].name, "ads-trackers");
    for name in &case.block {
        match policy.decide(&BlockQuery { name, app: None }) {
            BlockDecision::Block {
                kind,
                category,
                matched,
            } => {
                assert_eq!(kind.as_str(), "nxdomain");
                assert_eq!(category, "ads-trackers", "{name}");
                assert!(
                    name == &matched || name.ends_with(&format!(".{matched}")),
                    "{name} matched {matched}"
                );
            }
            other => panic!("{name} should be blocked, got {other:?}"),
        }
    }
    for name in &case.allow {
        assert_eq!(
            policy.decide(&BlockQuery { name, app: None }),
            BlockDecision::Allow,
            "{name}"
        );
    }
    for override_case in &fixture.override_cases {
        if override_case.profile != "ads-trackers" {
            continue;
        }
        let mut custom = policy.clone();
        custom
            .allow
            .allow_exact
            .insert(override_case.allow_exact.clone());
        let expected_allow = override_case.decision == "allow";
        let decision = custom.decide(&BlockQuery {
            name: &override_case.name,
            app: None,
        });
        assert_eq!(matches!(decision, BlockDecision::Allow), expected_allow);
    }
    let profile = profile("ads-trackers").expect("profile");
    assert!(!profile.opt_in);
    assert!(
        ledger()
            .expect("ledger")
            .sources
            .iter()
            .any(|source| source.id == profile.source)
    );
}

#[test]
fn telemetry_profile_blocks_telemetry_endpoints_and_allows_controls() {
    let fixture = load();
    let case = &fixture.profiles["telemetry"];
    assert!(!case.opt_in);
    let policy = default_policy().expect("default policy");
    let names: Vec<&str> = policy
        .categories
        .iter()
        .map(|category| category.name.as_str())
        .collect();
    assert_eq!(names, fixture.default_profiles);
    for name in &case.block {
        match policy.decide(&BlockQuery { name, app: None }) {
            BlockDecision::Block { category, .. } => {
                assert_eq!(category, "telemetry", "{name}");
            }
            other => panic!("{name} should be blocked, got {other:?}"),
        }
    }
    for name in &case.allow {
        assert_eq!(
            policy.decide(&BlockQuery { name, app: None }),
            BlockDecision::Allow,
            "{name}"
        );
    }
    assert!(
        ledger()
            .expect("ledger")
            .sources
            .iter()
            .any(|source| source.id == "builtin-telemetry")
    );
}

#[test]
fn adult_profile_is_opt_in_and_blocks_only_when_enabled() {
    let fixture = load();
    let case = &fixture.profiles["adult"];
    assert!(case.opt_in);
    let default = default_policy().expect("default");
    let adult = profile("adult").expect("profile");
    assert!(adult.opt_in);
    assert!(
        !default
            .categories
            .iter()
            .any(|category| category.name == "adult"),
        "adult profile must not be enabled by default"
    );
    for name in &case.block {
        assert_eq!(
            default.decide(&BlockQuery { name, app: None }),
            BlockDecision::Allow,
            "default policy must not block adult names: {name}"
        );
    }
    let policy = policy_from_profiles(&["adult"]).expect("adult policy");
    for name in &case.block {
        match policy.decide(&BlockQuery { name, app: None }) {
            BlockDecision::Block { category, .. } => assert_eq!(category, "adult", "{name}"),
            other => panic!("{name} should be blocked when opted in, got {other:?}"),
        }
    }
    for name in &case.allow {
        assert_eq!(
            policy.decide(&BlockQuery { name, app: None }),
            BlockDecision::Allow,
            "false-positive control {name}"
        );
    }
    assert_eq!(PROFILES.iter().filter(|profile| profile.opt_in).count(), 1);
}
