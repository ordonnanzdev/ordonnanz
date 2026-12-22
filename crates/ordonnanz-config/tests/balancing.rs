//! Profile-level coverage of outbound group validation through the public checker.

use ordonnanz_config::{DiagCode, check_str};
use serde_json::{Value, json};

fn profile() -> Value {
    json!({
        "config_version": 1,
        "outbounds": [
            {"type": "vless", "tag": "edge-a"},
            {"type": "vless", "tag": "edge-b"},
            {"type": "vless", "tag": "backup"}
        ],
        "route": {
            "final_balancer": "pool",
            "balancers": [{
                "tag": "pool", "selector": ["edge-"], "fallback": "backup",
                "strategy": "least_load", "settings": {
                    "max_rtt": "1s500ms", "baselines": ["100ms"],
                    "tolerance": 0.1, "costs": [{"match": "^edge-a$", "regexp": true, "value": 2}]
                }
            }],
            "observatory": {
                "mode": "burst", "subject_selector": ["edge-"],
                "probe": {"destination": "https://probe.example.test", "interval": "1m",
                          "sampling": 4, "timeout": "4s", "http_method": "HEAD"}
            }
        }
    })
}

#[test]
fn group_members_and_fallback_are_reachable_in_the_checker() {
    let checked = check_str(&profile().to_string());
    assert!(checked.config.is_some(), "{:?}", checked.diagnostics);
    assert!(
        !checked
            .diagnostics
            .iter()
            .any(|entry| entry.code == DiagCode::Ord3201)
    );
}

#[test]
fn invalid_balancer_targets_and_membership_point_to_their_fields() {
    let mut profile = profile();
    profile["route"]["balancers"][0]["members"] = json!(["edge-a"]);
    profile["route"]["rules"] = json!([{"balancer": "missing"}]);
    let checked = check_str(&profile.to_string());

    assert!(checked.has_errors());
    for pointer in ["/route/balancers/0", "/route/rules/0/balancer"] {
        assert!(checked.diagnostics.iter().any(|entry| {
            entry.code == DiagCode::Ord3110 && entry.pointer == pointer && entry.span.is_some()
        }));
    }
}

#[test]
fn health_based_balancer_requires_covered_members_and_valid_probe_settings() {
    let mut profile = profile();
    profile["route"]["observatory"]["subject_selector"] = json!(["backup"]);
    profile["route"]["observatory"]["probe"]["destination"] =
        json!("https://user:token@probe.example.test");
    profile["route"]["observatory"]["probe"]["timeout"] = json!("0s");
    let checked = check_str(&profile.to_string());

    for pointer in [
        "/route/balancers/0/strategy",
        "/route/observatory/probe/destination",
        "/route/observatory/probe/timeout",
    ] {
        assert!(
            checked
                .diagnostics
                .iter()
                .any(|entry| { entry.pointer == pointer && entry.code == DiagCode::Ord3110 }),
            "{:?}",
            checked.diagnostics
        );
    }
    assert!(
        checked
            .diagnostics
            .iter()
            .all(|entry| !entry.message.contains("user:token"))
    );
}
