//! `ordonnanz explain` renders the same decision the engine would take, so the trace and the
//! data plane cannot disagree.

use std::process::Command;

use serde_json::Value;

fn fixture() -> String {
    format!(
        "{}/../../tests/fixtures/configs/valid/routing.json",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn explain(extra: &[&str]) -> Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ordonnanz"));
    command.arg("explain").arg(fixture());
    command.args(extra);
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("explain runs: {error}"));
    assert!(
        output.status.success(),
        "explain failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("explain prints JSON: {error}"))
}

#[test]
fn a_suffix_rule_wins_in_the_domain_stage() {
    let report = explain(&["--domain", "cdn.example.ir", "--port", "443"]);
    assert_eq!(report["decision"]["outbound"], "direct");
    assert_eq!(report["decision"]["matched_rule"], 0);
    assert_eq!(report["decision"]["stage"], "domain");

    // The trace is the engine's own record and agrees with the summary.
    let trace = &report["trace"];
    assert_eq!(trace["version"], 1);
    assert_eq!(trace["decision"]["action"], "route");
    assert_eq!(trace["decision"]["outbound"], "direct");
    assert_eq!(trace["decision"]["rule"], 0);
    assert_eq!(trace["decision"]["stage"], "domain");
    assert_eq!(trace["decision"]["final"], false);
    assert_eq!(trace["flow"]["domain"], "cdn.example.ir");
    assert_eq!(trace["flow"]["network"], "tcp");
    assert!(
        trace["matches"]
            .as_array()
            .is_some_and(|matches| !matches.is_empty())
    );
}

#[test]
fn an_unmatched_flow_trace_marks_the_final_decision() {
    let report = explain(&["--domain", "example.net"]);
    let trace = &report["trace"];
    assert_eq!(trace["decision"]["outbound"], "proxy");
    assert_eq!(trace["decision"]["final"], true);
    assert!(trace["decision"]["rule"].is_null());
    assert_eq!(trace["decision"]["stage"], "final");
}

#[test]
fn an_exact_domain_rule_is_found() {
    let report = explain(&["--domain", "api.example.com"]);
    assert_eq!(report["decision"]["outbound"], "proxy");
    assert_eq!(report["decision"]["matched_rule"], 1);
}

#[test]
fn an_address_is_decided_in_the_ip_stage() {
    let report = explain(&["--ip", "203.0.113.9", "--port", "53", "--network", "udp"]);
    assert_eq!(report["decision"]["outbound"], "direct");
    assert_eq!(report["decision"]["matched_rule"], 2);
    assert_eq!(report["decision"]["stage"], "ip");
}

#[test]
fn an_unmatched_flow_reports_the_final_outbound() {
    let report = explain(&["--domain", "example.net"]);
    assert_eq!(report["decision"]["outbound"], "proxy");
    assert_eq!(report["decision"]["matched_rule"], Value::Null);
    assert_eq!(report["decision"]["stage"], "final");
    assert_eq!(report["decision"]["final"], "proxy");
}

fn ruleset_directory() -> String {
    format!(
        "{}/../../tests/fixtures/rulesets",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn external_fixture() -> String {
    format!(
        "{}/../../tests/fixtures/configs/valid/routing-external.json",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn explain_external(extra: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ordonnanz"));
    command
        .arg("explain")
        .arg(external_fixture())
        .arg("--rule-sets");
    command.arg(ruleset_directory());
    command.args(extra);
    command
        .output()
        .unwrap_or_else(|error| panic!("explain runs: {error}"))
}

#[test]
fn a_geosite_tag_routes_after_loading_the_catalog() {
    let output = explain_external(&["--domain", "cdn.example.ir"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(report["decision"]["outbound"], "direct");
    assert_eq!(report["decision"]["matched_rule"], 0);
    assert_eq!(report["decision"]["stage"], "domain");
}

#[test]
fn a_geoip_tag_routes_after_loading_the_catalog() {
    let output = explain_external(&["--ip", "5.22.1.1", "--port", "443"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(report["decision"]["outbound"], "direct");
    assert_eq!(report["decision"]["stage"], "ip");
}

#[test]
fn a_tag_without_a_catalog_fails_with_an_actionable_message() {
    let output = Command::new(env!("CARGO_BIN_EXE_ordonnanz"))
        .args(["explain", &external_fixture(), "--domain", "cdn.example.ir"])
        .output()
        .unwrap_or_else(|error| panic!("explain runs: {error}"));
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("rule-set `ir`"), "stderr: {stderr}");
    assert!(stderr.contains("--rule-sets"), "stderr: {stderr}");
}

#[test]
fn traces_match_the_committed_fixtures_byte_for_byte() {
    let cases: [(&str, &[&str]); 2] = [
        (
            "routing-domain.json",
            &["--domain", "api.example.com", "--port", "443"],
        ),
        (
            "routing-ip.json",
            &["--ip", "203.0.113.9", "--port", "53", "--network", "udp"],
        ),
    ];
    for (name, args) in cases {
        let expected_path = format!(
            "{}/../../tests/fixtures/traces/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let expected = std::fs::read_to_string(&expected_path)
            .unwrap_or_else(|error| panic!("read {expected_path}: {error}"));
        let output = Command::new(env!("CARGO_BIN_EXE_ordonnanz"))
            .arg("explain")
            .arg(fixture())
            .args(args)
            .output()
            .unwrap_or_else(|error| panic!("explain runs: {error}"));
        assert!(
            output.status.success(),
            "explain failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            expected,
            "trace fixture {name} drifted; regenerate with the explain command the fixture names"
        );
    }
}

#[test]
fn bypass_probe_fixture_routes_through_the_audited_rules() {
    let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
    let profile = format!("{root}/tests/fixtures/configs/valid/bypass-iran.json");
    let rulesets = format!("{root}/tests/fixtures/rulesets");
    let raw = std::fs::read_to_string(format!("{root}/tests/fixtures/rulesets/bypass-probes.json"))
        .expect("read bypass probes");
    let fixture: Value = serde_json::from_str(&raw).expect("bypass probes JSON");
    let cases = fixture["cases"].as_array().expect("cases");
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let mut command = Command::new(env!("CARGO_BIN_EXE_ordonnanz"));
        command
            .arg("explain")
            .arg(&profile)
            .arg("--rule-sets")
            .arg(&rulesets);
        if let Some(domain) = case["query"]["domain"].as_str() {
            command.args(["--domain", domain]);
        }
        if let Some(ip) = case["query"]["ip"].as_str() {
            command.args(["--ip", ip]);
        }
        if let Some(port) = case["query"]["port"].as_u64() {
            command.args(["--port", &port.to_string()]);
        }
        let output = command.output().expect("explain runs");
        assert!(
            output.status.success(),
            "case {name} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).expect("report JSON");
        assert_eq!(
            report["decision"]["outbound"], case["expect_outbound"],
            "case {name}: outbound"
        );
        assert_eq!(
            report["decision"]["matched_rule"], case["expect_rule"],
            "case {name}: rule"
        );
    }
}

#[test]
fn balancer_explain_keeps_rule_index_and_does_not_invent_live_health() {
    let path = format!(
        "{}/../../tests/fixtures/configs/valid/balancing.ordn",
        env!("CARGO_MANIFEST_DIR")
    );
    let run = |tag: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_ordonnanz"))
            .args([
                "explain",
                &path,
                "--domain",
                "traffic.example.test",
                "--inbound",
                tag,
            ])
            .output()
            .expect("explain runs");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).expect("explain prints JSON")
    };

    let balanced = run("local");
    let group = &balanced["decision"]["balancer"];
    assert_eq!(balanced["decision"]["matched_rule"], 1);
    assert!(balanced["decision"]["outbound"].is_null());
    assert_eq!(group["tag"], "pool");
    assert_eq!(group["members"], serde_json::json!(["edge-a", "edge-b"]));
    assert_eq!(group["health"], "unknown");
    assert_eq!(group["fallback"], "backup");
    assert_eq!(balanced["policy_trace"]["decision"]["balancer"], "pool");

    let single = run("other");
    assert_eq!(single["decision"]["outbound"], "direct");
    assert_eq!(single["trace"]["decision"]["rule"], 0);
}
