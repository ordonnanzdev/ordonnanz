//! The fixture corpus is the specification: a fixture that stops producing its expected
//! codes fails as loudly as a missed error.

use ordonnanz_config::{DiagCode, Severity, check_str};

const MINIMAL: &str = include_str!("../../../tests/fixtures/configs/valid/minimal.json");
const BYPASS_IRAN: &str = include_str!("../../../tests/fixtures/configs/valid/bypass-iran.json");
const HANDWRITTEN: &str = include_str!("../../../tests/fixtures/configs/valid/handwritten.ordn");
const ROUTING: &str = include_str!("../../../tests/fixtures/configs/valid/routing.json");
const ROUTING_EXTERNAL: &str =
    include_str!("../../../tests/fixtures/configs/valid/routing-external.json");
const LEAK_CLEAN_LOCAL_DNS: &str =
    include_str!("../../../tests/fixtures/configs/valid/leak-clean-local-dns.json");
const LEAK_CLEAN_NO_DNS: &str =
    include_str!("../../../tests/fixtures/configs/valid/leak-clean-no-dns.json");
const LEAK_CLEAN_SPLIT_DNS: &str =
    include_str!("../../../tests/fixtures/configs/valid/leak-clean-split-dns.json");
const LEAK_CLEAN_TUNNEL_RESOLVER: &str =
    include_str!("../../../tests/fixtures/configs/valid/leak-clean-tunnel-resolver.json");
const LEAK_LOCAL_RESOLVER_TUNNELED: &str =
    include_str!("../../../tests/fixtures/configs/invalid/leak-local-resolver-tunneled.json");
const UNCAPTURED_IPV4: &str =
    include_str!("../../../tests/fixtures/configs/invalid/uncaptured-ipv4.json");
const TUN_WITHOUT_TUNNEL: &str =
    include_str!("../../../tests/fixtures/configs/invalid/tun-without-tunnel.json");
const IPV6_CAPTURED: &str =
    include_str!("../../../tests/fixtures/configs/valid/ipv6-captured.json");
const LEAK_SUFFIX: &str =
    include_str!("../../../tests/fixtures/configs/invalid/leak-tunneled-resolver-suffix.json");
const LEAK_EXACT: &str =
    include_str!("../../../tests/fixtures/configs/invalid/leak-tunneled-resolver-exact.json");
const UNCAPTURED_IPV6: &str =
    include_str!("../../../tests/fixtures/configs/invalid/uncaptured-ipv6.json");
const DANGLING_OUTBOUND: &str =
    include_str!("../../../tests/fixtures/configs/invalid/dangling-outbound.json");
const UNSUPPORTED_VERSION: &str =
    include_str!("../../../tests/fixtures/configs/invalid/unsupported-version.json");
const UNKNOWN_FIELD: &str =
    include_str!("../../../tests/fixtures/configs/invalid/unknown-field.json");
const WRONG_TYPE: &str = include_str!("../../../tests/fixtures/configs/invalid/wrong-type.json");
const DETOUR_CYCLE: &str =
    include_str!("../../../tests/fixtures/configs/invalid/detour-cycle.json");
const DUPLICATE_KEY: &str =
    include_str!("../../../tests/fixtures/configs/invalid/duplicate-key.ordn");
const UNTERMINATED: &str =
    include_str!("../../../tests/fixtures/configs/invalid/unterminated-string.ordn");
const SHADOWED_RULE: &str =
    include_str!("../../../tests/fixtures/configs/invalid/shadowed-rule.json");
const UNSATISFIABLE_RULE: &str =
    include_str!("../../../tests/fixtures/configs/invalid/unsatisfiable-rule.json");
const INVALID_ROUTE_MATCHERS: &str =
    include_str!("../../../tests/fixtures/configs/invalid/invalid-route-matchers.json");

fn codes(raw: &str) -> Vec<DiagCode> {
    check_str(raw)
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code)
        .collect()
}

#[test]
fn valid_fixtures_produce_no_diagnostics() {
    for (name, raw) in [
        ("minimal", MINIMAL),
        ("bypass-iran", BYPASS_IRAN),
        ("handwritten", HANDWRITTEN),
        ("routing", ROUTING),
        ("routing-external", ROUTING_EXTERNAL),
        ("leak-clean-local-dns", LEAK_CLEAN_LOCAL_DNS),
        ("leak-clean-no-dns", LEAK_CLEAN_NO_DNS),
        ("leak-clean-split-dns", LEAK_CLEAN_SPLIT_DNS),
        ("leak-clean-tunnel-resolver", LEAK_CLEAN_TUNNEL_RESOLVER),
        ("ipv6-captured", IPV6_CAPTURED),
    ] {
        let checked = check_str(raw);
        assert!(
            checked.diagnostics.is_empty(),
            "{name} must be clean, got {:?}",
            checked.diagnostics
        );
        assert!(checked.config.is_some(), "{name} must validate");
    }
}

#[test]
fn dangling_outbound_reports_ord3105() {
    assert_eq!(codes(DANGLING_OUTBOUND), vec![DiagCode::Ord3105]);
}

#[test]
fn unsupported_version_reports_ord2003() {
    assert_eq!(codes(UNSUPPORTED_VERSION), vec![DiagCode::Ord2003]);
}

#[test]
fn unknown_field_is_a_warning_ord2001() {
    let checked = check_str(UNKNOWN_FIELD);
    assert_eq!(codes(UNKNOWN_FIELD), vec![DiagCode::Ord2001]);
    assert_eq!(checked.diagnostics[0].severity, Severity::Warning);
}

#[test]
fn wrong_type_reports_ord2007() {
    assert_eq!(codes(WRONG_TYPE), vec![DiagCode::Ord2007]);
}

#[test]
fn detour_cycle_reports_ord3108() {
    assert_eq!(codes(DETOUR_CYCLE), vec![DiagCode::Ord3108]);
}

#[test]
fn duplicate_key_reports_ord1002_and_carries_a_fix() {
    let checked = check_str(DUPLICATE_KEY);
    assert_eq!(codes(DUPLICATE_KEY), vec![DiagCode::Ord1002]);
    assert!(!checked.diagnostics[0].fixes.is_empty());
}

#[test]
fn unterminated_string_reports_ord1005_and_carries_a_fix() {
    let checked = check_str(UNTERMINATED);
    assert_eq!(codes(UNTERMINATED), vec![DiagCode::Ord1005]);
    assert!(!checked.diagnostics[0].fixes.is_empty());
}

#[test]
fn a_direct_rule_with_a_tunneled_resolver_reports_ord5201() {
    assert_eq!(codes(LEAK_SUFFIX), vec![DiagCode::Ord5201]);
    assert_eq!(codes(LEAK_EXACT), vec![DiagCode::Ord5201]);
}

#[test]
fn an_uncaptured_family_reports_ord5302() {
    assert_eq!(codes(UNCAPTURED_IPV6), vec![DiagCode::Ord5302]);
}

#[test]
fn a_tunneled_rule_with_a_physical_resolver_reports_ord5202() {
    assert_eq!(codes(LEAK_LOCAL_RESOLVER_TUNNELED), vec![DiagCode::Ord5202]);
}

#[test]
fn an_uncaptured_ipv4_family_reports_ord5301() {
    assert_eq!(codes(UNCAPTURED_IPV4), vec![DiagCode::Ord5301]);
}

#[test]
fn a_tun_without_a_tunnel_outbound_reports_ord5303() {
    assert_eq!(codes(TUN_WITHOUT_TUNNEL), vec![DiagCode::Ord5303]);
}

#[test]
fn a_shadowed_rule_reports_ord4102() {
    let checked = check_str(SHADOWED_RULE);
    assert_eq!(codes(SHADOWED_RULE), vec![DiagCode::Ord4102]);
    let diagnostic = &checked.diagnostics[0];
    assert_eq!(diagnostic.severity, Severity::Warning);
    assert_eq!(diagnostic.pointer, "/route/rules/1");
    assert!(
        diagnostic
            .message
            .contains("rule 0 (domain_suffix \".com\")"),
        "{}",
        diagnostic.message
    );
    assert!(diagnostic.span.is_some());
}

#[test]
fn an_unsatisfiable_rule_reports_ord4104() {
    let checked = check_str(UNSATISFIABLE_RULE);
    assert_eq!(codes(UNSATISFIABLE_RULE), vec![DiagCode::Ord4104]);
    let diagnostic = &checked.diagnostics[0];
    assert_eq!(diagnostic.severity, Severity::Warning);
    assert_eq!(diagnostic.pointer, "/route/rules/0");
    assert!(
        diagnostic
            .message
            .contains("protocol: http with network: udp"),
        "{}",
        diagnostic.message
    );
}

#[test]
fn invalid_route_matchers_report_ord3104() {
    let checked = check_str(INVALID_ROUTE_MATCHERS);
    assert_eq!(
        codes(INVALID_ROUTE_MATCHERS),
        vec![DiagCode::Ord3104, DiagCode::Ord3104]
    );
    let pointers: Vec<_> = checked
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.pointer.as_str())
        .collect();
    assert_eq!(
        pointers,
        ["/route/rules/0/domain_regex/0", "/route/rules/0/ip_cidr/0"]
    );
}

#[test]
fn report_is_byte_identical_across_runs() {
    let first = serde_json::to_string(&check_str(DANGLING_OUTBOUND).diagnostics)
        .expect("diagnostics serialize");
    let second = serde_json::to_string(&check_str(DANGLING_OUTBOUND).diagnostics)
        .expect("diagnostics serialize");
    assert_eq!(first, second);
}

fn apply_first_fix(source: &str, fix: &ordonnanz_config::Fix) -> String {
    let mut repaired = source.to_string();
    for edit in fix.edits.iter().rev() {
        let start = edit.span.start as usize;
        let end = edit.span.end as usize;
        repaired.replace_range(start..end, &edit.text);
    }
    repaired
}

#[test]
fn applying_the_offered_fix_removes_the_syntax_diagnostic() {
    let duplicate = check_str(DUPLICATE_KEY);
    let fix = duplicate.diagnostics[0]
        .fixes
        .first()
        .expect("duplicate key offers a repair");
    let repaired = apply_first_fix(DUPLICATE_KEY, fix);
    assert!(
        !codes(&repaired).contains(&DiagCode::Ord1002),
        "repaired: {repaired}"
    );
    assert!(
        check_str(&repaired).config.is_some(),
        "repaired: {repaired}"
    );

    // A repair fixes the defect it reports, not every downstream consequence: closing the
    // string can reveal a missing brace that the string had swallowed.
    let unterminated = check_str(UNTERMINATED);
    let fix = unterminated.diagnostics[0]
        .fixes
        .first()
        .expect("unterminated string offers a repair");
    let repaired = apply_first_fix(UNTERMINATED, fix);
    assert!(
        !codes(&repaired).contains(&DiagCode::Ord1005),
        "repaired: {repaired}"
    );
}

#[test]
fn shipped_templates_validate() {
    for entry in ordonnanz_config::TEMPLATES {
        let checked = check_str(entry.body);
        assert!(
            checked.diagnostics.is_empty(),
            "template {}: {:?}",
            entry.name,
            checked.diagnostics
        );
        assert!(
            checked.config.is_some(),
            "template {} must validate",
            entry.name
        );
    }
}

#[test]
fn shipped_templates_are_canonical() {
    for entry in ordonnanz_config::TEMPLATES {
        assert!(
            ordonnanz_config::is_formatted(entry.body).expect("template parses"),
            "template {} is not formatted",
            entry.name
        );
    }
}
