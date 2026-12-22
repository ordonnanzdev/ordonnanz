//! Portable policy syntax, round trips and fail-closed profile validation.

use ordonnanz_config::{DiagCode, PostQuantumPolicy, check_str, load_str};

const LEGACY: &str = r#"{"config_version":1}"#;
const WARN: &str = r#"{"config_version":1,"security":{"post_quantum_policy":"warn"}}"#;
const REQUIRE: &str = r#"{"config_version":1,"security":{"post_quantum_policy":"require"}}"#;

#[test]
fn omitted_policy_and_explicit_warn_both_load() {
    let legacy = load_str(LEGACY).expect("existing profile");
    let legacy = serde_json::to_value(legacy.config()).expect("serialized profile");
    assert!(legacy.get("security").is_none());

    let warn = load_str(WARN).expect("warn profile");
    assert_eq!(
        warn.config()
            .security
            .map(|security| security.post_quantum_policy),
        Some(PostQuantumPolicy::Warn)
    );
    let serialized = serde_json::to_value(warn.config()).expect("serialized profile");
    assert_eq!(serialized["security"]["post_quantum_policy"], "warn");
}

#[test]
fn strict_policy_is_preserved_for_runtime_enforcement() {
    let profile = load_str(REQUIRE).expect("strict policy parses and validates");
    let serialized = serde_json::to_value(profile.config()).expect("serialized profile");
    assert_eq!(serialized["security"]["post_quantum_policy"], "require");
    assert!(profile.config().requires_hybrid_key_exchange());
}

#[test]
fn present_security_section_rejects_malformed_or_misspelled_policy() {
    for security in [
        "null",
        "{}",
        r#"{"post_quantum_policy":null}"#,
        r#"{"post_quantum_policy":"strict"}"#,
        r#"{"post_quantum_polcy":"require"}"#,
    ] {
        let profile = format!(r#"{{"config_version":1,"security":{security}}}"#);
        let result = check_str(&profile);
        assert!(result.config.is_none(), "accepted {security}");
        assert_eq!(
            result.diagnostics.first().expect("shape diagnostic").code,
            DiagCode::Ord2007
        );
    }
}
