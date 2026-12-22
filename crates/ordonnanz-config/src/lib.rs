//! The configuration language: typed model, lossless parser, validation and generated
//! schema.
//!
//! Invariants: parsing and validation do no file reading, no network access and no clock
//! access, so the same bytes produce the same diagnostics on every machine.
//!
//! The canonical format is JSON with comments (`docs/adr/0003-config-format.md`). The
//! parser keeps a span for every node, so a diagnostic, a quick fix and an editor
//! annotation all point at the same bytes.

pub mod cst;

mod balancer;
mod bypass;
pub mod canonical;
pub mod compat;
mod diagnostic;
mod format;
mod freshness;
mod leaks;
mod load;
mod migrate;
mod model;
pub mod parser;
mod posture;
mod route_analysis;
mod schema;
mod schema_check;
mod share_link;
mod validate;

pub use balancer::{
    BalancerConfig, BalancerConfigError, BalancerStrategy, BurstProbe, LeastLoadConfig,
    ObservatoryConfig, OutboundCost, parse_duration,
};
pub use bypass::{
    AuditedRule, BYPASS_DNS_SUFFIX, BYPASS_FINAL_OUTBOUND, SET_PROVENANCE, SetProvenance,
    audited_bypass_rules, render_bypass_audit,
};
pub use canonical::{
    CanonicalConfig, CanonicalDnsServer, Credential, DnsPolicy, Endpoint, EndpointAddr,
    EndpointHost, FormatId, Multiplex, Provenance, RealityParams, RoutePolicy, Security,
    SourceMeta, TlsParams, Transport, UdpMode,
};
pub use compat::{CompatError, import_singbox, import_wg_quick, import_xray};
pub use cst::{Node, Span, line_column, resolve};
pub use diagnostic::{DiagCode, DiagLayer, Diagnostic, Fix, Severity, TextEdit, sort_diagnostics};
pub use format::{format_source, is_formatted};
pub use freshness::check_rule_sets;
pub use leaks::analyze as analyze_leaks;
pub use load::{Checked, ConfigError, check_str, load_str, span_for};
pub use migrate::{MigrateError, Migration, UNVERSIONED, apply, migrate, plan};
pub use model::{
    DIRECT_OUTBOUND, DnsConfig, DnsRule, DnsServer, Inbound, InboundKind, LogConfig, LogLevel,
    Network, Outbound, OutboundKind, PostQuantumPolicy, REJECT_OUTBOUND, RealitySettings,
    RootConfig, RouteConfig, RouteRule, SUPPORTED_CONFIG_VERSION, SYSTEM_DNS_SERVER,
    SecurityConfig, TlsSettings, TransportKind, TransportSettings, VlessPacketEncoding,
    parse_certificate_sha256,
};
pub use parser::{ParseError, Parsed, parse};
pub use posture::{KeyExchangeCapability, OutboundPosture, PeerAuthentication};
pub use schema::{schema, schema_json};
pub use share_link::{
    ImportError, ImportOutcome, Loss, LossSeverity, export_share_link, export_vless_link,
    import_share_link,
};
pub use templates::{TEMPLATES, Template, template};
pub use validate::{Validated, validate};

mod templates;

/// A minimal configuration used as the first template, the schema example and a fixture.
pub const MINIMAL_EXAMPLE: &str = include_str!("../examples/minimal.json");

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(raw: &str) -> Vec<DiagCode> {
        check_str(raw).diagnostics.iter().map(|d| d.code).collect()
    }

    #[test]
    fn minimal_example_is_valid() {
        let checked = check_str(MINIMAL_EXAMPLE);
        assert!(
            checked.config.is_some(),
            "minimal example must validate, diagnostics: {:?}",
            checked.diagnostics
        );
        assert!(checked.diagnostics.is_empty());
    }

    #[test]
    fn comments_and_trailing_commas_are_accepted() {
        let raw = r#"{
            // the operator edited this by hand
            "config_version": 1,
            "outbounds": [
                { "type": "vless", "tag": "proxy", },
            ],
            "route": { "final": "proxy", },
            /* block comments work too */
        }"#;
        let checked = check_str(raw);
        assert!(
            checked.config.is_some(),
            "JSONC must validate: {:?}",
            checked.diagnostics
        );
        assert!(checked.diagnostics.is_empty());
    }

    #[test]
    fn duplicate_keys_are_reported_with_a_fix() {
        let raw = r#"{ "config_version": 1, "config_version": 1 }"#;
        let checked = check_str(raw);
        let duplicate = checked
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == DiagCode::Ord1002)
            .expect("duplicate key is reported");
        assert!(duplicate.span.is_some());
        assert_eq!(duplicate.fixes.len(), 2);
        assert!(!duplicate.fixes[0].edits.is_empty());
    }

    #[test]
    fn unterminated_string_is_reported_with_a_fix() {
        let checked = check_str("{ \"config_version\": \"oops }");
        assert_eq!(checked.diagnostics.len(), 1);
        let diagnostic = &checked.diagnostics[0];
        assert_eq!(diagnostic.code, DiagCode::Ord1005);
        assert_eq!(diagnostic.fixes.len(), 1);
    }

    #[test]
    fn unknown_field_is_a_warning_with_a_suggestion() {
        let raw = r#"{ "config_version": 1, "outbunds": [] }"#;
        let checked = check_str(raw);
        assert!(checked.config.is_some());
        assert_eq!(checked.diagnostics.len(), 1);
        let diagnostic = &checked.diagnostics[0];
        assert_eq!(diagnostic.code, DiagCode::Ord2001);
        assert_eq!(diagnostic.severity, Severity::Warning);
        assert_eq!(diagnostic.pointer, "/outbunds");
        assert!(diagnostic.message.contains("did you mean \"outbounds\""));
    }

    #[test]
    fn wrong_type_reports_the_field_pointer() {
        let raw = r#"{ "config_version": "one" }"#;
        let checked = check_str(raw);
        assert!(checked.config.is_none());
        let diagnostic = &checked.diagnostics[0];
        assert_eq!(diagnostic.code, DiagCode::Ord2007);
        assert_eq!(diagnostic.pointer, "/config_version");
        assert!(diagnostic.span.is_some());
    }

    #[test]
    fn detour_cycle_is_reported_once() {
        let raw = r#"{
            "config_version": 1,
            "outbounds": [
                { "type": "vless", "tag": "a", "detour": "b" },
                { "type": "vless", "tag": "b", "detour": "a" }
            ],
            "route": { "final": "a" }
        }"#;
        let checked = check_str(raw);
        let cycles: Vec<&Diagnostic> = checked
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == DiagCode::Ord3108)
            .collect();
        assert_eq!(cycles.len(), 1, "diagnostics: {:?}", checked.diagnostics);
        assert!(cycles[0].message.contains("never terminates"));
        assert!(cycles[0].span.is_some());
    }

    #[test]
    fn unknown_fields_survive_a_round_trip() {
        let raw = r#"{
            "config_version": 1,
            "future_section": { "flag": true },
            "outbounds": [
                { "type": "vless", "tag": "proxy", "future_field": 7 }
            ],
            "route": { "final": "proxy" }
        }"#;
        let config: RootConfig = serde_json::from_str(raw).expect("fixture parses");
        assert!(config.extensions.contains_key("future_section"));
        assert!(config.outbounds[0].extensions.contains_key("future_field"));

        let rendered = serde_json::to_value(&config).expect("model serializes");
        assert_eq!(rendered["future_section"]["flag"], serde_json::json!(true));
        assert_eq!(
            rendered["outbounds"][0]["future_field"],
            serde_json::json!(7)
        );
    }

    #[test]
    fn dangling_route_reference_is_reported() {
        let raw = r#"{
            "config_version": 1,
            "outbounds": [{ "type": "trojan", "tag": "proxy" }],
            "route": { "rules": [{ "outbound": "missing" }], "final": "proxy" }
        }"#;
        let checked = check_str(raw);
        assert!(checked.config.is_none());
        let diagnostic = checked
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == DiagCode::Ord3105)
            .expect("dangling reference is reported");
        assert_eq!(diagnostic.pointer, "/route/rules/0/outbound");
        let span = diagnostic.span.expect("span is resolved from the tree");
        let source = raw;
        let (line, column) = line_column(source, span.start);
        assert_eq!(line, 4);
        assert!(column > 1);
    }

    #[test]
    fn unsupported_version_is_reported() {
        let raw = r#"{ "config_version": 99 }"#;
        assert_eq!(codes(raw), vec![DiagCode::Ord2003]);
    }

    #[test]
    fn duplicate_tags_and_port_collisions_are_reported() {
        let raw = r#"{
            "config_version": 1,
            "inbounds": [
                { "type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080 },
                { "type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080 }
            ]
        }"#;
        let codes = codes(raw);
        assert!(codes.contains(&DiagCode::Ord3102));
        assert!(codes.contains(&DiagCode::Ord3103));
    }

    #[test]
    fn unused_outbound_is_a_warning() {
        let raw = r#"{
            "config_version": 1,
            "outbounds": [
                { "type": "vless", "tag": "used" },
                { "type": "trojan", "tag": "spare" }
            ],
            "route": { "final": "used" }
        }"#;
        let checked = check_str(raw);
        assert!(checked.config.is_some());
        assert_eq!(checked.diagnostics.len(), 1);
        assert_eq!(checked.diagnostics[0].code, DiagCode::Ord3201);
        assert_eq!(checked.diagnostics[0].severity, Severity::Warning);
    }

    #[test]
    fn output_is_deterministic() {
        let first = check_str(MINIMAL_EXAMPLE).diagnostics;
        let second = check_str(MINIMAL_EXAMPLE).diagnostics;
        assert_eq!(first, second);
    }

    #[test]
    fn syntax_errors_become_a_diagnostic() {
        let checked = check_str("{ not json");
        assert!(checked.config.is_none());
        assert_eq!(checked.diagnostics.len(), 1);
        assert_eq!(checked.diagnostics[0].code, DiagCode::Ord1001);
        assert!(load_str("{ not json").is_err());
    }

    fn apply_first_fix(source: &str, code: DiagCode) -> String {
        let checked = check_str(source);
        let diagnostic = checked
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == code)
            .unwrap_or_else(|| panic!("expected {code:?} in {:?}", checked.diagnostics));
        let fix = diagnostic
            .fixes
            .first()
            .unwrap_or_else(|| panic!("{code:?} at {} has a fix", diagnostic.pointer));
        let mut edits: Vec<&TextEdit> = fix.edits.iter().collect();
        edits.sort_by_key(|edit| std::cmp::Reverse(edit.span.start));
        let mut output = source.to_string();
        for edit in edits {
            output.replace_range(edit.span.start as usize..edit.span.end as usize, &edit.text);
        }
        let rechecked = check_str(&output);
        assert!(
            !rechecked
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "applying \"{}\" left {code:?}: {:?}\n{output}",
            fix.title,
            rechecked.diagnostics
        );
        output
    }

    #[test]
    fn applying_the_duplicate_key_fix_removes_ord1002() {
        let fixed = apply_first_fix(
            r#"{ "config_version": 1, "config_version": 1, "route": { "final": "direct" } }"#,
            DiagCode::Ord1002,
        );
        assert_eq!(fixed.matches("config_version").count(), 1);
    }

    #[test]
    fn applying_the_string_fix_removes_ord1005() {
        let fixed = apply_first_fix("{ \"config_version\": \"oops }", DiagCode::Ord1005);
        assert!(fixed.ends_with("\"oops }\"") || fixed.ends_with("\"oops }\"\""));
    }

    #[test]
    fn applying_the_comment_fix_removes_ord1005() {
        let fixed = apply_first_fix(
            "{ \"config_version\": 1, \"route\": { \"final\": \"direct\" } /* oops",
            DiagCode::Ord1005,
        );
        assert!(fixed.ends_with("*/"));
    }

    #[test]
    fn applying_the_rename_fix_removes_ord2001() {
        let fixed = apply_first_fix(
            r#"{ "config_version": 1, "outbunds": [] }"#,
            DiagCode::Ord2001,
        );
        assert!(fixed.contains("\"outbounds\""));
        assert!(check_str(&fixed).diagnostics.is_empty());
    }

    #[test]
    fn applying_the_version_fix_removes_ord2003() {
        let fixed = apply_first_fix(
            r#"{ "config_version": 99, "route": { "final": "direct" } }"#,
            DiagCode::Ord2003,
        );
        assert!(check_str(&fixed).diagnostics.is_empty());
    }

    #[test]
    fn applying_the_literal_fix_removes_ord2007() {
        let fixed = apply_first_fix(
            r#"{
                "config_version": 1,
                "inbounds": [{ "type": "mixed", "tag": "in", "listen_port": "1080" }],
                "outbounds": [{ "type": "vless", "tag": "proxy" }],
                "route": { "final": "proxy" }
            }"#,
            DiagCode::Ord2007,
        );
        assert!(fixed.contains("\"listen_port\": 1080"));
        let checked = check_str(&fixed);
        assert!(checked.config.is_some(), "{:?}", checked.diagnostics);
    }

    #[test]
    fn applying_the_reference_fix_removes_ord3105() {
        let fixed = apply_first_fix(
            r#"{
                "config_version": 1,
                "outbounds": [{ "type": "vless", "tag": "proxy" }],
                "route": { "rules": [{ "outbound": "prox" }], "final": "proxy" }
            }"#,
            DiagCode::Ord3105,
        );
        assert!(fixed.contains("\"outbound\": \"proxy\""));
        assert!(check_str(&fixed).diagnostics.is_empty());
    }

    #[test]
    fn applying_the_cycle_fix_removes_ord3108() {
        let fixed = apply_first_fix(
            r#"{
                "config_version": 1,
                "outbounds": [
                    { "type": "vless", "tag": "a", "detour": "b" },
                    { "type": "vless", "tag": "b", "detour": "a" }
                ],
                "route": { "final": "a" }
            }"#,
            DiagCode::Ord3108,
        );
        assert!(fixed.contains("\"direct\""));
        assert!(!check_str(&fixed).has_errors());
    }

    #[test]
    fn applying_the_duplicate_tag_fix_removes_ord3102() {
        let fixed = apply_first_fix(
            r#"{
                "config_version": 1,
                "outbounds": [
                    { "type": "vless", "tag": "a" },
                    { "type": "vless", "tag": "a" }
                ],
                "route": { "final": "a" }
            }"#,
            DiagCode::Ord3102,
        );
        assert!(fixed.contains("\"a-2\""));
    }
}
