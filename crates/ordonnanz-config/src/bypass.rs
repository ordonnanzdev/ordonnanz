//! Audited bypass profile rules (`R-06`).
//!
//! The bypass profile is a generated, numbered list rather than a hand-shaped rule: private
//! and link-local destinations go direct, Iranian domains go direct by domain rule, Iranian
//! addresses go direct by address rule (never requiring both), ads/trackers are rejected, and
//! the final outbound is the proxy. Each rule records the provenance of any rule-set it
//! references so a user can see what list and policy label produced the decision.

use crate::model::{DIRECT_OUTBOUND, REJECT_OUTBOUND, RouteRule};

/// Provenance for one rule-set referenced by a bypass rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetProvenance {
    /// Rule-set tag as referenced in the profile.
    pub tag: &'static str,
    /// Set kind (`geosite` or `geoip`).
    pub kind: &'static str,
    /// Upstream project that publishes the data.
    pub upstream: &'static str,
    /// Source URL for the published list.
    pub source_url: &'static str,
    /// Licence of the published data.
    pub licence: &'static str,
    /// What the set means as a policy label, not a geography claim.
    pub policy_note: &'static str,
}

/// One rule in the audited bypass profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditedRule {
    /// 1-based rule number in evaluation order.
    pub number: usize,
    /// Stable rule identifier.
    pub id: &'static str,
    /// The typed route rule.
    pub rule: RouteRule,
    /// Rule-sets this rule references with their provenance.
    pub provenance: Vec<SetProvenance>,
    /// Why the rule exists.
    pub rationale: &'static str,
}

/// Provenance metadata for the built-in rule-set references used by bypass profiles.
pub const SET_PROVENANCE: &[SetProvenance] = &[
    SetProvenance {
        tag: "ir",
        kind: "geosite",
        upstream: "v2fly/domain-list-community",
        source_url: "https://github.com/v2fly/domain-list-community/tree/master/data/category-ir",
        licence: "MIT",
        policy_note: "category-ir is a policy list of domains intended for direct access from Iran",
    },
    SetProvenance {
        tag: "ir",
        kind: "geoip",
        upstream: "XTLS/Xray-rules-dat",
        source_url: "https://github.com/XTLS/Xray-rules-dat",
        licence: "CC-BY-SA-4.0",
        policy_note: "in-ir lists addresses suitable for direct connection; ir is an alias and must be resolved explicitly",
    },
    SetProvenance {
        tag: "category-ads-all",
        kind: "geosite",
        upstream: "v2fly/domain-list-community",
        source_url: "https://github.com/v2fly/domain-list-community/tree/master/data/category-ads-all",
        licence: "MIT",
        policy_note: "advertising and tracking domains rejected before the proxy fallback",
    },
];

fn provenance(kind: &str, tag: &str) -> Vec<SetProvenance> {
    SET_PROVENANCE
        .iter()
        .filter(|entry| entry.kind == kind && entry.tag == tag)
        .cloned()
        .collect()
}

/// Build the audited bypass rule list in evaluation order.
pub fn audited_bypass_rules() -> Vec<AuditedRule> {
    let private = RouteRule {
        outbound: Some(DIRECT_OUTBOUND.to_string()),
        ip_cidr: vec![
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
            "127.0.0.0/8".to_string(),
            "169.254.0.0/16".to_string(),
            "::1/128".to_string(),
            "fc00::/7".to_string(),
            "fe80::/10".to_string(),
        ],
        ..RouteRule::default()
    };
    let domains = RouteRule {
        outbound: Some(DIRECT_OUTBOUND.to_string()),
        geosite: vec!["ir".to_string()],
        ..RouteRule::default()
    };
    let addresses = RouteRule {
        outbound: Some(DIRECT_OUTBOUND.to_string()),
        geoip: vec!["ir".to_string()],
        ..RouteRule::default()
    };
    let ads = RouteRule {
        outbound: Some(REJECT_OUTBOUND.to_string()),
        geosite: vec!["category-ads-all".to_string()],
        ..RouteRule::default()
    };
    vec![
        AuditedRule {
            number: 1,
            id: "private-and-link-local",
            rule: private,
            provenance: Vec::new(),
            rationale: "LAN, loopback and link-local destinations stay on the local network",
        },
        AuditedRule {
            number: 2,
            id: "iranian-domains",
            rule: domains,
            provenance: provenance("geosite", "ir"),
            rationale: "domain rules win before address rules so a domestic site behind a CDN edge stays direct",
        },
        AuditedRule {
            number: 3,
            id: "iranian-addresses",
            rule: addresses,
            provenance: provenance("geoip", "ir"),
            rationale: "addresses in the direct-friendly policy set avoid a foreign detour; the domain and address rules are separate, never ANDed",
        },
        AuditedRule {
            number: 4,
            id: "ads-and-trackers",
            rule: ads,
            provenance: provenance("geosite", "category-ads-all"),
            rationale: "advertising and tracking endpoints are rejected before the proxy fallback",
        },
    ]
}

/// Broker tag used as the bypass profile's final outbound.
pub const BYPASS_FINAL_OUTBOUND: &str = "proxy";

/// DNS split suffix whose names resolve through the local slot.
pub const BYPASS_DNS_SUFFIX: &str = ".ir";

/// Render the numbered rule list with set provenance for audit output and documentation.
#[must_use]
pub fn render_bypass_audit() -> String {
    let mut output = String::new();
    for entry in audited_bypass_rules() {
        let outbound = entry.rule.outbound.as_deref().unwrap_or("(metadata)");
        output.push_str(&format!(
            "{}. {} -> {}\n   {}\n",
            entry.number, entry.id, outbound, entry.rationale
        ));
        for set in &entry.provenance {
            output.push_str(&format!(
                "   set {}:{} — {} ({}, {}): {}\n",
                set.kind, set.tag, set.upstream, set.source_url, set.licence, set.policy_note
            ));
        }
    }
    output.push_str(&format!(
        "final -> {}; dns {} resolves locally\n",
        BYPASS_FINAL_OUTBOUND, BYPASS_DNS_SUFFIX
    ));
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{check_str, template};

    #[test]
    fn audit_is_numbered_and_carries_provenance() {
        let audit = render_bypass_audit();
        assert!(audit.contains("1. private-and-link-local -> direct"));
        assert!(audit.contains("2. iranian-domains -> direct"));
        assert!(audit.contains("set geosite:ir"));
        assert!(audit.contains("3. iranian-addresses -> direct"));
        assert!(audit.contains("set geoip:ir"));
        assert!(audit.contains("4. ads-and-trackers -> reject"));
        assert!(audit.contains("final -> proxy; dns .ir resolves locally"));
        assert!(audit.contains("never ANDed"));
        assert!(audit.contains("alias"));
    }

    #[test]
    fn shipped_bypass_template_matches_the_audited_rules() {
        let body = template("bypass").expect("template").body;
        let checked = check_str(body);
        assert!(
            checked.diagnostics.is_empty(),
            "template must check clean: {:?}",
            checked.diagnostics
        );
        let config = checked.config.expect("validated").into_config();
        assert_eq!(config.route.rules.len(), 4);
        let expected = audited_bypass_rules();
        for (actual, wanted) in config.route.rules.iter().zip(expected.iter()) {
            assert_eq!(actual.outbound, wanted.rule.outbound);
            assert_eq!(actual.geosite, wanted.rule.geosite);
            assert_eq!(actual.geoip, wanted.rule.geoip);
            assert_eq!(actual.ip_cidr, wanted.rule.ip_cidr);
        }
        assert_eq!(config.route.final_outbound.as_deref(), Some("proxy"));
        assert_eq!(config.dns.final_server.as_deref(), Some("remote-doh"));
    }
}
