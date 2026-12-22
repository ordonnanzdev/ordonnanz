//! Routing-layer analysis: ORD4102 shadowed rules and ORD4104 unsatisfiable rules.
//!
//! The shadowing check is deliberately conservative: it only claims coverage when every
//! condition of the later rule is implied by the earlier one (domain matchers, CIDR
//! containment, and the network/process/protocol gates). Rules using rule-sets (`geosite`,
//! `geoip`) or regular expressions are never reported as shadowed, because their coverage
//! cannot be proved without a catalog or a regex solver.

use std::net::IpAddr;

use ipnet::IpNet;

use crate::cst::Node;
use crate::diagnostic::{DiagCode, Diagnostic};
use crate::model::{Network, RootConfig, RouteRule};

/// Protocols that only run over TCP.
const TCP_ONLY: &[&str] = &["http", "tls", "ssh"];
/// Protocols that only run over UDP.
const UDP_ONLY: &[&str] = &["quic", "dtls"];

/// Analyse route rules for contradictions and unreachable rules.
pub fn analyze(config: &RootConfig, tree: Option<&Node>) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for (index, rule) in config.route.rules.iter().enumerate() {
        if let Some(message) = contradiction(index, rule) {
            let pointer = format!("/route/rules/{index}");
            let span = span_of(tree, &pointer);
            diagnostics
                .push(Diagnostic::warning(DiagCode::Ord4104, pointer, message).with_span(span));
        }
    }

    for (index, later) in config.route.rules.iter().enumerate() {
        if later.outbound.is_none() && later.balancer.is_none() {
            continue;
        }
        for (earlier_index, earlier) in config.route.rules.iter().enumerate().take(index) {
            if earlier.outbound.is_none() && earlier.balancer.is_none() {
                continue;
            }
            if covers(earlier, later) {
                let pointer = format!("/route/rules/{index}");
                let span = span_of(tree, &pointer);
                diagnostics.push(
                    Diagnostic::warning(
                        DiagCode::Ord4102,
                        pointer,
                        format!(
                            "rule {index} can never match: rule {earlier_index} ({}) covers every flow it accepts",
                            describe(earlier)
                        ),
                    )
                    .with_span(span),
                );
                break;
            }
        }
    }
    diagnostics
}

fn span_of(tree: Option<&Node>, pointer: &str) -> Option<crate::cst::Span> {
    crate::resolve(tree?, pointer).map(Node::span)
}

fn contradiction(index: usize, rule: &RouteRule) -> Option<String> {
    let network = rule.network?;
    let protocol = rule.protocol.as_deref()?.trim().to_ascii_lowercase();
    let impossible = match network {
        Network::Udp => TCP_ONLY.contains(&protocol.as_str()),
        Network::Tcp => UDP_ONLY.contains(&protocol.as_str()),
    };
    if impossible {
        let network = match network {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        };
        Some(format!(
            "rule {index} matches nothing: protocol: {protocol} with network: {network}"
        ))
    } else {
        None
    }
}

fn describe(rule: &RouteRule) -> String {
    if let Some(suffix) = rule.domain_suffix.first() {
        return format!("domain_suffix \"{suffix}\"");
    }
    if let Some(domain) = rule.domain.first() {
        return format!("domain \"{domain}\"");
    }
    if let Some(keyword) = rule.domain_keyword.first() {
        return format!("domain_keyword \"{keyword}\"");
    }
    if let Some(cidr) = rule.ip_cidr.first() {
        return format!("ip_cidr \"{cidr}\"");
    }
    "catch-all".to_string()
}

fn has_rule_sets(rule: &RouteRule) -> bool {
    !rule.geosite.is_empty() || !rule.geoip.is_empty()
}

fn has_domain_conditions(rule: &RouteRule) -> bool {
    !rule.domain.is_empty()
        || !rule.domain_suffix.is_empty()
        || !rule.domain_keyword.is_empty()
        || !rule.domain_regex.is_empty()
}

/// Whether every flow accepted by `later` is also accepted by `earlier`.
fn covers(earlier: &RouteRule, later: &RouteRule) -> bool {
    if has_rule_sets(earlier) || has_rule_sets(later) {
        return false;
    }
    if !covers_domains(earlier, later) {
        return false;
    }
    if !covers_cidrs(earlier, later) {
        return false;
    }
    if let Some(network) = earlier.network {
        if later.network != Some(network) {
            return false;
        }
    }
    if !earlier.process_name.is_empty()
        && (later.process_name.is_empty()
            || !later.process_name.iter().all(|name| {
                earlier
                    .process_name
                    .iter()
                    .any(|candidate| candidate == name)
            }))
    {
        return false;
    }
    if !earlier.inbound_tag.is_empty()
        && (later.inbound_tag.is_empty()
            || !later
                .inbound_tag
                .iter()
                .all(|tag| earlier.inbound_tag.contains(tag)))
    {
        return false;
    }
    if let Some(protocol) = earlier.protocol.as_deref() {
        if later.protocol.as_deref() != Some(protocol) {
            return false;
        }
    }
    true
}

fn covers_domains(earlier: &RouteRule, later: &RouteRule) -> bool {
    if !has_domain_conditions(earlier) {
        return true;
    }
    if !has_domain_conditions(later) {
        // A rule with no domain condition also matches flows whose name is unknown; a
        // domain-restricted earlier rule cannot cover those.
        return false;
    }
    if !earlier.domain_regex.is_empty() || !later.domain_regex.is_empty() {
        return false;
    }

    let earlier_exact = |domain: &str| {
        earlier
            .domain
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(domain))
    };
    let earlier_suffix_covers = |suffix: &str| {
        let suffix = suffix.trim_start_matches('.').to_ascii_lowercase();
        if suffix.is_empty() {
            return false;
        }
        earlier.domain_suffix.iter().any(|candidate| {
            let candidate = candidate.trim_start_matches('.').to_ascii_lowercase();
            !candidate.is_empty()
                && (suffix == candidate || suffix.ends_with(&format!(".{candidate}")))
        })
    };
    let earlier_keyword_in = |text: &str| {
        let text = text.to_ascii_lowercase();
        earlier.domain_keyword.iter().any(|keyword| {
            let keyword = keyword.to_ascii_lowercase();
            !keyword.is_empty() && text.contains(&keyword)
        })
    };

    for domain in &later.domain {
        if !(earlier_exact(domain) || earlier_suffix_covers(domain) || earlier_keyword_in(domain)) {
            return false;
        }
    }
    for suffix in &later.domain_suffix {
        if !(earlier_suffix_covers(suffix) || earlier_keyword_in(suffix)) {
            return false;
        }
    }
    for keyword in &later.domain_keyword {
        let keyword = keyword.to_ascii_lowercase();
        if keyword.is_empty() {
            return false;
        }
        let covered = earlier.domain_keyword.iter().any(|candidate| {
            let candidate = candidate.to_ascii_lowercase();
            !candidate.is_empty() && keyword.contains(&candidate)
        });
        if !covered {
            return false;
        }
    }
    true
}

fn covers_cidrs(earlier: &RouteRule, later: &RouteRule) -> bool {
    if earlier.ip_cidr.is_empty() {
        return true;
    }
    if later.ip_cidr.is_empty() {
        return false;
    }
    let earlier_nets: Vec<IpNet> = earlier
        .ip_cidr
        .iter()
        .filter_map(|cidr| cidr.parse().ok())
        .collect();
    if earlier_nets.len() != earlier.ip_cidr.len() {
        return false;
    }
    later.ip_cidr.iter().all(|cidr| {
        let Ok(later_net) = cidr.parse::<IpNet>() else {
            return false;
        };
        earlier_nets
            .iter()
            .any(|earlier_net| cidr_contains(earlier_net, &later_net))
    })
}

fn cidr_contains(outer: &IpNet, inner: &IpNet) -> bool {
    match (outer.addr(), inner.addr()) {
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
            outer.prefix_len() <= inner.prefix_len() && outer.contains(&inner.network())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use crate::DiagCode;
    use crate::diagnostic::Severity;

    fn codes(raw: &str) -> Vec<DiagCode> {
        crate::check_str(raw)
            .diagnostics
            .iter()
            .filter(|diagnostic| matches!(diagnostic.code, DiagCode::Ord4102 | DiagCode::Ord4104))
            .map(|diagnostic| diagnostic.code)
            .collect()
    }

    fn route(rules: &str) -> String {
        format!(
            r#"{{
                "config_version": 1,
                "outbounds": [
                    {{ "type": "vless", "tag": "direct" }},
                    {{ "type": "vless", "tag": "proxy" }}
                ],
                "route": {{ "rules": [{rules}], "final": "proxy" }}
            }}"#
        )
    }

    #[test]
    fn a_catch_all_earlier_rule_shadows_every_later_routing_rule() {
        let raw = route(
            r#"{"outbound":"direct"}, {"outbound":"proxy","domain":["api.example.com"]}, {"outbound":"proxy","ip_cidr":["10.0.0.0/8"]}"#,
        );
        assert_eq!(codes(&raw), vec![DiagCode::Ord4102, DiagCode::Ord4102]);
    }

    #[test]
    fn a_network_or_protocol_gate_prevents_shadowing() {
        let raw = route(
            r#"{"outbound":"direct","domain_suffix":[".com"],"network":"udp"},
               {"outbound":"proxy","domain_suffix":[".com"],"network":"tcp"}"#,
        );
        assert!(codes(&raw).is_empty());
        let raw = route(
            r#"{"outbound":"direct","domain_suffix":[".com"],"protocol":"tls"},
               {"outbound":"proxy","domain":["api.example.com"],"protocol":"http"}"#,
        );
        assert!(codes(&raw).is_empty());
    }

    #[test]
    fn keyword_and_suffix_coverage_are_recognised() {
        let raw = route(
            r#"{"outbound":"direct","domain_keyword":["bank"]},
               {"outbound":"proxy","domain_keyword":["mybank"]}"#,
        );
        assert_eq!(codes(&raw), vec![DiagCode::Ord4102]);
        let raw = route(
            r#"{"outbound":"direct","domain_suffix":[".ir"]},
               {"outbound":"proxy","domain":["cdn.example.ir"]}"#,
        );
        assert_eq!(codes(&raw), vec![DiagCode::Ord4102]);
        // A keyword is not covered by a narrower suffix.
        let raw = route(
            r#"{"outbound":"direct","domain":["api.example.com"]},
               {"outbound":"proxy","domain_keyword":["example"]}"#,
        );
        assert!(codes(&raw).is_empty());
    }

    #[test]
    fn cidr_containment_decides_ip_shadowing() {
        let raw = route(
            r#"{"outbound":"direct","ip_cidr":["10.0.0.0/8"]},
               {"outbound":"proxy","ip_cidr":["10.1.0.0/16"]}"#,
        );
        assert_eq!(codes(&raw), vec![DiagCode::Ord4102]);
        let raw = route(
            r#"{"outbound":"direct","ip_cidr":["10.1.0.0/16"]},
               {"outbound":"proxy","ip_cidr":["10.0.0.0/8"]}"#,
        );
        assert!(codes(&raw).is_empty());
        let raw = route(
            r#"{"outbound":"direct","ip_cidr":["10.0.0.0/8"]},
               {"outbound":"proxy","domain":["example.com"]}"#,
        );
        assert!(codes(&raw).is_empty());
    }

    #[test]
    fn rule_sets_and_regex_are_never_claimed_as_shadowed() {
        let raw = route(
            r#"{"outbound":"direct","geosite":["ir"]},
               {"outbound":"proxy","domain_suffix":[".ir"]}"#,
        );
        assert!(codes(&raw).is_empty());
        let raw = route(
            r#"{"outbound":"direct","domain_regex":["^.*\\.com$"]},
               {"outbound":"proxy","domain":["api.example.com"]}"#,
        );
        assert!(codes(&raw).is_empty());
    }

    #[test]
    fn metadata_only_rules_do_not_shadow_and_are_not_reported() {
        let raw = route(
            r#"{"domain":["api.example.com"]},
               {"outbound":"direct","domain_suffix":[".com"]},
               {"outbound":"proxy","domain":["api.example.com"]}"#,
        );
        let checked = crate::check_str(&raw);
        let shadowed: Vec<&crate::Diagnostic> = checked
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == DiagCode::Ord4102)
            .collect();
        assert_eq!(shadowed.len(), 1);
        assert_eq!(shadowed[0].pointer, "/route/rules/2");
    }

    #[test]
    fn contradictory_network_and_protocol_rules_report_ord4104() {
        let raw = route(r#"{"outbound":"proxy","network":"tcp","protocol":"quic"}"#);
        assert_eq!(codes(&raw), vec![DiagCode::Ord4104]);
        let raw = route(
            r#"{"outbound":"proxy","network":"tcp","protocol":"http"},
               {"outbound":"proxy","network":"udp","protocol":"quic"}"#,
        );
        assert!(codes(&raw).is_empty());
        let checked = crate::check_str(&route(
            r#"{"outbound":"proxy","network":"udp","protocol":"http"}"#,
        ));
        assert_eq!(checked.diagnostics[0].severity, Severity::Warning);
    }
}
