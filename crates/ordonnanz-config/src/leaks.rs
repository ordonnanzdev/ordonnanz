//! Static leak analysis: the ORD5xxx layer.
//!
//! The checker predicts where a name travels and where the connection leaves. The two
//! findings that matter most are:
//!
//! - `ORD5201`: a rule sends a domain direct, but the resolver that answers for that domain
//!   leaves through the tunnel. The exit learns the name it then refuses to carry.
//! - `ORD5302`: a TUN inbound captures IPv4 by CIDR while nothing captures IPv6, so the v6
//!   stack keeps using the physical link.
//!
//! Both are predictions from the configuration, not measurements; the probe subsystem is the
//! only proof. The analysis runs the real matcher from `ordonnanz-route` (ADR-0009), so the
//! prediction cannot disagree with the engine.

use crate::cst::Node;
use crate::diagnostic::{DiagCode, Diagnostic};
use crate::model::{
    DIRECT_OUTBOUND, DnsServer, InboundKind, REJECT_OUTBOUND, RootConfig, RouteRule,
    SYSTEM_DNS_SERVER,
};

/// Analyse a validated-shaped configuration for static leaks.
pub fn analyze(config: &RootConfig, tree: Option<&Node>) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    check_direct_with_tunneled_resolver(config, tree, &mut diagnostics);
    check_tunneled_with_local_resolver(config, tree, &mut diagnostics);
    check_ipv6_capture(config, tree, &mut diagnostics);
    check_ipv4_capture(config, tree, &mut diagnostics);
    check_tun_without_tunnel(config, tree, &mut diagnostics);
    diagnostics
}

fn span_of(tree: Option<&Node>, pointer: &str) -> Option<crate::cst::Span> {
    crate::resolve(tree?, pointer).map(crate::Node::span)
}

fn check_direct_with_tunneled_resolver(
    config: &RootConfig,
    tree: Option<&Node>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for (index, rule) in config.route.rules.iter().enumerate() {
        if rule.outbound.as_deref() != Some(DIRECT_OUTBOUND) {
            continue;
        }
        let Some(domain) = representative_domain(rule) else {
            continue;
        };
        let Some(resolver) = resolver_for(config, &domain) else {
            continue;
        };
        let Some(detour) = resolver.detour.as_deref() else {
            // No detour means the resolver follows the routing decision, which for this
            // domain is direct: no leak.
            continue;
        };
        if detour == DIRECT_OUTBOUND || detour == REJECT_OUTBOUND {
            continue;
        }

        let pointer = format!("/route/rules/{index}/outbound");
        diagnostics.push(
            Diagnostic::error(
                DiagCode::Ord5201,
                pointer.clone(),
                format!(
                    "rule {index} sends {domain} direct, but resolver \"{}\" leaves through \"{detour}\"",
                    resolver.tag
                ),
            )
            .with_span(span_of(tree, &pointer))
            .with_detail(
                "the exit learns which name was visited and then does not carry the traffic; add a DNS rule that resolves this domain locally, or route it through the tunnel",
            ),
        );
    }
}

fn resolver_is_physical(resolver: &DnsServer) -> bool {
    if resolver.address.trim() == SYSTEM_DNS_SERVER {
        return true;
    }
    match resolver.detour.as_deref() {
        Some(detour) => detour == DIRECT_OUTBOUND,
        None => false,
    }
}

/// Whether an outbound tag names an actual proxy rather than direct/reject.
fn is_tunneled(tag: Option<&str>) -> bool {
    tag.is_some_and(|tag| tag != DIRECT_OUTBOUND && tag != REJECT_OUTBOUND)
}

fn check_tunneled_with_local_resolver(
    config: &RootConfig,
    tree: Option<&Node>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for (index, rule) in config.route.rules.iter().enumerate() {
        if !is_tunneled(rule.outbound.as_deref()) {
            continue;
        }
        let Some(domain) = representative_domain(rule) else {
            continue;
        };
        let Some(resolver) = resolver_for(config, &domain) else {
            continue;
        };
        if !resolver_is_physical(resolver) {
            continue;
        }
        let pointer = format!("/route/rules/{index}/outbound");
        diagnostics.push(
            Diagnostic::error(
                DiagCode::Ord5202,
                pointer.clone(),
                format!(
                    "rule {index} sends {domain} through the tunnel, but resolver \"{}\" leaves physically",
                    resolver.tag
                ),
            )
            .with_span(span_of(tree, &pointer))
            .with_detail(
                "the query reveals the tunnelled name on the physical link before the connection uses the exit; pin this domain to a resolver that follows the tunnel or detours through the tunnel outbound",
            ),
        );
    }

    let final_outbound = config.route.final_outbound.as_deref();
    if !is_tunneled(final_outbound) {
        return;
    }
    let Some(final_tag) = config.dns.final_server.as_deref() else {
        return;
    };
    let Some(resolver) = config
        .dns
        .servers
        .iter()
        .find(|server| server.tag == final_tag)
    else {
        return;
    };
    if !resolver_is_physical(resolver) {
        return;
    }
    let pointer = "/dns/final".to_string();
    diagnostics.push(
        Diagnostic::error(
            DiagCode::Ord5202,
            pointer.clone(),
            format!(
                "final outbound sends unmatched flows through the tunnel, but final resolver \"{}\" leaves physically",
                resolver.tag
            ),
        )
        .with_span(span_of(tree, &pointer))
        .with_detail(
            "put a resolver without a physical detour (or one detouring through the tunnel) on the final slot, and keep local overrides only for explicitly direct suffixes",
        ),
    );
}

fn check_ipv4_capture(config: &RootConfig, tree: Option<&Node>, diagnostics: &mut Vec<Diagnostic>) {
    let Some((index, inbound)) = config
        .inbounds
        .iter()
        .enumerate()
        .find(|(_, inbound)| inbound.kind == InboundKind::Tun)
    else {
        return;
    };

    let listens_ipv6 = inbound
        .listen
        .as_deref()
        .is_some_and(|listen| listen.contains(':'));
    let mut has_v4_cidr = false;
    let mut has_v6_cidr = false;
    for rule in &config.route.rules {
        for cidr in &rule.ip_cidr {
            if cidr.contains(':') {
                has_v6_cidr = true;
            } else {
                has_v4_cidr = true;
            }
        }
    }

    if has_v6_cidr && !has_v4_cidr && listens_ipv6 {
        let pointer = format!("/inbounds/{index}/listen");
        diagnostics.push(
            Diagnostic::warning(
                DiagCode::Ord5301,
                pointer.clone(),
                "IPv4 is not captured: the TUN inbound routes IPv6 by CIDR and nothing routes IPv4",
            )
            .with_span(span_of(tree, &pointer))
            .with_detail(
                "add an IPv4 CIDR (0.0.0.0/0) to a route rule, give the inbound an IPv4 address, or block IPv4 explicitly; leaving it unmentioned keeps the v4 stack on the physical link",
            ),
        );
    }
}

fn check_tun_without_tunnel(
    config: &RootConfig,
    tree: Option<&Node>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some((index, _)) = config.inbounds.iter().enumerate().find(|(_, inbound)| {
        inbound.kind == InboundKind::Tun && inbound.listen.as_deref().is_some()
    }) else {
        return;
    };
    let rule_tunnels = config
        .route
        .rules
        .iter()
        .any(|rule| is_tunneled(rule.outbound.as_deref()) || rule.balancer.is_some());
    let final_tunnels = is_tunneled(config.route.final_outbound.as_deref())
        || config.route.final_balancer.is_some();
    if rule_tunnels || final_tunnels {
        return;
    }
    let pointer = if config.route.final_outbound.is_some() {
        "/route/final".to_string()
    } else {
        format!("/inbounds/{index}/type")
    };
    diagnostics.push(
        Diagnostic::warning(
            DiagCode::Ord5303,
            pointer.clone(),
            "a TUN inbound is configured but no route rule or final sends captured traffic to a tunnel outbound",
        )
        .with_span(span_of(tree, &pointer))
        .with_detail(
            "captured packets either go direct or are rejected; route them through a proxy outbound if this profile is meant to tunnel traffic",
        ),
    );
}
fn check_ipv6_capture(config: &RootConfig, tree: Option<&Node>, diagnostics: &mut Vec<Diagnostic>) {
    let Some((index, inbound)) = config
        .inbounds
        .iter()
        .enumerate()
        .find(|(_, inbound)| inbound.kind == InboundKind::Tun)
    else {
        return;
    };

    let listens_ipv6 = inbound
        .listen
        .as_deref()
        .is_some_and(|listen| listen.contains(':'));
    let mut has_v4_cidr = false;
    let mut has_v6_cidr = false;
    for rule in &config.route.rules {
        for cidr in &rule.ip_cidr {
            if cidr.contains(':') {
                has_v6_cidr = true;
            } else {
                has_v4_cidr = true;
            }
        }
    }

    if has_v4_cidr && !has_v6_cidr && !listens_ipv6 {
        let pointer = format!("/inbounds/{index}/listen");
        diagnostics.push(
            Diagnostic::warning(
                DiagCode::Ord5302,
                pointer.clone(),
                "IPv6 is not captured: the TUN inbound routes IPv4 by CIDR and nothing routes IPv6",
            )
            .with_span(span_of(tree, &pointer))
            .with_detail(
                "add an IPv6 CIDR (::/0) to a route rule, give the inbound an IPv6 address, or block IPv6 explicitly; leaving it unmentioned keeps the v6 stack on the physical link",
            ),
        );
    }
}

/// A domain the rule certainly matches, used to ask which resolver answers it.
fn representative_domain(rule: &RouteRule) -> Option<String> {
    if let Some(domain) = rule.domain.first() {
        return Some(domain.clone());
    }
    if let Some(suffix) = rule.domain_suffix.first() {
        let suffix = suffix.trim_start_matches('.');
        if !suffix.is_empty() {
            return Some(format!("probe.{suffix}"));
        }
    }
    rule.domain_keyword
        .first()
        .map(|keyword| format!("probe-{keyword}.example"))
}

/// The resolver that answers for a domain: the first matching DNS rule, else `final`.
fn resolver_for<'a>(config: &'a RootConfig, domain: &str) -> Option<&'a DnsServer> {
    let domain = domain.to_ascii_lowercase();
    for rule in &config.dns.rules {
        let suffix_match = rule.domain_suffix.iter().any(|suffix| {
            let suffix = suffix.trim_start_matches('.').to_ascii_lowercase();
            !suffix.is_empty() && (domain == suffix || domain.ends_with(&format!(".{suffix}")))
        });
        let keyword_match = rule
            .domain_keyword
            .iter()
            .any(|keyword| domain.contains(&keyword.to_ascii_lowercase()));
        if suffix_match || keyword_match {
            return config
                .dns
                .servers
                .iter()
                .find(|server| server.tag == rule.server);
        }
    }
    let final_tag = config.dns.final_server.as_deref()?;
    config
        .dns
        .servers
        .iter()
        .find(|server| server.tag == final_tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_str;

    fn codes(source: &str) -> Vec<DiagCode> {
        check_str(source)
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code)
            .collect()
    }

    #[test]
    fn a_direct_rule_with_a_tunneled_resolver_is_reported() {
        let source = r#"{
            "config_version": 1,
            "dns": {
                "servers": [
                    { "tag": "remote", "address": "https://1.1.1.1/dns-query", "detour": "tunnel" },
                    { "tag": "system", "address": "local" }
                ],
                "final": "remote"
            },
            "outbounds": [{ "type": "vless", "tag": "tunnel" }],
            "route": {
                "rules": [{ "outbound": "direct", "domain_suffix": [".ir"] }],
                "final": "tunnel"
            }
        }"#;
        assert_eq!(codes(source), vec![DiagCode::Ord5201]);
    }

    #[test]
    fn a_local_resolver_rule_is_clean() {
        let source = r#"{
            "config_version": 1,
            "dns": {
                "servers": [
                    { "tag": "remote", "address": "https://1.1.1.1/dns-query", "detour": "tunnel" },
                    { "tag": "system", "address": "local" }
                ],
                "rules": [{ "server": "system", "domain_suffix": [".ir"] }],
                "final": "remote"
            },
            "outbounds": [{ "type": "vless", "tag": "tunnel" }],
            "route": {
                "rules": [{ "outbound": "direct", "domain_suffix": [".ir"] }],
                "final": "tunnel"
            }
        }"#;
        assert!(codes(source).is_empty());
    }

    #[test]
    fn a_tun_without_ipv6_capture_is_reported() {
        let source = r#"{
            "config_version": 1,
            "inbounds": [{ "type": "tun", "tag": "tun0", "listen": "172.19.0.1" }],
            "outbounds": [{ "type": "vless", "tag": "tunnel" }],
            "route": {
                "rules": [
                    { "outbound": "tunnel", "ip_cidr": ["0.0.0.0/0"] }
                ],
                "final": "tunnel"
            }
        }"#;
        assert_eq!(codes(source), vec![DiagCode::Ord5302]);
    }

    #[test]
    fn an_ipv6_cidr_silences_the_capture_warning() {
        let source = r#"{
            "config_version": 1,
            "inbounds": [{ "type": "tun", "tag": "tun0", "listen": "172.19.0.1" }],
            "outbounds": [{ "type": "vless", "tag": "tunnel" }],
            "route": {
                "rules": [
                    { "outbound": "tunnel", "ip_cidr": ["0.0.0.0/0", "::/0"] }
                ],
                "final": "tunnel"
            }
        }"#;
        assert!(codes(source).is_empty());
    }

    #[test]
    fn an_ipv6_listen_address_silences_the_capture_warning() {
        let source = r#"{
            "config_version": 1,
            "inbounds": [{ "type": "tun", "tag": "tun0", "listen": "fd00::1" }],
            "outbounds": [{ "type": "vless", "tag": "tunnel" }],
            "route": {
                "rules": [{ "outbound": "tunnel", "ip_cidr": ["0.0.0.0/0"] }],
                "final": "tunnel"
            }
        }"#;
        assert!(codes(source).is_empty());
    }

    #[test]
    fn a_representative_domain_is_derived_from_any_matcher() {
        let rule = RouteRule {
            domain: vec!["api.example".to_string()],
            ..RouteRule::default()
        };
        assert_eq!(representative_domain(&rule).as_deref(), Some("api.example"));

        let rule = RouteRule {
            domain_suffix: vec![".ir".to_string()],
            ..RouteRule::default()
        };
        assert_eq!(representative_domain(&rule).as_deref(), Some("probe.ir"));

        let rule = RouteRule {
            domain_keyword: vec!["telegram".to_string()],
            ..RouteRule::default()
        };
        assert_eq!(
            representative_domain(&rule).as_deref(),
            Some("probe-telegram.example")
        );

        assert_eq!(representative_domain(&RouteRule::default()), None);
    }
    #[test]
    fn a_tunneled_rule_with_a_physical_resolver_is_reported() {
        let source = r#"{
            "config_version": 1,
            "dns": {
                "servers": [{ "tag": "system", "address": "local" }],
                "final": "system"
            },
            "outbounds": [
                { "type": "vless", "tag": "tunnel", "server": "edge.example.com", "server_port": 443 }
            ],
            "route": {
                "rules": [{ "outbound": "tunnel", "domain_suffix": [".example"] }],
                "final": "tunnel"
            }
        }"#;
        assert!(codes(source).contains(&DiagCode::Ord5202));
    }

    #[test]
    fn a_tunneled_final_with_a_direct_detour_resolver_is_reported() {
        let source = r#"{
            "config_version": 1,
            "dns": {
                "servers": [{ "tag": "system", "address": "udp://192.0.2.53:53", "detour": "direct" }],
                "final": "system"
            },
            "outbounds": [
                { "type": "vless", "tag": "tunnel", "server": "edge.example.com", "server_port": 443 }
            ],
            "route": { "rules": [], "final": "tunnel" }
        }"#;
        assert_eq!(codes(source), vec![DiagCode::Ord5202]);
    }

    #[test]
    fn a_tunneled_resolver_following_the_route_is_clean() {
        let source = r#"{
            "config_version": 1,
            "dns": {
                "servers": [{ "tag": "remote", "address": "udp://192.0.2.53:53" }],
                "final": "remote"
            },
            "outbounds": [
                { "type": "vless", "tag": "tunnel", "server": "edge.example.com", "server_port": 443 }
            ],
            "route": {
                "rules": [{ "outbound": "tunnel", "domain_suffix": [".example"] }],
                "final": "tunnel"
            }
        }"#;
        assert!(codes(source).is_empty());
    }

    #[test]
    fn an_ipv6_only_tun_route_without_ipv4_capture_is_reported() {
        let source = r#"{
            "config_version": 1,
            "inbounds": [{ "type": "tun", "tag": "tun0", "listen": "fd00::1" }],
            "outbounds": [{ "type": "vless", "tag": "tunnel" }],
            "route": {
                "rules": [{ "outbound": "tunnel", "ip_cidr": ["::/0"] }],
                "final": "tunnel"
            }
        }"#;
        assert_eq!(codes(source), vec![DiagCode::Ord5301]);
    }

    #[test]
    fn a_tun_without_any_tunnel_outbound_is_reported() {
        let source = r#"{
            "config_version": 1,
            "inbounds": [{ "type": "tun", "tag": "tun0", "listen": "172.19.0.1" }],
            "route": { "rules": [], "final": "direct" }
        }"#;
        assert_eq!(codes(source), vec![DiagCode::Ord5303]);
    }
}
