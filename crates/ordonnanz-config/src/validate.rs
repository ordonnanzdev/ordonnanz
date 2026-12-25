//! Semantic validation: tags resolve once, ports do not collide, chains terminate and
//! every outbound is reachable.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::balancer::{BalancerStrategy, ObservatoryConfig, parse_duration};
use crate::cst::{Node, Span, resolve};
use crate::diagnostic::{DiagCode, Diagnostic, Fix, Severity};
use crate::model::{
    DIRECT_OUTBOUND, OutboundKind, REJECT_OUTBOUND, RootConfig, SUPPORTED_CONFIG_VERSION,
    SYSTEM_DNS_SERVER,
};

/// A configuration that passed every semantic check in this build.
///
/// The inner value is private: only [`validate`] can build one, so unvalidated
/// configuration cannot reach a data plane.
#[derive(Debug, Clone)]
pub struct Validated {
    config: RootConfig,
}

impl Validated {
    /// Borrow the validated configuration.
    pub fn config(&self) -> &RootConfig {
        &self.config
    }

    /// Take ownership of the validated configuration.
    pub fn into_config(self) -> RootConfig {
        self.config
    }
}

/// Validate a typed configuration.
///
/// The optional tree supplies byte ranges: a diagnostic is useful when it points at the
/// bytes that caused it. Returns the validated value only when no diagnostic is an error,
/// plus every diagnostic in deterministic order (pointer, offset, code).
pub fn validate(config: RootConfig, tree: Option<&Node>) -> (Option<Validated>, Vec<Diagnostic>) {
    let mut diagnostics = collect_diagnostics(&config, tree);
    crate::diagnostic::sort_diagnostics(&mut diagnostics);

    let has_error = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == Severity::Error);
    if has_error {
        (None, diagnostics)
    } else {
        (Some(Validated { config }), diagnostics)
    }
}

fn span_of(tree: Option<&Node>, pointer: &str) -> Option<Span> {
    resolve(tree?, pointer).map(Node::span)
}

fn push_error(
    diagnostics: &mut Vec<Diagnostic>,
    tree: Option<&Node>,
    code: DiagCode,
    pointer: String,
    message: String,
) {
    let span = span_of(tree, &pointer);
    diagnostics.push(Diagnostic::error(code, pointer, message).with_span(span));
}

fn push_warning(
    diagnostics: &mut Vec<Diagnostic>,
    tree: Option<&Node>,
    code: DiagCode,
    pointer: String,
    message: String,
) {
    let span = span_of(tree, &pointer);
    diagnostics.push(Diagnostic::warning(code, pointer, message).with_span(span));
}

fn replace_value_fix(
    tree: Option<&Node>,
    pointer: &str,
    title: &str,
    replacement: String,
) -> Vec<Fix> {
    let Some(tree) = tree else {
        return Vec::new();
    };
    let Some(span) = span_of(Some(tree), pointer) else {
        return Vec::new();
    };
    vec![Fix::new(title, span, replacement)]
}

fn levenshtein(left: &str, right: &str) -> usize {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    let mut current = vec![0_usize; right.len() + 1];
    for (i, l) in left.iter().enumerate() {
        current[0] = i + 1;
        for (j, r) in right.iter().enumerate() {
            let cost = usize::from(l != r);
            current[j + 1] = (previous[j] + cost)
                .min(previous[j + 1] + 1)
                .min(current[j] + 1);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[right.len()]
}

fn closest_tag<'a>(value: &str, candidates: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let mut best: Option<(&str, usize)> = None;
    for candidate in candidates {
        let distance = levenshtein(value, candidate);
        if distance <= 2 && best.is_none_or(|(_, best_distance)| distance < best_distance) {
            best = Some((candidate, distance));
        }
    }
    best.map(|(candidate, _)| candidate)
}

fn unique_tag<'a>(tag: &str, taken: impl IntoIterator<Item = &'a str>) -> String {
    let taken: Vec<&str> = taken.into_iter().collect();
    let mut suffix = 2_u32;
    loop {
        let candidate = format!("{tag}-{suffix}");
        if !taken.contains(&candidate.as_str()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn collect_diagnostics(config: &RootConfig, tree: Option<&Node>) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    check_version(config, tree, &mut diagnostics);
    let outbound_tags = check_outbounds(config, tree, &mut diagnostics);
    check_inbounds(config, tree, &mut diagnostics);
    check_route(config, tree, &outbound_tags, &mut diagnostics);
    check_detour_cycles(config, tree, &mut diagnostics);
    check_dns(config, tree, &mut diagnostics);
    diagnostics
}

fn check_version(config: &RootConfig, tree: Option<&Node>, diagnostics: &mut Vec<Diagnostic>) {
    if config.config_version != SUPPORTED_CONFIG_VERSION {
        let fixes = replace_value_fix(
            tree,
            "/config_version",
            &format!("set config_version to {SUPPORTED_CONFIG_VERSION}"),
            SUPPORTED_CONFIG_VERSION.to_string(),
        );
        let mut diagnostic = Diagnostic::error(
            DiagCode::Ord2003,
            "/config_version",
            format!(
                "config_version {} is not supported; this build understands {} — run `ordonnanz migrate`",
                config.config_version, SUPPORTED_CONFIG_VERSION
            ),
        )
        .with_span(span_of(tree, "/config_version"));
        if !fixes.is_empty() {
            diagnostic = diagnostic.with_fixes(fixes);
        }
        diagnostics.push(diagnostic);
    }
}

fn check_outbounds<'a>(
    config: &'a RootConfig,
    tree: Option<&Node>,
    diagnostics: &mut Vec<Diagnostic>,
) -> BTreeSet<&'a str> {
    let mut tags = BTreeSet::new();
    let mut first_definition: BTreeMap<&str, usize> = BTreeMap::new();

    for (index, outbound) in config.outbounds.iter().enumerate() {
        let pointer = format!("/outbounds/{index}/tag");
        if outbound.tag.trim().is_empty() {
            push_error(
                diagnostics,
                tree,
                DiagCode::Ord3101,
                pointer,
                "outbound has an empty tag; every outbound needs a unique tag".to_string(),
            );
            continue;
        }
        if let Some(first) = first_definition.insert(outbound.tag.as_str(), index) {
            let pointer_for_fix = pointer.clone();
            let renamed = unique_tag(
                &outbound.tag,
                config
                    .outbounds
                    .iter()
                    .map(|candidate| candidate.tag.as_str()),
            );
            let fixes = replace_value_fix(
                tree,
                &pointer_for_fix,
                &format!("rename the duplicate to \"{renamed}\""),
                format!("\"{renamed}\""),
            );
            let mut diagnostic = Diagnostic::error(
                DiagCode::Ord3102,
                pointer,
                format!(
                    "outbound tag \"{}\" is defined twice (first at /outbounds/{first}); references are ambiguous",
                    outbound.tag
                ),
            )
            .with_span(span_of(tree, &pointer_for_fix));
            if !fixes.is_empty() {
                diagnostic = diagnostic.with_fixes(fixes);
            }
            diagnostics.push(diagnostic);
            continue;
        }
        tags.insert(outbound.tag.as_str());
    }

    for (index, outbound) in config.outbounds.iter().enumerate() {
        if outbound.kind == OutboundKind::Vless {
            let error =
                match ordonnanz_core::vless_encryption::parse(outbound.encryption.as_deref()) {
                    Ok(Some(_))
                        if outbound
                            .flow
                            .as_deref()
                            .is_some_and(|flow| !flow.trim().is_empty()) =>
                    {
                        Some("VLESS Encryption requires the VLESS flow to be unset".into())
                    }
                    Err(error) => Some(error.to_string()),
                    Ok(_) => None,
                };
            if let Some(error) = error {
                push_error(
                    diagnostics,
                    tree,
                    DiagCode::Ord3113,
                    format!("/outbounds/{index}/encryption"),
                    error,
                );
            }
        }
        if let Some((tls, pin)) = outbound
            .tls
            .as_ref()
            .and_then(|tls| tls.certificate_sha256.as_deref().map(|pin| (tls, pin)))
        {
            let error = if tls.reality.is_some() {
                Some("use either the TLS certificate fingerprint or REALITY authentication")
            } else if crate::model::parse_certificate_sha256(pin).is_none() {
                Some("TLS certificate fingerprint must have 64 hexadecimal digits")
            } else {
                None
            };
            if let Some(error) = error {
                push_error(
                    diagnostics,
                    tree,
                    DiagCode::Ord3112,
                    format!("/outbounds/{index}/tls/certificate_sha256"),
                    error.into(),
                );
            }
        }
        if let Some(detour) = outbound.detour.as_deref() {
            if !tags.contains(detour) && detour != DIRECT_OUTBOUND {
                let pointer = format!("/outbounds/{index}/detour");
                let candidate = closest_tag(
                    detour,
                    tags.iter().copied().chain(std::iter::once(DIRECT_OUTBOUND)),
                );
                let fixes = match candidate {
                    Some(candidate) => replace_value_fix(
                        tree,
                        &pointer,
                        &format!("use defined outbound \"{candidate}\""),
                        format!("\"{candidate}\""),
                    ),
                    None => Vec::new(),
                };
                let mut diagnostic = Diagnostic::error(
                    DiagCode::Ord3105,
                    pointer.clone(),
                    format!("outbound detour \"{detour}\" is not defined"),
                )
                .with_span(span_of(tree, &pointer));
                if !fixes.is_empty() {
                    diagnostic = diagnostic.with_fixes(fixes);
                }
                diagnostics.push(diagnostic);
            }
        }
    }

    tags
}

fn check_inbounds(config: &RootConfig, tree: Option<&Node>, diagnostics: &mut Vec<Diagnostic>) {
    let mut first_definition: BTreeMap<&str, usize> = BTreeMap::new();
    let mut bindings: BTreeMap<(String, u16), usize> = BTreeMap::new();

    for (index, inbound) in config.inbounds.iter().enumerate() {
        if inbound.tag.trim().is_empty() {
            push_error(
                diagnostics,
                tree,
                DiagCode::Ord3101,
                format!("/inbounds/{index}/tag"),
                "inbound has an empty tag; every inbound needs a unique tag".to_string(),
            );
        } else if let Some(first) = first_definition.insert(inbound.tag.as_str(), index) {
            let pointer = format!("/inbounds/{index}/tag");
            let renamed = unique_tag(
                &inbound.tag,
                config
                    .inbounds
                    .iter()
                    .map(|candidate| candidate.tag.as_str()),
            );
            let fixes = replace_value_fix(
                tree,
                &pointer,
                &format!("rename the duplicate to \"{renamed}\""),
                format!("\"{renamed}\""),
            );
            let mut diagnostic = Diagnostic::error(
                DiagCode::Ord3102,
                pointer.clone(),
                format!(
                    "inbound tag \"{}\" is defined twice (first at /inbounds/{first}); references are ambiguous",
                    inbound.tag
                ),
            )
            .with_span(span_of(tree, &pointer));
            if !fixes.is_empty() {
                diagnostic = diagnostic.with_fixes(fixes);
            }
            diagnostics.push(diagnostic);
        }

        if let Some(port) = inbound.listen_port {
            let listen = inbound
                .listen
                .clone()
                .unwrap_or_else(|| "0.0.0.0".to_string());
            if let Some(first) = bindings.insert((listen.clone(), port), index) {
                push_error(
                    diagnostics,
                    tree,
                    DiagCode::Ord3103,
                    format!("/inbounds/{index}/listen_port"),
                    format!(
                        "inbounds /inbounds/{first} and /inbounds/{index} both bind {listen}:{port}"
                    ),
                );
            }
        }
    }
}

fn check_route<'a>(
    config: &'a RootConfig,
    tree: Option<&Node>,
    outbound_tags: &BTreeSet<&'a str>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut referenced: BTreeSet<&str> = BTreeSet::new();
    check_balancers(config, tree, outbound_tags, &mut referenced, diagnostics);

    for (index, rule) in config.route.rules.iter().enumerate() {
        for (matcher_index, pattern) in rule.domain_regex.iter().enumerate() {
            if let Err(error) =
                ordonnanz_route::validate_domain_regexes(std::slice::from_ref(pattern))
            {
                let reason = error
                    .lines()
                    .last()
                    .unwrap_or("invalid regular expression")
                    .trim();
                push_error(
                    diagnostics,
                    tree,
                    DiagCode::Ord3104,
                    format!("/route/rules/{index}/domain_regex/{matcher_index}"),
                    format!("route rule {index} has invalid domain_regex: {reason}"),
                );
            }
        }
        for (matcher_index, cidr) in rule.ip_cidr.iter().enumerate() {
            if cidr.parse::<ipnet::IpNet>().is_err() {
                push_error(
                    diagnostics,
                    tree,
                    DiagCode::Ord3104,
                    format!("/route/rules/{index}/ip_cidr/{matcher_index}"),
                    format!("route rule {index} has invalid ip_cidr `{cidr}`"),
                );
            }
        }
        let Some(outbound) = rule.outbound.as_deref() else {
            continue;
        };
        if outbound_tags.contains(outbound)
            || outbound == DIRECT_OUTBOUND
            || outbound == REJECT_OUTBOUND
        {
            referenced.insert(outbound);
        } else {
            let pointer = format!("/route/rules/{index}/outbound");
            let candidate = closest_tag(
                outbound,
                outbound_tags
                    .iter()
                    .copied()
                    .chain([DIRECT_OUTBOUND, REJECT_OUTBOUND]),
            );
            let fixes = match candidate {
                Some(candidate) => replace_value_fix(
                    tree,
                    &pointer,
                    &format!("use defined outbound \"{candidate}\""),
                    format!("\"{candidate}\""),
                ),
                None => Vec::new(),
            };
            let mut diagnostic = Diagnostic::error(
                DiagCode::Ord3105,
                pointer.clone(),
                format!("route rule {index} selects outbound \"{outbound}\", which is not defined"),
            )
            .with_span(span_of(tree, &pointer));
            if !fixes.is_empty() {
                diagnostic = diagnostic.with_fixes(fixes);
            }
            diagnostics.push(diagnostic);
        }
    }

    if let Some(outbound) = config.route.final_outbound.as_deref() {
        if outbound_tags.contains(outbound)
            || outbound == DIRECT_OUTBOUND
            || outbound == REJECT_OUTBOUND
        {
            referenced.insert(outbound);
        } else {
            let candidate = closest_tag(
                outbound,
                outbound_tags
                    .iter()
                    .copied()
                    .chain([DIRECT_OUTBOUND, REJECT_OUTBOUND]),
            );
            let fixes = match candidate {
                Some(candidate) => replace_value_fix(
                    tree,
                    "/route/final",
                    &format!("use defined outbound \"{candidate}\""),
                    format!("\"{candidate}\""),
                ),
                None => Vec::new(),
            };
            let mut diagnostic = Diagnostic::error(
                DiagCode::Ord3105,
                "/route/final",
                format!("route final outbound \"{outbound}\" is not defined"),
            )
            .with_span(span_of(tree, "/route/final"));
            if !fixes.is_empty() {
                diagnostic = diagnostic.with_fixes(fixes);
            }
            diagnostics.push(diagnostic);
        }
    }

    for (index, outbound) in config.outbounds.iter().enumerate() {
        if let Some(detour) = outbound.detour.as_deref() {
            referenced.insert(detour);
        }
        if !outbound.tag.trim().is_empty() && !referenced.contains(outbound.tag.as_str()) {
            push_warning(
                diagnostics,
                tree,
                DiagCode::Ord3201,
                format!("/outbounds/{index}/tag"),
                format!(
                    "outbound \"{}\" is never selected: no route rule, not final, not a detour target",
                    outbound.tag
                ),
            );
        }
    }
}

fn check_balancers<'a>(
    config: &'a RootConfig,
    tree: Option<&Node>,
    outbound_tags: &BTreeSet<&'a str>,
    referenced: &mut BTreeSet<&'a str>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let route = &config.route;
    let tags: Vec<_> = config
        .outbounds
        .iter()
        .map(|outbound| outbound.tag.clone())
        .collect();
    let mut group_tags = BTreeSet::new();
    let observed = route
        .observatory
        .as_ref()
        .map(ObservatoryConfig::subject_selector);
    let mut issue = |pointer: String, message: String| {
        push_error(diagnostics, tree, DiagCode::Ord3110, pointer, message);
    };
    for (index, group) in route.balancers.iter().enumerate() {
        let pointer = format!("/route/balancers/{index}");
        if group.tag.trim().is_empty()
            || outbound_tags.contains(group.tag.as_str())
            || matches!(group.tag.as_str(), DIRECT_OUTBOUND | REJECT_OUTBOUND)
            || !group_tags.insert(group.tag.as_str())
        {
            issue(
                format!("{pointer}/tag"),
                "choose a unique group tag distinct from outbound tags".to_string(),
            );
        }
        match group.compile(&tags) {
            Ok(compiled) => {
                for member in compiled.members() {
                    if let Some(tag) = outbound_tags.get(member) {
                        referenced.insert(*tag);
                    }
                }
                if matches!(
                    group.strategy,
                    BalancerStrategy::LeastPing | BalancerStrategy::LeastLoad
                ) && !observed.is_some_and(|prefixes| {
                    compiled
                        .members()
                        .any(|tag| prefixes.iter().any(|prefix| tag.starts_with(prefix)))
                }) {
                    issue(
                        format!("{pointer}/strategy"),
                        "this strategy needs an observatory that covers at least one group member"
                            .to_string(),
                    );
                }
            }
            Err(error) => issue(pointer, error.to_string()),
        }
        if let Some(fallback) = &group.fallback {
            referenced.insert(fallback);
        }
    }

    for (index, rule) in route.rules.iter().enumerate() {
        if let Some(group) = &rule.balancer {
            let pointer = format!("/route/rules/{index}/balancer");
            if rule.outbound.is_some() {
                issue(
                    pointer,
                    "choose either an outbound or a balancer".to_string(),
                );
            } else if !group_tags.contains(group.as_str()) {
                issue(pointer, "balancer target is not defined".to_string());
            }
        }
    }
    if let Some(group) = &route.final_balancer {
        let pointer = "/route/final_balancer".to_string();
        if route.final_outbound.is_some() {
            issue(
                pointer,
                "choose either a final outbound or a final balancer".to_string(),
            );
        } else if !group_tags.contains(group.as_str()) {
            issue(pointer, "final balancer is not defined".to_string());
        }
    }
    if let Some(observatory) = &route.observatory {
        for (field, message) in invalid_probe_fields(observatory, outbound_tags) {
            issue(format!("/route/observatory/{field}"), message.to_string());
        }
    }
}

fn invalid_probe_fields(
    observatory: &ObservatoryConfig,
    outbound_tags: &BTreeSet<&str>,
) -> Vec<(&'static str, &'static str)> {
    let mut invalid = Vec::new();
    let subjects = observatory.subject_selector();
    if subjects.is_empty()
        || subjects.iter().any(|prefix| {
            prefix.is_empty() || !outbound_tags.iter().any(|tag| tag.starts_with(prefix))
        })
    {
        invalid.push((
            "subject_selector",
            "each probe prefix must match a configured outbound",
        ));
    }
    let (urls, delays): ([_; 2], [_; 2]) = match observatory {
        ObservatoryConfig::Background {
            probe_url,
            probe_interval,
            ..
        } => (
            [("probe_url", probe_url.as_deref()), ("", None)],
            [("probe_interval", probe_interval.as_deref()), ("", None)],
        ),
        ObservatoryConfig::Burst { probe, .. } => {
            if probe.sampling == Some(0) {
                invalid.push(("probe/sampling", "keep at least one recent probe result"));
            }
            if probe
                .http_method
                .as_deref()
                .is_some_and(|method| !matches!(method, "GET" | "HEAD"))
            {
                invalid.push(("probe/http_method", "use GET or HEAD to check reachability"));
            }
            (
                [
                    ("probe/destination", probe.destination.as_deref()),
                    (
                        "probe/connectivity",
                        probe.connectivity.as_deref().filter(|url| !url.is_empty()),
                    ),
                ],
                [
                    ("probe/interval", probe.interval.as_deref()),
                    ("probe/timeout", probe.timeout.as_deref()),
                ],
            )
        }
    };
    for (field, url) in urls {
        if url.is_some_and(|url| !valid_probe_url(url)) {
            invalid.push((
                field,
                "use an absolute HTTP or HTTPS URL without embedded credentials",
            ));
        }
    }
    for (field, duration) in delays {
        if duration
            .is_some_and(|value| parse_duration(value).is_none_or(|delay| delay == Duration::ZERO))
        {
            invalid.push((field, "use a positive duration such as 10s"));
        }
    }
    invalid
}

fn valid_probe_url(value: &str) -> bool {
    value.parse::<http::Uri>().ok().is_some_and(|uri| {
        matches!(uri.scheme_str(), Some("http" | "https"))
            && uri.authority().is_some_and(|authority| {
                !authority.as_str().contains('@') && !authority.host().is_empty()
            })
    })
}

fn check_detour_cycles(
    config: &RootConfig,
    tree: Option<&Node>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut detour_of: BTreeMap<&str, (&str, String)> = BTreeMap::new();
    for (index, outbound) in config.outbounds.iter().enumerate() {
        if let Some(detour) = outbound.detour.as_deref() {
            detour_of.insert(
                outbound.tag.as_str(),
                (detour, format!("/outbounds/{index}/detour")),
            );
        }
    }

    let mut reported: BTreeSet<String> = BTreeSet::new();
    for start in detour_of.keys() {
        let mut chain = vec![*start];
        let mut current = *start;
        while let Some((next, _)) = detour_of.get(current) {
            if *next == *start {
                let mut canonical = chain.clone();
                canonical.sort_unstable();
                if reported.insert(canonical.join(",")) {
                    let pointer = detour_of
                        .get(current)
                        .map(|(_, pointer)| pointer.clone())
                        .unwrap_or_default();
                    let fixes = replace_value_fix(
                        tree,
                        &pointer,
                        "point this detour at direct to break the cycle",
                        format!("\"{DIRECT_OUTBOUND}\""),
                    );
                    let mut diagnostic = Diagnostic::error(
                        DiagCode::Ord3108,
                        pointer.clone(),
                        format!(
                            "outbound chain {} -> {} never terminates",
                            chain.join(" -> "),
                            start
                        ),
                    )
                    .with_span(span_of(tree, &pointer));
                    if !fixes.is_empty() {
                        diagnostic = diagnostic.with_fixes(fixes);
                    }
                    diagnostics.push(diagnostic);
                }
                break;
            }
            if chain.contains(next) {
                break;
            }
            chain.push(next);
            current = next;
        }
    }
}

fn check_dns(config: &RootConfig, tree: Option<&Node>, diagnostics: &mut Vec<Diagnostic>) {
    let mut tags: BTreeSet<&str> = BTreeSet::new();
    let mut first_definition: BTreeMap<&str, usize> = BTreeMap::new();

    for (index, server) in config.dns.servers.iter().enumerate() {
        if server.tag.trim().is_empty() {
            push_error(
                diagnostics,
                tree,
                DiagCode::Ord3101,
                format!("/dns/servers/{index}/tag"),
                "resolver has an empty tag; every resolver needs a unique tag".to_string(),
            );
            continue;
        }
        if let Some(first) = first_definition.insert(server.tag.as_str(), index) {
            let pointer = format!("/dns/servers/{index}/tag");
            let renamed = unique_tag(
                &server.tag,
                config
                    .dns
                    .servers
                    .iter()
                    .map(|candidate| candidate.tag.as_str()),
            );
            let fixes = replace_value_fix(
                tree,
                &pointer,
                &format!("rename the duplicate to \"{renamed}\""),
                format!("\"{renamed}\""),
            );
            let mut diagnostic = Diagnostic::error(
                DiagCode::Ord3102,
                pointer.clone(),
                format!(
                    "resolver tag \"{}\" is defined twice (first at /dns/servers/{first})",
                    server.tag
                ),
            )
            .with_span(span_of(tree, &pointer));
            if !fixes.is_empty() {
                diagnostic = diagnostic.with_fixes(fixes);
            }
            diagnostics.push(diagnostic);
            continue;
        }
        tags.insert(server.tag.as_str());
    }

    for (index, rule) in config.dns.rules.iter().enumerate() {
        if !tags.contains(rule.server.as_str()) && rule.server != SYSTEM_DNS_SERVER {
            let pointer = format!("/dns/rules/{index}/server");
            let candidate = closest_tag(
                &rule.server,
                tags.iter()
                    .copied()
                    .chain(std::iter::once(SYSTEM_DNS_SERVER)),
            );
            let fixes = match candidate {
                Some(candidate) => replace_value_fix(
                    tree,
                    &pointer,
                    &format!("use defined resolver \"{candidate}\""),
                    format!("\"{candidate}\""),
                ),
                None => Vec::new(),
            };
            let mut diagnostic = Diagnostic::error(
                DiagCode::Ord3105,
                pointer.clone(),
                format!(
                    "dns rule {index} selects resolver \"{}\", which is not defined",
                    rule.server
                ),
            )
            .with_span(span_of(tree, &pointer));
            if !fixes.is_empty() {
                diagnostic = diagnostic.with_fixes(fixes);
            }
            diagnostics.push(diagnostic);
        }
    }

    if let Some(server) = config.dns.final_server.as_deref() {
        if !tags.contains(server) && server != SYSTEM_DNS_SERVER {
            let candidate = closest_tag(
                server,
                tags.iter()
                    .copied()
                    .chain(std::iter::once(SYSTEM_DNS_SERVER)),
            );
            let fixes = match candidate {
                Some(candidate) => replace_value_fix(
                    tree,
                    "/dns/final",
                    &format!("use defined resolver \"{candidate}\""),
                    format!("\"{candidate}\""),
                ),
                None => Vec::new(),
            };
            let mut diagnostic = Diagnostic::error(
                DiagCode::Ord3105,
                "/dns/final",
                format!("dns final resolver \"{server}\" is not defined"),
            )
            .with_span(span_of(tree, "/dns/final"));
            if !fixes.is_empty() {
                diagnostic = diagnostic.with_fixes(fixes);
            }
            diagnostics.push(diagnostic);
        }
    }
}
