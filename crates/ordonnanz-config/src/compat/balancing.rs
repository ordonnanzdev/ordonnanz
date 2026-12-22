//! Import outbound groups as typed data and reject partial imports that would change routing.

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;

use super::{CompatError, Endpoint, RoutePolicy, malformed};
use crate::{BalancerConfig, BalancerStrategy, LeastLoadConfig, Network, RouteRule};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Group {
    tag: String,
    selector: Vec<String>,
    fallback_tag: Option<String>,
    #[serde(default)]
    strategy: Strategy,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Strategy {
    #[serde(rename = "type", default)]
    kind: Option<StrategyType>,
    settings: Option<LeastLoadConfig>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
enum StrategyType {
    #[default]
    Random,
    RoundRobin,
    LeastPing,
    LeastLoad,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Rule {
    #[serde(rename = "type")]
    kind: Option<String>,
    outbound_tag: Option<String>,
    balancer_tag: Option<String>,
    #[serde(default)]
    inbound_tag: Vec<String>,
    #[serde(default)]
    domain: Vec<String>,
    #[serde(default)]
    ip: Vec<String>,
    network: Option<String>,
    #[serde(default)]
    protocol: Vec<String>,
}

fn invalid(pointer: &str, reason: &str) -> CompatError {
    malformed("xray", format!("{pointer}: {reason}"))
}

fn parse<T: DeserializeOwned>(value: Value, pointer: &str) -> Result<T, CompatError> {
    serde_json::from_value(value).map_err(|_| {
        invalid(
            pointer,
            "unsupported field or invalid value in routing policy",
        )
    })
}

pub(super) fn import_policy(
    source: &Value,
    outbounds: &[Value],
    endpoints: &[Endpoint],
) -> Result<RoutePolicy, CompatError> {
    let mut policy = RoutePolicy {
        final_outbound: endpoints.first().map(|endpoint| endpoint.tag.clone()),
        ..RoutePolicy::default()
    };
    let routing = source.get("routing");
    let rules = routing.and_then(|routing| routing.get("rules"));
    let groups = routing.and_then(|routing| routing.get("balancers"));
    let background = source.get("observatory");
    let burst = source.get("burstObservatory");
    let targets_group = rules
        .and_then(Value::as_array)
        .is_some_and(|rules| rules.iter().any(|rule| rule.get("balancerTag").is_some()));
    if groups.is_none() && !targets_group && background.is_none() && burst.is_none() {
        return Ok(policy);
    }

    if let Some(routing) = routing {
        let routing = routing
            .as_object()
            .ok_or_else(|| invalid("$.routing", "expected an object"))?;
        if routing
            .keys()
            .any(|key| !matches!(key.as_str(), "rules" | "balancers" | "domainStrategy"))
            || routing
                .get("domainStrategy")
                .is_some_and(|value| value.as_str() != Some("AsIs"))
        {
            return Err(invalid(
                "$.routing",
                "this routing option cannot be imported with outbound balancing",
            ));
        }
    }

    let available: BTreeSet<_> = endpoints
        .iter()
        .map(|endpoint| endpoint.tag.as_str())
        .collect();
    let original: Vec<_> = outbounds
        .iter()
        .map(|outbound| {
            outbound
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("proxy")
        })
        .collect();
    let unique: BTreeSet<_> = original.iter().copied().collect();
    if unique.len() != original.len() || unique.contains("") {
        return Err(invalid(
            "$.outbounds",
            "outbound tags must be nonempty and unique",
        ));
    }
    if original.first().is_some_and(|tag| !available.contains(tag)) {
        return Err(invalid(
            "$.outbounds[0]",
            "cannot preserve the default outbound",
        ));
    }

    let mut group_tags = BTreeSet::new();
    if let Some(groups) = groups {
        let groups = groups
            .as_array()
            .ok_or_else(|| invalid("$.routing.balancers", "expected an array"))?;
        for (index, value) in groups.iter().enumerate() {
            let pointer = format!("$.routing.balancers[{index}]");
            let group: Group = parse(value.clone(), &pointer)?;
            if group.tag.trim().is_empty() || !group_tags.insert(group.tag.clone()) {
                return Err(invalid(&pointer, "group tags must be nonempty and unique"));
            }
            if group.selector.is_empty() || group.selector.iter().any(String::is_empty) {
                return Err(invalid(
                    &pointer,
                    "expected at least one nonempty outbound prefix",
                ));
            }
            let mut selected = original
                .iter()
                .copied()
                .filter(|tag| group.selector.iter().any(|prefix| tag.starts_with(prefix)))
                .peekable();
            if selected.peek().is_none() || selected.any(|tag| !available.contains(tag)) {
                return Err(invalid(
                    &pointer,
                    "an outbound selector has no members or includes an outbound that could not be imported",
                ));
            }
            let fallback = group.fallback_tag.filter(|tag| !tag.is_empty());
            if fallback
                .as_deref()
                .is_some_and(|tag| !available.contains(tag))
            {
                return Err(invalid(
                    &pointer,
                    "the fallback outbound could not be imported",
                ));
            }
            let strategy = match group.strategy.kind.unwrap_or_default() {
                StrategyType::Random => BalancerStrategy::Random,
                StrategyType::RoundRobin => BalancerStrategy::RoundRobin,
                StrategyType::LeastPing => BalancerStrategy::LeastPing,
                StrategyType::LeastLoad => BalancerStrategy::LeastLoad,
            };
            let settings = group
                .strategy
                .settings
                .filter(|settings| settings != &LeastLoadConfig::default());
            if settings.is_some() && strategy != BalancerStrategy::LeastLoad {
                return Err(invalid(
                    &pointer,
                    "strategy settings require least-load selection",
                ));
            }
            policy.balancers.push(BalancerConfig {
                tag: group.tag,
                members: Vec::new(),
                selector: group.selector,
                fallback,
                strategy,
                settings,
            });
        }
    }

    if let Some(rules) = rules {
        let rules = rules
            .as_array()
            .ok_or_else(|| invalid("$.routing.rules", "expected an array"))?;
        for (index, value) in rules.iter().enumerate() {
            let pointer = format!("$.routing.rules[{index}]");
            let rule = parse(value.clone(), &pointer)?;
            policy
                .rules
                .push(import_rule(rule, &available, &group_tags, &pointer)?);
        }
    }

    let (observatory, mode, pointer) = match (background, burst) {
        (None, None) => return Ok(policy),
        (Some(value), None) => (value, "background", "$.observatory"),
        (None, Some(value)) => (value, "burst", "$.burstObservatory"),
        (Some(_), Some(_)) => {
            return Err(invalid("$.observatory", "choose a single observation mode"));
        }
    };
    let mut observatory = observatory
        .as_object()
        .cloned()
        .ok_or_else(|| invalid(pointer, "expected an object"))?;
    if observatory
        .insert("mode".to_string(), Value::String(mode.to_string()))
        .is_some()
    {
        return Err(invalid(pointer, "unexpected observation mode field"));
    }
    policy.observatory = Some(parse(Value::Object(observatory), pointer)?);
    Ok(policy)
}

fn import_rule(
    source: Rule,
    outbounds: &BTreeSet<&str>,
    groups: &BTreeSet<String>,
    pointer: &str,
) -> Result<RouteRule, CompatError> {
    if source.kind.as_deref().is_some_and(|kind| kind != "field") {
        return Err(invalid(pointer, "only field rules are supported"));
    }
    match (
        source.outbound_tag.as_deref(),
        source.balancer_tag.as_deref(),
    ) {
        (Some(outbound), None) if outbounds.contains(outbound) => {}
        (None, Some(group)) if groups.contains(group) => {}
        _ => {
            return Err(invalid(
                pointer,
                "expected one available outbound or balancer target",
            ));
        }
    }
    if !source.ip.is_empty() && !source.domain.is_empty() {
        return Err(invalid(
            pointer,
            "cannot preserve combined domain and IP conditions",
        ));
    }
    let network = match source.network.as_deref() {
        None | Some("" | "tcp,udp" | "udp,tcp") => None,
        Some("tcp") => Some(Network::Tcp),
        Some("udp") => Some(Network::Udp),
        Some(_) => return Err(invalid(pointer, "unsupported network condition")),
    };
    if source.protocol.len() > 1 {
        return Err(invalid(
            pointer,
            "multiple protocol conditions cannot be imported",
        ));
    }
    let mut rule = RouteRule {
        outbound: source.outbound_tag,
        balancer: source.balancer_tag,
        inbound_tag: source.inbound_tag,
        network,
        protocol: source.protocol.into_iter().next(),
        ..RouteRule::default()
    };
    for matcher in source.domain {
        let (kind, text) = matcher
            .split_once(':')
            .unwrap_or(("keyword", matcher.as_str()));
        let target = match kind {
            "full" => &mut rule.domain,
            "domain" => &mut rule.domain_suffix,
            "keyword" => &mut rule.domain_keyword,
            "regexp" => &mut rule.domain_regex,
            "geosite" if !text.contains('@') => &mut rule.geosite,
            _ => return Err(invalid(pointer, "unsupported domain matcher")),
        };
        if text.is_empty() {
            return Err(invalid(pointer, "empty domain matcher"));
        }
        target.push(text.to_string());
    }
    for matcher in source.ip {
        if let Some(code) = matcher
            .strip_prefix("geoip:")
            .filter(|code| !code.is_empty() && !code.starts_with('!'))
        {
            rule.geoip.push(code.to_string());
        } else if let Ok(ip) = matcher.parse::<IpAddr>() {
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            rule.ip_cidr.push(format!("{ip}/{prefix}"));
        } else if matcher.parse::<ipnet::IpNet>().is_ok() {
            rule.ip_cidr.push(matcher);
        } else {
            return Err(invalid(pointer, "unsupported IP matcher"));
        }
    }
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{CanonicalConfig, FormatId, RootConfig};

    fn document() -> Value {
        let outbounds: Vec<_> = ["edge-one", "edge-two", "backup"]
            .iter()
            .map(|tag| {
                json!({
                    "protocol": "vless",
                    "tag": tag,
                    "settings": { "vnext": [{
                        "address": format!("{tag}.example.test"),
                        "port": 443,
                        "users": [{"id": "00000000-0000-4000-8000-000000000001"}]
                    }]}
                })
            })
            .collect();
        json!({
            "outbounds": outbounds,
            "routing": {
                "balancers": [{
                    "tag": "pool",
                    "selector": ["edge-"],
                    "fallbackTag": "backup",
                    "strategy": {"type": "leastLoad", "settings": {
                        "expected": 2, "maxRTT": "1s", "tolerance": 0.1,
                        "baselines": ["100ms"],
                        "costs": [{"match": "edge-two", "value": 2}]
                    }}
                }],
                "rules": [{
                    "type": "field", "inboundTag": ["local"],
                    "domain": ["domain:example.test"], "balancerTag": "pool"
                }]
            },
            "burstObservatory": {
                "subjectSelector": ["edge-"],
                "pingConfig": {"destination": "https://probe.example.test", "sampling": 4,
                               "timeout": "4s", "httpMethod": "HEAD"}
            }
        })
    }

    fn import(value: &Value) -> Result<CanonicalConfig, CompatError> {
        crate::import_xray(&serde_json::to_vec(value).unwrap())
    }

    #[test]
    fn imports_three_outbounds_group_rules_and_burst_observation() {
        let config = import(&document()).unwrap();

        assert_eq!(config.endpoints.len(), 3);
        assert!(config.losses.is_empty());
        let group = &config.route.balancers[0];
        assert_eq!(group.selector, ["edge-"]);
        assert_eq!(group.fallback.as_deref(), Some("backup"));
        assert_eq!(group.strategy, BalancerStrategy::LeastLoad);
        let settings = group.settings.as_ref().unwrap();
        assert_eq!(settings.max_rtt.as_deref(), Some("1s"));
        assert_eq!(settings.expected, 2);
        assert_eq!(settings.costs[0].pattern, "edge-two");
        let rule = &config.route.rules[0];
        assert_eq!(rule.balancer.as_deref(), Some("pool"));
        assert_eq!(rule.inbound_tag, ["local"]);
        assert_eq!(rule.domain_suffix, ["example.test"]);
        assert!(matches!(
            config.route.observatory.unwrap(),
            crate::ObservatoryConfig::Burst { probe, .. }
                if probe.sampling == Some(4) && probe.http_method.as_deref() == Some("HEAD")
        ));
    }

    #[test]
    fn imports_background_observations_and_the_default_strategy() {
        let mut source = document();
        source.as_object_mut().unwrap().remove("burstObservatory");
        source["observatory"] = json!({
            "subjectSelector": ["edge-"], "probeUrl": "https://probe.example.test",
            "probeInterval": "10s", "enableConcurrency": true
        });
        source["routing"]["balancers"][0]
            .as_object_mut()
            .unwrap()
            .remove("strategy");
        let config = import(&source).unwrap();

        assert_eq!(config.route.balancers[0].strategy, BalancerStrategy::Random);
        assert!(matches!(
            config.route.observatory.unwrap(),
            crate::ObservatoryConfig::Background {
                enable_concurrency: true,
                ..
            }
        ));
    }

    #[test]
    fn refuses_to_drop_an_unsupported_group_member_or_route_condition() {
        let mut source = document();
        source["outbounds"][1]["protocol"] = json!("unsupported");
        let error = import(&source).unwrap_err().to_string();
        assert!(error.contains("$.routing.balancers[0]"), "{error}");

        let mut source = document();
        source["routing"]["rules"][0]["port"] = json!("443");
        let error = import(&source).unwrap_err().to_string();
        assert!(error.contains("$.routing.rules[0]"), "{error}");
    }

    #[test]
    fn canonical_conversion_keeps_native_group_targets() {
        let root: RootConfig = serde_json::from_value(json!({
            "config_version": 1,
            "route": {
                "final_balancer": "pool",
                "balancers": [{"tag": "pool", "members": ["east", "west"], "strategy": "round_robin"}]
            }
        }))
        .unwrap();

        let config = CanonicalConfig::from_root_config(&root, FormatId::Canonical);
        assert_eq!(config.route.final_balancer.as_deref(), Some("pool"));
        assert_eq!(config.route.balancers[0].members, ["east", "west"]);
        assert_eq!(
            config.route.balancers[0].strategy,
            BalancerStrategy::RoundRobin
        );
    }
}
