//! G-02 endpoint discovery: labelled observations with confidence, source policy and
//! expiry. DNS answers are always `dns_front` labels and shared CDN prefixes never
//! qualify as match-host game endpoints.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::profile::{EndpointSources, GameProfile, SourceConfig};

/// Label class for a discovered endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointClass {
    /// Match host observed from the client's actual flow.
    MatchHostObserved,
    /// Publisher relay.
    Relay,
    /// Publisher ASN prefix.
    PublisherAsn,
    /// Shared CDN edge range.
    SharedCdn,
    /// DNS answer front.
    DnsFront,
    /// Publisher datacenter city.
    PublisherCity,
}

impl EndpointClass {
    fn priority(self) -> u8 {
        match self {
            Self::MatchHostObserved => 6,
            Self::Relay => 5,
            Self::PublisherCity => 4,
            Self::PublisherAsn => 3,
            Self::SharedCdn => 2,
            Self::DnsFront => 1,
        }
    }

    /// Whether the label is safe as a game flow endpoint (shared CDN and DNS fronts
    /// are useful only for "do not tunnel downloads" guidance).
    pub const fn is_game_route_eligible(self) -> bool {
        matches!(
            self,
            Self::MatchHostObserved | Self::Relay | Self::PublisherAsn | Self::PublisherCity
        )
    }
}

/// Raw endpoint observation provided by a source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    /// Observed address.
    pub addr: SocketAddr,
    /// Source key: `client_observed`, `publisher_list`, `dns` or `asn_prefixes`.
    pub source: String,
    /// Claimed class (coerced by source policy where necessary).
    #[serde(default)]
    pub class: Option<EndpointClass>,
    /// Confidence in `0..=1`.
    pub confidence: f64,
    /// Observation timestamp (Unix seconds).
    pub observed_at: u64,
    /// Optional explicit expiry (Unix seconds).
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// A discovered endpoint after source policy, labelling, expiry and merging.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscoveredEndpoint {
    /// Endpoint address.
    pub addr: SocketAddr,
    /// Final label class.
    pub class: EndpointClass,
    /// Source that supplied the winning observation.
    pub source: String,
    /// Confidence in `0..=1`.
    pub confidence: f64,
    /// Expiry timestamp (Unix seconds).
    pub expires_at: u64,
}

fn parse_duration(text: &str) -> Option<u64> {
    let mut chars = text.chars();
    let unit = chars.next_back()?;
    let number = chars.collect::<String>().parse::<u64>().ok()?;
    match unit {
        's' => Some(number),
        'm' => Some(number.saturating_mul(60)),
        'h' => Some(number.saturating_mul(3_600)),
        'd' => Some(number.saturating_mul(86_400)),
        _ => None,
    }
}

fn source_ttl(config: &SourceConfig) -> Option<u64> {
    config
        .ttl
        .as_deref()
        .and_then(parse_duration)
        .or_else(|| config.refresh.as_deref().and_then(parse_duration))
}

fn validate_source(
    sources: &EndpointSources,
    source: &str,
) -> Result<(EndpointClass, Option<u64>, f64), String> {
    match source {
        "client_observed" => {
            if !sources.client_observed.enabled {
                return Err("client_observed source is disabled".to_string());
            }
            Ok((
                EndpointClass::MatchHostObserved,
                source_ttl(&sources.client_observed),
                1.0,
            ))
        }
        "publisher_list" => {
            let config = sources
                .publisher_list
                .as_ref()
                .filter(|config| config.enabled)
                .ok_or_else(|| "publisher_list source is disabled".to_string())?;
            Ok((EndpointClass::Relay, source_ttl(config), 1.0))
        }
        "dns" => {
            let config = sources
                .dns
                .as_ref()
                .filter(|config| config.enabled)
                .ok_or_else(|| "dns source is disabled".to_string())?;
            if config
                .usage
                .as_deref()
                .is_some_and(|usage| usage != "label_only")
            {
                return Err("dns source must be label_only".to_string());
            }
            // DNS fronts are weak labels; confidence is capped regardless of input.
            Ok((EndpointClass::DnsFront, source_ttl(config), 0.3))
        }
        "asn_prefixes" => {
            let config = sources
                .asn_prefixes
                .as_ref()
                .filter(|config| config.enabled)
                .ok_or_else(|| "asn_prefixes source is disabled".to_string())?;
            Ok((EndpointClass::PublisherAsn, source_ttl(config), 1.0))
        }
        other => Err(format!("unknown endpoint source `{other}`")),
    }
}

/// Apply game source policy to raw observations and return live, merged endpoints.
///
/// Invalid observations (unknown source, disabled source, bad confidence or malformed
/// timestamp) are ignored, just like stale observations. The result is sorted by address.
pub fn discover_endpoints(
    game: &GameProfile,
    observations: &[Observation],
    now: u64,
    default_ttl_s: u64,
) -> Vec<DiscoveredEndpoint> {
    let mut merged: BTreeMap<SocketAddr, DiscoveredEndpoint> = BTreeMap::new();
    for observation in observations {
        if !observation.confidence.is_finite() || !(0.0..=1.0).contains(&observation.confidence) {
            continue;
        }
        let Ok((source_class, ttl, confidence_cap)) =
            validate_source(&game.endpoint_sources, &observation.source)
        else {
            continue;
        };
        let class = match observation.source.as_str() {
            "client_observed" => EndpointClass::MatchHostObserved,
            "publisher_list" => match observation.class {
                Some(EndpointClass::PublisherCity) => EndpointClass::PublisherCity,
                Some(EndpointClass::Relay) | None => EndpointClass::Relay,
                Some(_) => continue,
            },
            "dns" => EndpointClass::DnsFront,
            "asn_prefixes" => match observation.class {
                Some(EndpointClass::SharedCdn) => EndpointClass::SharedCdn,
                Some(EndpointClass::PublisherAsn) | None => EndpointClass::PublisherAsn,
                Some(_) => continue,
            },
            _ => source_class,
        };
        let expires_at = observation.expires_at.unwrap_or_else(|| {
            observation
                .observed_at
                .saturating_add(ttl.unwrap_or(default_ttl_s))
        });
        if expires_at <= now || expires_at <= observation.observed_at {
            continue;
        }
        let confidence = observation.confidence.min(confidence_cap);
        let candidate = DiscoveredEndpoint {
            addr: observation.addr,
            class,
            source: observation.source.clone(),
            confidence,
            expires_at,
        };
        match merged.get(&observation.addr) {
            Some(existing)
                if existing.confidence > confidence
                    || (existing.confidence == confidence
                        && existing.class.priority() >= class.priority()) => {}
            _ => {
                merged.insert(observation.addr, candidate);
            }
        }
    }
    merged.into_values().collect()
}

/// Filter discovered endpoints to those safe for game-flow routing.
pub fn game_route_endpoints(endpoints: &[DiscoveredEndpoint]) -> Vec<DiscoveredEndpoint> {
    endpoints
        .iter()
        .filter(|endpoint| endpoint.class.is_game_route_eligible())
        .cloned()
        .collect()
}
