//! Optional browser hints. Never create routes, process identities or game reservations.
use crate::routing_bypass::optimizer_sets;
use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    path::Path,
};

// Service-specific tags only. No countries, shared CDN ranges or multi-service IP owners.
const SERVICES: &[(&str, &str)] = &[
    ("geosite-telegram", "telegram"),
    ("geosite-whatsapp", "whatsapp"),
    ("geosite-discord", "discord"),
    ("geosite-signal", "signal"),
    ("geosite-slack", "slack"),
    ("geosite-zoom", "zoom"),
    ("geosite-line", "line"),
    ("geosite-viber", "viber"),
    ("geosite-webex", "webex"),
    ("geosite-instagram", "instagram"),
    ("geosite-threads", "threads"),
    ("geosite-facebook", "facebook"),
    ("geosite-tiktok", "tiktok"),
    ("geosite-reddit", "reddit"),
    ("geosite-linkedin", "linkedin"),
    ("geosite-pinterest", "pinterest"),
    ("geosite-tumblr", "tumblr"),
    ("geosite-vk", "vk"),
    ("geosite-quora", "quora"),
    ("geosite-medium", "medium"),
    ("geosite-cursor", "cursor"),
    ("geosite-deepseek", "deepseek"),
    ("geosite-perplexity", "perplexity"),
    ("geosite-docker", "docker"),
    ("geosite-github", "github"),
    ("geosite-gitlab", "gitlab"),
    ("geosite-onedrive", "onedrive"),
    ("geosite-dropbox", "dropbox"),
    ("geosite-netflix", "netflix"),
    ("geosite-youtube", "youtube"),
    ("geosite-spotify", "spotify"),
    ("geosite-twitch", "twitch"),
    ("geosite-primevideo", "primevideo"),
    ("geosite-vimeo", "vimeo"),
    ("geosite-steam", "steam"),
    ("geosite-riot", "riot"),
    ("geosite-xbox", "xbox"),
    ("geosite-twitter", "x-social"),
    ("geosite-x", "x-social"),
    ("geosite-google-gemini", "gemini"),
    ("geosite-disney", "disneyplus"),
    ("geosite-npmjs", "npm"),
    ("geosite-epicgames", "epic"),
    ("geosite-blizzard", "bnet"),
    ("geosite-ea", "ea"),
    ("geosite-ubisoft", "ubisoft"),
    ("geosite-rockstar", "rockstar"),
    ("geoip-telegram", "telegram"),
    ("geoip-twitter", "x-social"),
    ("geoip-github", "github"),
    ("geoip-netflix", "netflix"),
];

/// The daemon controls all mirror tags, independent of user input.
pub(crate) fn tags(id: &str) -> Vec<&'static str> {
    SERVICES
        .iter()
        .filter_map(|&(tag, title)| (id == title).then_some(tag))
        .collect()
}

type Service = Option<&'static str>;
#[derive(Default)]
pub(crate) struct GeoIndex {
    pub(crate) loaded: BTreeSet<&'static str>,
    exact: HashMap<String, Service>,
    suffix: HashMap<String, Service>,
    ranges: std::collections::BTreeMap<(bool, u8), HashMap<u128, Service>>,
}

fn unique(matches: impl Iterator<Item = Service>) -> Service {
    let mut result = None;
    for id in matches {
        if id.is_none() || result.is_some() && result != id {
            return None;
        }
        result = id;
    }
    result
}

impl GeoIndex {
    pub(crate) fn read(dir: &Path) -> Self {
        let include = |tag: &str| SERVICES.iter().any(|&(t, _)| t == tag);
        let routing = optimizer_sets(&dir.join("rule-sets"), include);
        let local = optimizer_sets(&dir.join("optimizer-sets"), include);
        let mut index = Self::default();
        for &(tag, id) in SERVICES {
            let Some(set) = routing.get(tag).or_else(|| local.get(tag)) else {
                continue;
            };
            if tag.starts_with("geoip-") {
                for net in set.cidrs.iter().take(2048) {
                    let addr = net.network();
                    let prefix = net.prefix_len();
                    if prefix < if addr.is_ipv4() { 16 } else { 32 } {
                        continue;
                    }
                    index
                        .ranges
                        .entry((addr.is_ipv4(), prefix))
                        .or_default()
                        .entry(network_key(addr, prefix))
                        .and_modify(|v| {
                            if *v != Some(id) {
                                *v = None
                            }
                        })
                        .or_insert(Some(id));
                    index.loaded.insert(tag);
                }
                continue;
            }
            for (domains, map) in [
                (&set.domains, &mut index.exact),
                (&set.suffixes, &mut index.suffix),
            ] {
                for host in domains.iter().take(4096) {
                    let host = host.trim_matches('.');
                    if !host.contains('.')
                        || host.len() > 253
                        || host.contains("..")
                        || !host
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
                    {
                        continue;
                    }
                    map.entry(host.to_ascii_lowercase())
                        .and_modify(|v| {
                            if *v != Some(id) {
                                *v = None
                            }
                        })
                        .or_insert(Some(id));
                    index.loaded.insert(tag);
                }
            }
        }
        index
    }

    pub(crate) fn domain(&self, host: &str) -> Service {
        if self.loaded.is_empty() || host.len() > 254 {
            return None;
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let suffixes = std::iter::successors(Some(host.as_str()), |h| {
            h.split_once('.').map(|(_, tail)| tail)
        });
        unique(
            self.exact
                .get(&host)
                .copied()
                .into_iter()
                .chain(suffixes.filter_map(|h| self.suffix.get(h).copied())),
        )
    }

    pub(crate) fn ip(&self, ip: IpAddr) -> Service {
        if !crate::control::is_public_ip(ip) {
            return None;
        }
        unique(self.ranges.iter().filter_map(|(&(v4, prefix), map)| {
            if ip.is_ipv4() != v4 {
                return None;
            }
            map.get(&network_key(ip, prefix)).copied()
        }))
    }
}

fn network_key(ip: IpAddr, prefix: u8) -> u128 {
    match ip {
        IpAddr::V4(addr) => u128::from(u32::from(addr) >> (32 - prefix)),
        IpAddr::V6(addr) => u128::from(addr) >> (128 - prefix),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing_bypass::{RuleSetPayload, store_rule_sets};
    #[test]
    fn optimizer_tags_are_catalogued_and_cache_conflicts_are_ignored() {
        for &(tag, id) in SERVICES {
            assert!(
                ordonnanz_gaming::catalog::by_id(id).is_some_and(|t| !t.game),
                "{tag} {id}"
            );
        }
        let tmp = tempfile::tempdir().unwrap();
        let put = |dir: &str, tag: &str, rules: &str| {
            store_rule_sets(
                &tmp.path().join(dir),
                &[RuleSetPayload {
                    tag: tag.into(),
                    bytes: rules.as_bytes().into(),
                }],
            )
            .unwrap()
        };
        put(
            "rule-sets",
            "geosite-whatsapp",
            r#"{"rules":[{"domain_suffix":["msg.example"]}]}"#,
        );
        put(
            "optimizer-sets",
            "geosite-telegram",
            r#"{"rules":[{"domain":["a.msg.example","only.example"]}]}"#,
        );
        let geo = GeoIndex::read(tmp.path());
        assert_eq!(geo.domain("B.Msg.Example."), Some("whatsapp"));
        assert_eq!(geo.domain("badmsg.example"), None);
        assert_eq!(geo.domain("a.msg.example"), None);
        assert_eq!(geo.domain("only.example"), Some("telegram"));
        assert_eq!(geo.domain("sub.only.example"), None);
        assert!(
            crate::routing_bypass::load_rule_sets(&tmp.path().join("rule-sets"))
                .unwrap()
                .get("geosite-telegram")
                .is_none()
        );
    }
}
