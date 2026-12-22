//! DoH and DoT bypass policy (`B-07`).
//!
//! DNS capture can refuse the network layer it owns: plain DNS and DoT on 53/853, the DDR
//! probe `_dns.resolver.arpa`, and known DoH bootstrap names before they resolve. It cannot
//! see inside ordinary HTTPS on port 443; blocking resolver addresses there is an explicit
//! opt-in with documented collateral, and IP-literal DoH remains out of reach.
//!
//! Invariants: bootstrap names are refused with `REFUSED` and attributed to `doh_bypass`;
//! the DDR probe is refused; enterprise allowlist entries only lift bootstrap-name blocks;
//! port-443 address blocking is off unless explicitly enabled.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::blocklist::BlockKind;

/// Categories attributed by this module.
pub const DOH_BYPASS_CATEGORY: &str = "doh_bypass";

/// The RFC 9462 Discovery of Designated Resolvers probe name.
pub const DDR_PROBE_NAME: &str = "_dns.resolver.arpa";

/// Known public DoH bootstrap hostnames blocked before they resolve.
pub const DOH_BOOTSTRAP_NAMES: &[&str] = &[
    "dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.nextdns.io",
    "dns.adguard-dns.com",
    "doh.pub",
    "dns.alidns.com",
    "doh.360.cn",
];

/// Plain-language boundary of what this policy can and cannot enforce.
pub const DOH_LIMITS: &str = "53/853 capture and bootstrap-name refusal stop resolver discovery and \
unencrypted DNS; DoH over HTTPS on 443 is indistinguishable from ordinary TLS, blocking known \
resolver addresses on 443 is opt-in and breaks other services sharing those addresses, and an \
app with a hardcoded DoH URL plus its own IP resolution remains out of reach.";

/// Configuration for DoH/DoT bypass enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DohPolicy {
    /// Refuse known DoH bootstrap names before resolution.
    #[serde(default = "default_true")]
    pub block_bootstrap: bool,
    /// Refuse the RFC 9462 DDR probe `_dns.resolver.arpa`.
    #[serde(default = "default_true")]
    pub block_ddr: bool,
    /// Block the listed resolver addresses on TCP 443; opt-in because of collateral.
    #[serde(default)]
    pub block_resolver_443: bool,
    /// Resolver addresses blocked on 443 when `block_resolver_443` is set.
    #[serde(default)]
    pub resolver_addresses: Vec<IpAddr>,
    /// Enterprise resolver domains allowed to resolve even when they look like bootstrap
    /// names (exact or label-boundary suffix).
    #[serde(default)]
    pub enterprise_allow: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Default for DohPolicy {
    fn default() -> Self {
        Self {
            block_bootstrap: true,
            block_ddr: true,
            block_resolver_443: false,
            resolver_addresses: Vec::new(),
            enterprise_allow: Vec::new(),
        }
    }
}

/// A DNS-name block decided by the bypass policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohBlock {
    /// Answer shape (`REFUSED` for this category).
    pub kind: BlockKind,
    /// Category attributed in decisions and counters.
    pub category: String,
    /// Matched name or rule.
    pub matched: String,
    /// Why it matched.
    pub reason: &'static str,
}

/// A flow-level decision for a destination address and port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowDecision {
    /// The flow is not an enforced DoH endpoint.
    Allow,
    /// Operations should refuse the flow and explain the collateral.
    Block(FlowBlock),
}

/// Why a destination flow was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowBlock {
    /// Address that matched a known resolver.
    pub address: IpAddr,
    /// Port that matched (443).
    pub port: u16,
    /// Category attributed in decisions and counters.
    pub category: String,
    /// Collateral warning to report with the block.
    pub collateral: &'static str,
}

fn normalize(name: &str) -> Option<String> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let lowered = trimmed.to_ascii_lowercase();
    if lowered
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
    {
        return None;
    }
    Some(lowered)
}

fn matches_domain(name: &str, domain: &str) -> bool {
    name == domain
        || (name.len() > domain.len()
            && name.ends_with(domain)
            && name.as_bytes()[name.len() - domain.len() - 1] == b'.')
}

impl DohPolicy {
    /// Decide whether a queried name is a DoH bootstrap name or the DDR probe.
    pub fn decide_name(&self, name: &str) -> Option<DohBlock> {
        let normalized = normalize(name)?;
        if self.block_ddr && normalized == DDR_PROBE_NAME {
            return Some(DohBlock {
                kind: BlockKind::Refused,
                category: DOH_BYPASS_CATEGORY.to_string(),
                matched: DDR_PROBE_NAME.to_string(),
                reason: "DDR resolver discovery probe is refused",
            });
        }
        if !self.block_bootstrap {
            return None;
        }
        let allowed = self.enterprise_allow.iter().any(|entry| {
            normalize(entry).is_some_and(|domain| matches_domain(&normalized, &domain))
        });
        if allowed {
            return None;
        }
        for bootstrap in DOH_BOOTSTRAP_NAMES {
            if matches_domain(&normalized, bootstrap) {
                return Some(DohBlock {
                    kind: BlockKind::Refused,
                    category: DOH_BYPASS_CATEGORY.to_string(),
                    matched: (*bootstrap).to_string(),
                    reason: "known DoH bootstrap name is refused before resolution",
                });
            }
        }
        None
    }

    /// Decide whether a destination flow is a blocked resolver address on port 443.
    pub fn decide_flow(&self, address: IpAddr, port: u16) -> FlowDecision {
        if !self.block_resolver_443 || port != 443 {
            return FlowDecision::Allow;
        }
        if self.resolver_addresses.contains(&address) {
            FlowDecision::Block(FlowBlock {
                address,
                port,
                category: DOH_BYPASS_CATEGORY.to_string(),
                collateral: "blocking 443 to a resolver address also breaks other services on that address",
            })
        } else {
            FlowDecision::Allow
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_names_are_refused_but_enterprise_allow_wins() {
        let mut policy = DohPolicy::default();
        let block = policy.decide_name("Dns.Google.").expect("blocked");
        assert_eq!(block.kind, BlockKind::Refused);
        assert_eq!(block.category, DOH_BYPASS_CATEGORY);
        assert_eq!(block.matched, "dns.google");
        assert!(policy.decide_name("sub.cloudflare-dns.com").is_some());
        assert!(policy.decide_name("example.com").is_none());
        assert!(policy.decide_name("notdns.google.example").is_none());

        policy.enterprise_allow = vec!["cloudflare-dns.com".to_string()];
        assert!(policy.decide_name("cloudflare-dns.com").is_none());
        assert!(policy.decide_name("dns.google").is_some());

        policy.block_bootstrap = false;
        assert!(policy.decide_name("dns.google").is_none());
    }

    #[test]
    fn ddr_probe_is_refused_and_not_lifted_by_enterprise_allow() {
        let mut policy = DohPolicy {
            enterprise_allow: vec!["resolver.arpa".to_string()],
            ..DohPolicy::default()
        };
        let block = policy.decide_name("_dns.resolver.arpa").expect("blocked");
        assert_eq!(block.kind, BlockKind::Refused);
        assert_eq!(block.matched, DDR_PROBE_NAME);
        assert!(policy.decide_name("resolver.arpa").is_none());
        policy.block_ddr = false;
        assert!(policy.decide_name("_dns.resolver.arpa").is_none());
    }

    #[test]
    fn port_443_blocking_is_opt_in_and_address_scoped() {
        let address: IpAddr = "1.1.1.1".parse().expect("fixture address");
        let mut policy = DohPolicy::default();
        assert_eq!(policy.decide_flow(address, 443), FlowDecision::Allow);
        policy.resolver_addresses = vec![address];
        assert_eq!(policy.decide_flow(address, 443), FlowDecision::Allow);
        policy.block_resolver_443 = true;
        assert!(matches!(
            policy.decide_flow(address, 443),
            FlowDecision::Block(FlowBlock { collateral, .. }) if collateral.contains("collateral") || collateral.contains("breaks")
        ));
        assert_eq!(policy.decide_flow(address, 853), FlowDecision::Allow);
        assert_eq!(
            policy.decide_flow("8.8.8.8".parse().expect("fixture"), 443),
            FlowDecision::Allow
        );
        assert!(DOH_LIMITS.contains("out of reach"));
    }
}
