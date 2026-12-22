//! Built-in resolver endpoints. Imported entries are manual choices unless explicitly vetted for automatic use.

use std::net::IpAddr;
use std::sync::LazyLock;

#[derive(serde::Deserialize)]
pub(crate) struct Resolver {
    pub(crate) name: &'static str,
    pub(crate) country: &'static str,
    pub(crate) addresses: Vec<IpAddr>,
}

pub(crate) static RESOLVERS: LazyLock<Vec<Resolver>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("resolver_catalog.json")).unwrap_or_default()
});

/// A short list of regional recursive providers eligible for automated direct DNS checks.
pub(crate) fn regional_candidates() -> impl Iterator<Item = (&'static str, &'static str, IpAddr)> {
    [
        ("pishgaman", "Pishgaman Toseeh Ertebatat (Tehran)"),
        ("dci", "DCI Tehran (LCT EMAM)"),
        ("dns-watch", "DNS WATCH"),
        ("fdn", "FDN"),
        ("yandex", "Yandex"),
        ("alidns", "AliDNS"),
        ("he", "Hurricane Electric"),
    ]
    .into_iter()
    .filter_map(|(id, name)| {
        let resolver = RESOLVERS.iter().find(|resolver| resolver.name == name)?;
        let ip = resolver
            .addresses
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() && crate::control::is_public_ip(*ip))?;
        Some((id, resolver.country, ip))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_iranian_and_global_addresses_with_corrected_ipv6() {
        assert_eq!(
            RESOLVERS
                .iter()
                .filter(|entry| entry.country == "IR")
                .count(),
            70
        );
        let google = "2001:4860:4860::8888".parse().expect("Google IPv6");
        let secure = "2a0d:2a00:1::2".parse().expect("security IPv6");
        assert!(RESOLVERS.iter().all(|entry| !entry.addresses.is_empty()));
        assert!(
            RESOLVERS
                .iter()
                .all(|entry| { !entry.addresses.contains(&google) || entry.name == "Google" })
        );
        assert!(
            RESOLVERS.iter().any(|entry| {
                entry.name == "CleanBrowsing Secure" && entry.addresses.contains(&secure)
            }),
            "CleanBrowsing Security IPv6"
        );
    }
}
