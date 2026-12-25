//! Loading a validated client profile and mapping it to the runtime outbound.
//!
//! The daemon validates profile files with the configuration checker before creating
//! typed connectors. Connector credentials are redacted in Debug output. Unsupported
//! protocols, transports and TLS settings fail before the helper changes network state.

use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use ordonnanz_client_core::connector::{OutboundConfig, ProxyOutbound, ProxyProtocol};
use ordonnanz_client_core::observatory::ProbeRunner;
use ordonnanz_client_core::outbound::{
    RealityHelloConfig, TlsClientSettings, VlessOutboundConfig, VlessUdpMode, XhttpSettings,
};
use ordonnanz_config::RouteConfig;
use ordonnanz_config::{ConfigError, load_str};
use ordonnanz_config::{
    DIRECT_OUTBOUND, Outbound, OutboundKind, REJECT_OUTBOUND, RootConfig, SYSTEM_DNS_SERVER,
    TransportKind, VlessPacketEncoding,
};
use ordonnanz_dns::{DnsPreferences, PipelineConfig, Rule, Server};
use ordonnanz_route::{RuleSetCatalog, balancer::Balancer};

/// A validated client profile with its selected runtime outbound and routing.
#[derive(Debug)]
pub struct DaemonProfile {
    /// Tag of the outbound selected by the routing final.
    pub outbound_tag: String,
    /// Tag of the configured final routing target shown in profile summaries.
    pub route_target: String,
    /// Runtime configuration for the primary connector.
    pub outbound: OutboundConfig,
    /// Connectors referenced by the profile's routing rules.
    pub outbounds: std::collections::BTreeMap<String, OutboundConfig>,
    /// Displayable warnings for referenced connectors without hybrid exchange.
    pub post_quantum_warnings: std::collections::BTreeSet<&'static str>,
    /// Compiled groups used by proxy-only routing.
    pub balancers: std::collections::BTreeMap<String, Balancer>,
    /// Session-owned probe runner when the profile requests observation.
    pub observatory: Option<Arc<ProbeRunner>>,
    /// Resolver pipeline configuration for the local captured-DNS listener.
    pub dns: PipelineConfig,
    /// Compiled client routing table for this profile.
    pub router: ordonnanz_route::Router,
}

impl DaemonProfile {
    /// Configured routing target shown in profile summaries.
    pub fn route_target(&self) -> &str {
        &self.route_target
    }
}

/// Read, validate and map a profile file for the daemon.
///
/// # Errors
///
/// Returns an error when the file cannot be read, has any validation error diagnostic, does
/// not select a supported outbound, or lacks a field the connector requires.
pub fn load_profile(path: &Path, mark: Option<u32>) -> Result<DaemonProfile> {
    load_profile_with_options(path, mark, None, None)
}

/// Read, validate and map a profile file, optionally merging an applied route overlay
/// and resolving `geosite`/`geoip` references from the cached rule-sets directory.
///
/// # Errors
///
/// Returns an error when the file cannot be read, has any validation error diagnostic, does
/// not select a supported outbound, lacks a required field, or references rule-sets
/// that are not present in the cache.
pub fn load_profile_with_options(
    path: &Path,
    mark: Option<u32>,
    route_overlay: Option<&RouteConfig>,
    rule_sets_dir: Option<&Path>,
) -> Result<DaemonProfile> {
    load_profile_with_options_and_dns(
        path,
        mark,
        route_overlay,
        rule_sets_dir,
        &DnsPreferences::default(),
        false,
        true,
    )
}

/// Read, validate and map a profile file with explicit remote/local DNS preferences.
///
/// # Errors
///
/// Returns the same errors as [`load_profile_with_options`] plus a validation error when the
/// DNS preferences name an unknown preset or a plain UDP remote resolver on a TCP-only flow.
pub fn load_profile_with_options_and_dns(
    path: &Path,
    mark: Option<u32>,
    route_overlay: Option<&RouteConfig>,
    rule_sets_dir: Option<&Path>,
    dns_preferences: &DnsPreferences,
    require_hybrid: bool,
    private_direct: bool,
) -> Result<DaemonProfile> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read profile {}", path.display()))?;
    let validated = load_str(&raw).map_err(|error| match error {
        ConfigError::Syntax(detail) => anyhow::anyhow!("profile syntax error: {detail}"),
        ConfigError::Invalid(count) => {
            anyhow::anyhow!("profile failed validation with {count} error diagnostic(s)")
        }
    })?;
    let mut config = validated.config().clone();
    if require_hybrid {
        config.security = Some(ordonnanz_config::SecurityConfig {
            post_quantum_policy: ordonnanz_config::PostQuantumPolicy::Require,
        });
    }
    if let Some(overlay) = route_overlay {
        if config.route.uses_balancing() {
            bail!("disconnect and clear the route overlay before using outbound balancing");
        }
        apply_route_overlay(&mut config, overlay);
    }
    crate::routing_bypass::apply_private_direct(
        &mut config.route,
        private_direct,
        route_overlay.is_some(),
    );
    let tags: std::collections::BTreeSet<_> = config
        .route
        .rules
        .iter()
        .flat_map(|rule| rule.geosite.iter().chain(&rule.geoip))
        .collect();
    let mut catalog = RuleSetCatalog::new();
    if tags
        .iter()
        .any(|tag| !crate::routing_bypass::is_private_set(tag))
    {
        let Some(directory) = rule_sets_dir else {
            bail!("route rules use external geosite/geoip sets, which need a rule-set cache");
        };
        catalog = crate::routing_bypass::load_rule_sets(directory)
            .map_err(|error| anyhow::anyhow!("cannot load the rule-set cache: {error}"))?;
        for tag in &tags {
            if catalog.get(tag).is_none() {
                crate::routing_bypass::load_hosted_set(&mut catalog, directory, tag)
                    .map_err(anyhow::Error::msg)?;
            }
        }
    }
    if tags
        .iter()
        .any(|tag| crate::routing_bypass::is_private_set(tag))
    {
        crate::routing_bypass::add_private_sets(&mut catalog)?;
    }
    let mut profile = build_profile_with_catalog(&config, mark, Some(&catalog), dns_preferences)?;
    if private_direct {
        profile.router = profile.router.with_first_rule_cidr_priority();
    }
    Ok(profile)
}

fn apply_route_overlay(config: &mut RootConfig, overlay: &RouteConfig) {
    let proxy_tag = config
        .route
        .final_outbound
        .clone()
        .filter(|tag| tag != DIRECT_OUTBOUND && tag != REJECT_OUTBOUND)
        .or_else(|| {
            config
                .outbounds
                .iter()
                .find(|outbound| outbound.kind == OutboundKind::Vless)
                .map(|outbound| outbound.tag.clone())
        });
    let mut route = overlay.clone();
    if let Some(tag) = proxy_tag {
        for rule in &mut route.rules {
            if rule.outbound.as_deref() == Some("proxy") {
                rule.outbound = Some(tag.clone());
            }
        }
        if route.final_outbound.as_deref() == Some("proxy") {
            route.final_outbound = Some(tag);
        }
    }
    config.route = route;
}

/// Build the direct-only router and optimized local DNS pipeline for Optimizer-only mode.
///
/// No VPN outbound is registered: the router's final is `direct`, so every TCP and UDP flow
/// takes the direct egress path while the DNS pipeline still measures, caches and splits
/// physical resolvers. The remote DNS preference is ignored because there is no tunnel path;
/// the default `system` local preference maps to Automatic so physical resolvers are ranked.
///
/// # Errors
///
/// Returns an error when the DNS preset is invalid or the router cannot compile.
pub fn optimizer_runtime_parts(
    dns_preferences: &DnsPreferences,
) -> Result<(ordonnanz_route::Router, PipelineConfig)> {
    let config = RootConfig {
        config_version: ordonnanz_config::SUPPORTED_CONFIG_VERSION,
        log: Default::default(),
        dns: Default::default(),
        inbounds: Vec::new(),
        outbounds: Vec::new(),
        route: Default::default(),
        security: None,
        extensions: Default::default(),
    };
    let mut preferences = dns_preferences.clone();
    if preferences.local == DnsPreferences::default().local {
        preferences.local = "auto".to_string();
    }
    preferences.remote = "auto".to_string();
    let mut pipeline = build_dns_pipeline(&config, true, false, &preferences)?;
    pipeline.servers.retain(|server| {
        server
            .detour
            .as_deref()
            .is_none_or(|tag| tag == DIRECT_OUTBOUND)
    });
    pipeline.options.automatic_remote.clear();
    if pipeline
        .final_server
        .as_deref()
        .is_some_and(|tag| !pipeline.servers.iter().any(|server| server.tag == tag))
    {
        pipeline.final_server = pipeline.servers.first().map(|server| server.tag.clone());
    }
    let router = ordonnanz_route::Router::compile(&[], DIRECT_OUTBOUND)?;
    Ok((router, pipeline))
}

#[cfg(test)]
pub(crate) fn build_profile(config: &RootConfig, mark: Option<u32>) -> Result<DaemonProfile> {
    build_profile_with_catalog(config, mark, None, &DnsPreferences::default())
}

fn build_profile_with_catalog(
    config: &RootConfig,
    mark: Option<u32>,
    catalog: Option<&RuleSetCatalog>,
    dns_preferences: &DnsPreferences,
) -> Result<DaemonProfile> {
    if config.route.observatory.is_none()
        && config.route.balancers.iter().any(|group| {
            matches!(
                group.strategy,
                ordonnanz_config::BalancerStrategy::LeastPing
                    | ordonnanz_config::BalancerStrategy::LeastLoad
            )
        })
    {
        bail!("live outbound observation is required by this balancing strategy");
    }
    let tags: Vec<_> = config
        .outbounds
        .iter()
        .map(|candidate| candidate.tag.clone())
        .collect();
    let balancers = config
        .route
        .balancers
        .iter()
        .map(|group| Ok((group.tag.clone(), group.compile(&tags)?)))
        .collect::<Result<std::collections::BTreeMap<_, _>>>()?;
    let mut primary_member = config
        .route
        .final_balancer
        .as_ref()
        .map(|tag| {
            balancers
                .get(tag)
                .and_then(|group| group.members().next())
                .context("final balancer has no configured outbound")
        })
        .transpose()?;
    if matches!(
        config.route.final_outbound.as_deref(),
        Some(DIRECT_OUTBOUND | REJECT_OUTBOUND)
    ) {
        primary_member = balancers
            .values()
            .next()
            .and_then(|group| group.members().next());
    }
    let selected = selected_outbound(config, primary_member)?;
    let outbound = map_outbound(selected, mark, config.requires_hybrid_key_exchange())?;
    let mut outbounds =
        std::collections::BTreeMap::from([(selected.tag.clone(), outbound.clone())]);
    let group_targets = config.route.balancers.iter().flat_map(|group| {
        balancers
            .get(&group.tag)
            .into_iter()
            .flat_map(Balancer::members)
            .chain(group.fallback.as_deref())
    });
    for tag in group_targets {
        if matches!(tag, DIRECT_OUTBOUND | REJECT_OUTBOUND) {
            bail!("balancer members and fallback must use configured proxy outbounds");
        }
        add_connector(config, &mut outbounds, tag, mark)?;
    }
    let targets = config
        .route
        .rules
        .iter()
        .filter_map(|rule| rule.outbound.as_deref());
    for tag in targets.filter(|tag| !matches!(*tag, DIRECT_OUTBOUND | REJECT_OUTBOUND)) {
        add_connector(config, &mut outbounds, tag, mark)?;
    }
    for tag in config
        .dns
        .servers
        .iter()
        .filter_map(|server| server.detour.as_deref())
    {
        if config.outbounds.iter().any(|outbound| outbound.tag == tag)
            && !matches!(tag, DIRECT_OUTBOUND | REJECT_OUTBOUND)
        {
            add_connector(config, &mut outbounds, tag, mark)?;
        }
    }
    let observatory = config
        .route
        .observatory
        .as_ref()
        .map(|settings| compile_observatory(settings, config, &tags, &mut outbounds, mark))
        .transpose()?;
    let udp_dns_available = outbounds
        .values()
        .all(OutboundConfig::supports_udp_association);
    let prefer_encrypted_dns = !udp_dns_available
        || outbounds.values().any(|connector| {
            connector
                .as_vless()
                .is_some_and(|vless| vless.flow.is_some())
        });
    let dns = build_dns_pipeline(
        config,
        udp_dns_available,
        prefer_encrypted_dns,
        dns_preferences,
    )?;
    let router = build_router(config, catalog)?;
    let post_quantum_warnings = config
        .outbounds
        .iter()
        .filter(|outbound| outbounds.contains_key(&outbound.tag))
        .filter_map(|outbound| outbound.post_quantum_posture().warning())
        .collect();
    Ok(DaemonProfile {
        outbound_tag: selected.tag.clone(),
        route_target: config
            .route
            .final_balancer
            .as_ref()
            .or(config.route.final_outbound.as_ref())
            .unwrap_or(&selected.tag)
            .clone(),
        outbound,
        outbounds,
        post_quantum_warnings,
        balancers,
        observatory,
        dns,
        router,
    })
}

#[cfg(not(target_os = "android"))]
fn compile_observatory(
    settings: &ordonnanz_config::ObservatoryConfig,
    config: &RootConfig,
    tags: &[String],
    outbounds: &mut std::collections::BTreeMap<String, OutboundConfig>,
    mark: Option<u32>,
) -> Result<Arc<ProbeRunner>> {
    use ordonnanz_client_core::observatory::ProbeSchedule;
    use ordonnanz_config::{ObservatoryConfig, parse_duration};
    use std::{num::NonZeroUsize, time::Duration};

    let (url, interval, timeout, window, concurrency, method) = match settings {
        ObservatoryConfig::Background {
            probe_url,
            probe_interval,
            enable_concurrency,
            ..
        } => (
            probe_url.as_deref(),
            probe_interval.as_deref().unwrap_or("10s"),
            "5s",
            1,
            if *enable_concurrency { 8 } else { 1 },
            "GET",
        ),
        ObservatoryConfig::Burst { probe, .. } => {
            if probe
                .connectivity
                .as_deref()
                .is_some_and(|url| !url.is_empty())
            {
                bail!(
                    "direct connectivity probes require an explicit supported local egress policy"
                );
            }
            (
                probe.destination.as_deref(),
                probe.interval.as_deref().unwrap_or("1m"),
                probe.timeout.as_deref().unwrap_or("5s"),
                probe.sampling.unwrap_or(10),
                8,
                probe.http_method.as_deref().unwrap_or("HEAD"),
            )
        }
    };
    let url = url.context("set an explicit HTTP or HTTPS probe destination")?;
    let parsed = reqwest::Url::parse(url).map_err(|_| anyhow::anyhow!("invalid probe URL"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(method, "GET" | "HEAD")
    {
        bail!("probes need a credential-free HTTP or HTTPS URL and GET or HEAD");
    }
    let positive_duration = |value| {
        parse_duration(value)
            .filter(|duration| *duration != Duration::ZERO)
            .context("probe durations must be positive")
    };
    let schedule = ProbeSchedule {
        interval: positive_duration(interval)?,
        timeout: positive_duration(timeout)?,
        window: NonZeroUsize::new(window)
            .filter(|size| size.get() <= 1024)
            .context("probe sample windows must contain between 1 and 1024 attempts")?,
        concurrency: NonZeroUsize::new(concurrency).unwrap_or(NonZeroUsize::MIN),
        retain_samples: matches!(settings, ObservatoryConfig::Burst { .. }),
    };

    let mut subjects = Vec::new();
    for tag in tags.iter().filter(|tag| {
        settings
            .subject_selector()
            .iter()
            .any(|prefix| tag.starts_with(prefix))
    }) {
        add_connector(config, outbounds, tag, mark)?;
        subjects.push(tag.clone());
    }
    if subjects.is_empty() {
        bail!("the observatory must select at least one configured outbound");
    }
    let request = Arc::new((parsed.to_string(), method.to_string()));
    Ok(Arc::new(ProbeRunner::new(
        subjects,
        schedule,
        move |outbound| {
            let request = Arc::clone(&request);
            Box::pin(async move {
                let (url, method) = &*request;
                crate::control::probe_outbound_http(url, method, &outbound).await
            })
        },
    )))
}

#[cfg(target_os = "android")]
fn compile_observatory(
    _settings: &ordonnanz_config::ObservatoryConfig,
    _config: &RootConfig,
    _tags: &[String],
    _outbounds: &mut std::collections::BTreeMap<String, OutboundConfig>,
    _mark: Option<u32>,
) -> Result<Arc<ProbeRunner>> {
    bail!("outbound observation is available only in desktop proxy modes")
}

fn add_connector(
    config: &RootConfig,
    outbounds: &mut std::collections::BTreeMap<String, OutboundConfig>,
    tag: &str,
    mark: Option<u32>,
) -> Result<()> {
    if !outbounds.contains_key(tag) {
        let candidate = config
            .outbounds
            .iter()
            .find(|candidate| candidate.tag == tag)
            .context("route names a missing outbound")?;
        outbounds.insert(
            tag.to_string(),
            map_outbound(candidate, mark, config.requires_hybrid_key_exchange())?,
        );
    }
    Ok(())
}

fn build_router(
    config: &RootConfig,
    catalog: Option<&RuleSetCatalog>,
) -> Result<ordonnanz_route::Router> {
    for (index, rule) in config.route.rules.iter().enumerate() {
        if !rule.inbound_tag.is_empty() {
            bail!(
                "route rule {index} uses an inbound filter, which the daemon router does not support"
            );
        }
        if (!rule.geosite.is_empty() || !rule.geoip.is_empty()) && catalog.is_none() {
            bail!("route rule {index} uses geosite/geoip, which needs a rule-set catalog");
        }
    }
    let rules: Vec<ordonnanz_route::Rule> = config
        .route
        .rules
        .iter()
        .filter_map(|rule| {
            let outbound = rule.outbound.clone().or_else(|| rule.balancer.clone())?;
            Some(ordonnanz_route::Rule {
                outbound,
                domains: rule.domain.clone(),
                domain_suffixes: rule.domain_suffix.clone(),
                domain_keywords: rule.domain_keyword.clone(),
                domain_regexes: rule.domain_regex.clone(),
                cidrs: rule.ip_cidr.clone(),
                geosites: rule.geosite.clone(),
                geoips: rule.geoip.clone(),
                network: rule.network.map(|network| match network {
                    ordonnanz_config::Network::Tcp => ordonnanz_route::Network::Tcp,
                    ordonnanz_config::Network::Udp => ordonnanz_route::Network::Udp,
                }),
                processes: rule.process_name.clone(),
                protocols: rule.protocol.clone().into_iter().collect(),
            })
        })
        .collect();
    let final_outbound = config
        .route
        .final_outbound
        .clone()
        .or_else(|| config.route.final_balancer.clone())
        .unwrap_or_else(|| DIRECT_OUTBOUND.to_string());
    let compiled = match catalog {
        Some(catalog) => {
            ordonnanz_route::Router::compile_with_catalog(&rules, final_outbound, catalog)
        }
        None => ordonnanz_route::Router::compile(&rules, final_outbound),
    };
    compiled.map_err(|error| anyhow::anyhow!("cannot compile profile routing: {error}"))
}

fn build_dns_pipeline(
    config: &RootConfig,
    udp_dns_available: bool,
    prefer_encrypted_dns: bool,
    preferences: &DnsPreferences,
) -> Result<PipelineConfig> {
    let mut servers: Vec<Server> = config
        .dns
        .servers
        .iter()
        .map(|server| Server {
            tag: server.tag.clone(),
            address: server.address.clone(),
            detour: server.detour.clone(),
        })
        .collect();
    let rules: Vec<Rule> = config
        .dns
        .rules
        .iter()
        .map(|rule| Rule {
            server: rule.server.clone(),
            domain_suffix: rule.domain_suffix.clone(),
            domain_keyword: rule.domain_keyword.clone(),
        })
        .collect();
    let mut final_server = config.dns.final_server.clone();
    let references_local = final_server.as_deref() == Some(SYSTEM_DNS_SERVER)
        || rules.iter().any(|rule| rule.server == SYSTEM_DNS_SERVER);
    if references_local && !servers.iter().any(|server| server.tag == SYSTEM_DNS_SERVER) {
        servers.push(Server {
            tag: SYSTEM_DNS_SERVER.to_string(),
            address: SYSTEM_DNS_SERVER.to_string(),
            detour: Some(DIRECT_OUTBOUND.to_string()),
        });
    }
    let has_direct_route = config
        .route
        .rules
        .iter()
        .any(|rule| rule.outbound.as_deref() == Some(DIRECT_OUTBOUND));
    if servers.is_empty() {
        if prefer_encrypted_dns {
            servers.extend(ordonnanz_dns::public_encrypted_dns_servers());
        } else {
            servers.push(Server {
                tag: "default-dns".to_string(),
                address: "udp://1.1.1.1:53".to_string(),
                detour: None,
            });
        }
        if has_direct_route {
            servers.push(Server {
                tag: SYSTEM_DNS_SERVER.to_string(),
                address: SYSTEM_DNS_SERVER.to_string(),
                detour: Some(DIRECT_OUTBOUND.to_string()),
            });
        }
        if final_server.is_none() {
            final_server = servers.first().map(|server| server.tag.clone());
        }
    } else if prefer_encrypted_dns
        && !servers
            .iter()
            .any(|server| ordonnanz_dns::is_encrypted_dns_address(&server.address))
    {
        // Keep explicit resolvers first and retain an encrypted fallback for endpoints
        // that cannot relay a plain DNS query.
        servers.extend(ordonnanz_dns::public_encrypted_dns_servers());
    }
    if final_server.is_none() {
        final_server = servers.first().map(|server| server.tag.clone());
    }
    let blocklist = ordonnanz_dns::default_policy()
        .map_err(|error| anyhow::anyhow!("cannot load the default blocklist policy: {error}"))?;
    let mut pipeline = PipelineConfig {
        servers,
        rules,
        final_server,
        hosts: HashMap::new(),
        fake_ip: None,
        blocklist: Some(blocklist),
        doh: None,
        options: Default::default(),
    };
    ordonnanz_dns::apply_dns_preferences(&mut pipeline, preferences, udp_dns_available)
        .map_err(|error| anyhow::anyhow!(error))?;
    if preferences.local == "auto" {
        pipeline
            .options
            .automatic_local
            .push(SYSTEM_DNS_SERVER.to_string());
        pipeline.options.preferred_local_country =
            crate::routing_bypass::bypass_country(&config.route.rules).map(str::to_string);
        let direct_defaults = [
            ("cloudflare", "udp://1.1.1.1:53"),
            ("quad9", "udp://9.9.9.9:53"),
            ("google", "udp://8.8.8.8:53"),
        ];
        let regional = crate::resolver_catalog::regional_candidates().map(|(id, country, ip)| {
            (
                id,
                format!("udp://{}", std::net::SocketAddr::new(ip, 53)),
                Some(country),
            )
        });
        let candidates = direct_defaults
            .into_iter()
            .map(|(id, address)| (id, address.to_string(), None))
            .chain(regional);
        for (provider, address, country) in candidates {
            let tag = format!("auto-local-{provider}");
            if pipeline.servers.iter().any(|server| server.tag == tag) {
                continue;
            }
            if let Some(country) = country {
                pipeline
                    .options
                    .regional_local
                    .insert(tag.clone(), country.to_string());
            }
            pipeline.options.automatic_local.push(tag.clone());
            pipeline.servers.push(Server {
                tag,
                address,
                detour: Some(DIRECT_OUTBOUND.to_string()),
            });
        }
    }
    if preferences.remote == "auto" {
        for mut server in ordonnanz_dns::public_encrypted_dns_servers() {
            if let Some(existing) = pipeline
                .servers
                .iter()
                .find(|existing| existing.tag == server.tag)
            {
                if existing == &server {
                    pipeline.options.automatic_remote.push(server.tag);
                    continue;
                }
                server.tag = format!("auto-{}", server.tag);
                if pipeline
                    .servers
                    .iter()
                    .any(|existing| existing.tag == server.tag)
                {
                    continue;
                }
            }
            pipeline.options.automatic_remote.push(server.tag.clone());
            pipeline.servers.push(server);
        }
    }
    Ok(pipeline)
}

fn selected_outbound<'a>(
    config: &'a RootConfig,
    primary_member: Option<&str>,
) -> Result<&'a Outbound> {
    let tag = match primary_member.or(config.route.final_outbound.as_deref()) {
        Some(DIRECT_OUTBOUND) => bail!("profile routes everything direct; no tunnel outbound"),
        Some(REJECT_OUTBOUND) => bail!("profile rejects unmatched flows; no tunnel outbound"),
        Some(tag) => tag,
        None => {
            let mut candidates = config
                .outbounds
                .iter()
                .filter(|outbound| supported_kind(outbound.kind));
            let first = candidates
                .next()
                .context("profile has no supported outbound")?;
            if candidates.next().is_some() {
                bail!("profile has several supported outbounds and no route final");
            }
            first.tag.as_str()
        }
    };
    config
        .outbounds
        .iter()
        .find(|outbound| outbound.tag == tag)
        .with_context(|| format!("route final `{tag}` does not name an outbound"))
}

const fn supported_kind(kind: OutboundKind) -> bool {
    matches!(
        kind,
        OutboundKind::Vless
            | OutboundKind::Socks
            | OutboundKind::Http
            | OutboundKind::Trojan
            | OutboundKind::Anytls
            | OutboundKind::Shadowsocks
            | OutboundKind::Vmess
            | OutboundKind::Tuic
            | OutboundKind::Hysteria2
    )
}

fn map_outbound(
    outbound: &Outbound,
    mark: Option<u32>,
    require_hybrid_key_exchange: bool,
) -> Result<OutboundConfig> {
    if require_hybrid_key_exchange && !outbound.post_quantum_posture().supports_required_hybrid() {
        bail!(
            "ORD3111: this outbound cannot establish a hybrid session; choose a hybrid-capable outbound or use the Warn policy"
        );
    }
    let protocol = match outbound.kind {
        OutboundKind::Vless => {
            return map_vless_outbound(outbound, mark, require_hybrid_key_exchange).map(Into::into);
        }
        OutboundKind::Socks => ProxyProtocol::Socks5,
        OutboundKind::Http => ProxyProtocol::HttpConnect,
        OutboundKind::Trojan => ProxyProtocol::Trojan,
        OutboundKind::Anytls => ProxyProtocol::AnyTls,
        OutboundKind::Shadowsocks => ProxyProtocol::Shadowsocks2022,
        OutboundKind::Vmess => ProxyProtocol::Vmess,
        OutboundKind::Tuic => ProxyProtocol::Tuic,
        OutboundKind::Hysteria2 => ProxyProtocol::Hysteria2,
        _ => bail!("this outbound protocol is unavailable in the client runtime"),
    };
    if outbound
        .detour
        .as_deref()
        .is_some_and(|tag| tag != DIRECT_OUTBOUND)
    {
        bail!("proxy detour chains are unavailable");
    }
    let transport = if matches!(protocol, ProxyProtocol::Tuic | ProxyProtocol::Hysteria2) {
        TransportKind::Quic
    } else {
        TransportKind::Raw
    };
    if outbound
        .transport
        .as_ref()
        .is_some_and(|settings| settings.kind != transport)
    {
        bail!("this proxy cannot use the selected transport");
    }
    if protocol == ProxyProtocol::Socks5 && outbound.tls.is_some() {
        bail!("SOCKS5 over TLS is unavailable");
    }
    let server = outbound
        .server
        .as_deref()
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .context("proxy requires a server address")?
        .to_owned();
    let port = outbound
        .server_port
        .filter(|port| *port != 0)
        .context("proxy requires a server port")?;
    let username = outbound
        .extensions
        .get("username")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let password = outbound
        .password
        .as_ref()
        .filter(|value| !value.is_empty())
        .cloned();
    let requires_tls = matches!(
        protocol,
        ProxyProtocol::Trojan
            | ProxyProtocol::AnyTls
            | ProxyProtocol::Tuic
            | ProxyProtocol::Hysteria2
    );
    if requires_tls || protocol == ProxyProtocol::Shadowsocks2022 {
        if password.is_none() {
            bail!("this outbound requires a password");
        }
    } else if matches!(protocol, ProxyProtocol::Socks5 | ProxyProtocol::HttpConnect)
        && username.is_some() != password.is_some()
    {
        bail!("proxy authentication requires both username and password");
    }
    if protocol == ProxyProtocol::HttpConnect
        && username.as_deref().is_some_and(|user| user.contains(':'))
    {
        bail!("HTTP proxy usernames cannot contain a colon");
    }
    let uses_tls = requires_tls || outbound.tls.is_some();
    let tls = if uses_tls
        && outbound
            .tls
            .as_ref()
            .is_none_or(|current| current.reality.is_none() && current.certificate_sha256.is_none())
    {
        let options = outbound.tls.as_ref();
        let name = options
            .and_then(|tls| tls.server_name.as_deref())
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(&server);
        let mut settings = TlsClientSettings::new(name.to_owned(), None, None);
        settings.require_hybrid_key_exchange = require_hybrid_key_exchange;
        Some(settings)
    } else {
        map_tls_settings(outbound, require_hybrid_key_exchange)?
    };
    let trojan_server_ack = protocol == ProxyProtocol::Trojan
        && outbound
            .extensions
            .get("trojan_server_ack")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
    let config = ProxyOutbound {
        protocol,
        server,
        port,
        username,
        password,
        method: if protocol == ProxyProtocol::Hysteria2 {
            outbound.obfs.clone()
        } else {
            outbound.method.clone()
        },
        proxy_uuid: outbound.uuid.clone(),
        vmess_security: outbound.encryption.clone(),
        tls,
        trojan_server_ack,
        post_quantum: ordonnanz_client_core::OutboundPostQuantum::new(require_hybrid_key_exchange),
        mark,
    };
    if protocol == ProxyProtocol::Shadowsocks2022 {
        ordonnanz_client_core::connector::validate_shadowsocks(&config)?;
    }
    if protocol == ProxyProtocol::Vmess {
        ordonnanz_client_core::connector::validate_vmess(&config)?;
    }
    if protocol == ProxyProtocol::Tuic {
        ordonnanz_client_core::connector::validate_tuic(&config)?;
    }
    if protocol == ProxyProtocol::Hysteria2 {
        ordonnanz_client_core::connector::validate_hysteria2(&config)?;
    }
    Ok(OutboundConfig::Proxy(config))
}

fn map_vless_outbound(
    outbound: &Outbound,
    mark: Option<u32>,
    require_hybrid_key_exchange: bool,
) -> Result<VlessOutboundConfig> {
    if let Some(detour) = outbound.detour.as_deref()
        && detour != DIRECT_OUTBOUND
    {
        bail!(
            "outbound `{}` uses a detour chain, which is not wired yet",
            outbound.tag
        );
    }
    let server = outbound
        .server
        .as_deref()
        .filter(|server| !server.trim().is_empty())
        .context("VLESS outbound has no server")?
        .trim()
        .to_string();
    let port = outbound
        .server_port
        .filter(|port| *port != 0)
        .context("VLESS outbound has no non-zero server_port")?;
    let uuid = outbound
        .uuid
        .as_deref()
        .filter(|uuid| !uuid.trim().is_empty())
        .context("VLESS outbound has no uuid")?
        .trim()
        .to_string();
    let has_xhttp = outbound
        .transport
        .as_ref()
        .is_some_and(|transport| transport.kind == TransportKind::Xhttp);
    let flow = match outbound
        .flow
        .as_deref()
        .map(str::trim)
        .filter(|flow| !flow.is_empty())
    {
        None => None,
        Some(flow @ ("xtls-rprx-vision" | "xtls-rprx-vision-udp443")) => {
            if has_xhttp {
                bail!("VLESS Vision flow requires raw TCP transport, not xhttp");
            }
            Some(flow.to_string())
        }
        Some(flow) => bail!("VLESS flow `{flow}` is not implemented yet"),
    };
    let encrypted =
        ordonnanz_core::vless_encryption::parse(outbound.encryption.as_deref())?.is_some();
    if encrypted && flow.is_some() {
        bail!("VLESS Encryption requires the VLESS flow to be unset");
    }
    let tls = if encrypted && outbound.tls.is_none() {
        None
    } else {
        map_tls_settings(outbound, require_hybrid_key_exchange)?
    };

    let xhttp = match &outbound.transport {
        None => None,
        Some(transport) if transport.kind == TransportKind::Raw => None,
        Some(transport) if transport.kind == TransportKind::Xhttp => Some(XhttpSettings {
            path: transport.path.clone(),
            mode: transport.mode.clone(),
            x_padding_bytes: transport.x_padding_bytes.clone(),
            host: transport.host.clone(),
        }),
        Some(transport) => bail!("transport `{:?}` is not implemented yet", transport.kind),
    };

    Ok(VlessOutboundConfig {
        server,
        port,
        uuid,
        flow,
        udp_mode: match outbound.packet_encoding {
            None => VlessUdpMode::Auto,
            Some(VlessPacketEncoding::Disabled) => VlessUdpMode::Disabled,
            Some(VlessPacketEncoding::LengthPrefixed) => VlessUdpMode::LengthPrefixed,
            Some(VlessPacketEncoding::Xudp) => VlessUdpMode::Xudp,
        },
        encryption: outbound.encryption.clone(),
        tls,
        xhttp,
        post_quantum: ordonnanz_client_core::OutboundPostQuantum::new(require_hybrid_key_exchange),
        mark,
    })
}

fn map_tls_settings(
    outbound: &Outbound,
    require_hybrid_key_exchange: bool,
) -> Result<Option<TlsClientSettings>> {
    if require_hybrid_key_exchange && outbound.tls.is_none() {
        bail!(
            "ORD3111: this outbound needs authenticated TLS to enforce required hybrid key exchange"
        );
    }
    Ok(match &outbound.tls {
        None => None,
        Some(tls) => {
            let server_name = tls
                .server_name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .context("TLS outbound requires server_name (sni)")?
                .to_string();
            let mut settings = TlsClientSettings::new(server_name, tls.fingerprint.clone(), None);
            match (&tls.reality, &tls.certificate_sha256) {
                (Some(reality), None) => {
                    let public_key = reality
                        .public_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|key| !key.is_empty())
                        .context("REALITY outbound requires public_key (pbk)")?;
                    settings.reality = Some(RealityHelloConfig {
                        public_key: public_key.to_string(),
                        short_id: reality.short_id.clone().unwrap_or_default(),
                        pqv: reality
                            .pqv
                            .as_deref()
                            .map(str::trim)
                            .filter(|value| !value.is_empty())
                            .map(str::to_string),
                    });
                }
                (None, Some(pin)) => {
                    settings.certificate_sha256 =
                        Some(ordonnanz_config::parse_certificate_sha256(pin).context(
                            "TLS certificate fingerprint must have 64 hexadecimal digits",
                        )?);
                }
                (None, None) => {
                    bail!("plain TLS requires certificate_sha256 from a trusted source")
                }
                (Some(_), Some(_)) => {
                    bail!("choose either a TLS certificate fingerprint or REALITY authentication")
                }
            }
            settings.require_hybrid_key_exchange = require_hybrid_key_exchange;
            Some(settings)
        }
    })
}

/// Resolve the outbound server to the socket address the helper must permit.
///
/// # Errors
///
/// Returns an error when the host cannot be resolved or yields no address.
pub fn resolve_outbound_server(outbound: &OutboundConfig) -> Result<SocketAddr> {
    let host = outbound.server().trim();
    if host.is_empty() || outbound.port() == 0 {
        bail!("outbound server endpoint is incomplete");
    }
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(address, outbound.port()));
    }
    let host_port = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{}", outbound.port())
    } else {
        format!("{host}:{}", outbound.port())
    };
    let mut addresses = host_port
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve outbound server {host}"))?;
    addresses
        .next()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        .with_context(|| format!("outbound server {host} resolved to no address"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const LINK_FIXTURE: &str =
        include_str!("../../../tests/fixtures/share-links/vless-reality-xhttp.json");

    fn goal_config() -> RootConfig {
        let value: serde_json::Value = serde_json::from_str(LINK_FIXTURE).expect("fixture");
        let link = value["link"].as_str().expect("link");
        ordonnanz_config::import_share_link(link)
            .expect("imports")
            .config
    }

    #[test]
    fn private_direct_matches_local_domains_and_cidrs_by_default() {
        let directory = tempfile::tempdir().expect("profile directory");
        let path = directory.path().join("sample.ordn");
        std::fs::write(&path, r#"{
            "config_version": 1,
            "outbounds": [{"type":"vless","tag":"proxy","server":"edge.example.com","server_port":443,
                "uuid":"00000000-0000-0000-0000-000000000001"}],
            "route": {"rules":[{"domain_suffix":["example.com"],"outbound":"proxy"}],"final":"proxy"}
        }"#).expect("profile file");
        let private_ip = "192.168.10.5".parse().expect("private IP");
        let public_ip = "1.1.1.1".parse().expect("public IP");
        let tcp = ordonnanz_route::Network::Tcp;
        let mut named_ip = ordonnanz_route::Query::domain("router.example.com", 443, tcp);
        named_ip.ip = Some(private_ip);
        for (enabled, expected) in [(true, "direct"), (false, "proxy")] {
            let profile = load_profile_with_options_and_dns(
                &path,
                None,
                None,
                None,
                &DnsPreferences::default(),
                false,
                enabled,
            )
            .expect("profile loads without rule downloads");
            for query in [
                ordonnanz_route::Query::domain("printer.local", 443, tcp),
                ordonnanz_route::Query::ip(private_ip, 443, tcp),
                ordonnanz_route::Query::ip("fd00::1".parse().expect("private IPv6"), 443, tcp),
                named_ip.clone(),
            ] {
                assert_eq!(profile.router.decide(&query).outbound, expected);
            }
            assert_eq!(
                profile
                    .router
                    .decide(&ordonnanz_route::Query::ip(public_ip, 443, tcp))
                    .outbound,
                "proxy"
            );
        }
    }

    #[test]
    fn domain_regex_rules_compile_in_the_profile_router() {
        let mut config = goal_config();
        config.route.rules.push(ordonnanz_config::RouteRule {
            outbound: Some(DIRECT_OUTBOUND.to_string()),
            domain_regex: vec!["^[a-z][a-z0-9_-]*$".to_string()],
            ..ordonnanz_config::RouteRule::default()
        });
        let profile = build_profile(&config, None).expect("regex compiles");
        let decision = profile.router.decide(&ordonnanz_route::Query::domain(
            "router",
            443,
            ordonnanz_route::Network::Tcp,
        ));
        assert_eq!(decision.outbound, DIRECT_OUTBOUND);
    }

    #[test]
    fn a_named_route_keeps_its_own_connector_configuration() {
        let mut config = goal_config();
        let mut second = config.outbounds[0].clone();
        second.tag = "second".to_string();
        second.server = Some("second.example.test".to_string());
        config.outbounds.push(second);
        config.route.rules.push(ordonnanz_config::RouteRule {
            outbound: Some("second".to_string()),
            domain: vec!["traffic.example.test".to_string()],
            ..ordonnanz_config::RouteRule::default()
        });

        let profile = build_profile(&config, None).expect("maps two named outbounds");
        assert_eq!(profile.outbounds.len(), 2);
        assert_eq!(profile.outbounds["second"].server(), "second.example.test");
        assert_eq!(profile.outbound.server(), "example.net");
    }

    #[test]
    fn a_balanced_rule_can_keep_direct_as_the_final_target() {
        let mut config = goal_config();
        config.route.final_outbound = Some(DIRECT_OUTBOUND.to_string());
        config
            .route
            .balancers
            .push(ordonnanz_config::BalancerConfig {
                tag: "pool".to_string(),
                members: vec![config.outbounds[0].tag.clone()],
                selector: Vec::new(),
                strategy: ordonnanz_config::BalancerStrategy::Random,
                settings: None,
                fallback: None,
            });
        config.route.rules.push(ordonnanz_config::RouteRule {
            balancer: Some("pool".to_string()),
            domain: vec!["balanced.example.test".to_string()],
            ..ordonnanz_config::RouteRule::default()
        });
        let profile = build_profile(&config, None).expect("build");
        let route = |domain| {
            profile
                .router
                .decide(&ordonnanz_route::Query::domain(
                    domain,
                    443,
                    ordonnanz_route::Network::Tcp,
                ))
                .outbound
        };
        assert_eq!(route("balanced.example.test"), "pool");
        assert_eq!(route("other.example.test"), DIRECT_OUTBOUND);
        assert_eq!(profile.route_target(), DIRECT_OUTBOUND);

        config.route.balancers[0].strategy = ordonnanz_config::BalancerStrategy::LeastPing;
        let error = build_profile(&config, None).expect_err("live observation is unavailable");
        assert!(error.to_string().contains("live outbound observation"));
    }

    #[test]
    fn goal_profile_maps_all_runtime_fields_without_losing_pqv() {
        let profile = build_profile(&goal_config(), Some(4242)).expect("maps");
        let debug = format!("{profile:?}");
        assert_eq!(profile.outbound_tag, "goal-profile");
        assert_eq!(profile.outbound.server(), "example.net");
        assert_eq!(profile.outbound.port(), 443);
        assert_eq!(
            profile.outbound.as_vless().expect("VLESS").uuid,
            "00112233-4455-6677-8899-aabbccddeeff"
        );
        assert_eq!(profile.outbound.mark(), Some(4242));
        assert_eq!(profile.outbound.as_vless().expect("VLESS").flow, None);
        let tls = profile.outbound.tls().expect("tls");
        assert_eq!(tls.server_name, "dl.google.com");
        let reality = tls.reality.as_ref().expect("reality");
        assert_eq!(reality.short_id, "c5e6c93c");
        assert!(reality.public_key.len() > 10);
        assert!(reality.pqv.is_some(), "pqv is carried, never dropped");
        let xhttp = profile
            .outbound
            .as_vless()
            .expect("VLESS")
            .xhttp
            .as_ref()
            .expect("xhttp");
        assert_eq!(xhttp.path.as_deref(), Some("/"));
        assert_eq!(xhttp.mode.as_deref(), Some("auto"));
        assert_eq!(xhttp.x_padding_bytes.as_deref(), Some("100-1000"));
        assert!(!debug.contains("00112233"), "uuid never prints: {debug}");
        assert!(
            debug.contains("pqv_configured: true"),
            "pqv state is reported without printing it: {debug}"
        );
    }

    #[test]
    fn trojan_profiles_require_tls_and_keep_the_hybrid_policy() {
        let imported = ordonnanz_config::import_share_link(
            "trojan://synthetic@proxy.example.invalid:443#sample",
        )
        .expect("Trojan configuration");
        let mut config = imported.config;
        config.security = Some(ordonnanz_config::SecurityConfig {
            post_quantum_policy: ordonnanz_config::PostQuantumPolicy::Require,
        });
        let profile = build_profile(&config, None).expect("Trojan runtime");
        assert_eq!(profile.outbound.kind(), "trojan");
        let tls = profile
            .outbound
            .tls()
            .expect("Trojan requires verified TLS");
        assert_eq!(tls.server_name, "proxy.example.invalid");
        assert!(tls.require_hybrid_key_exchange);
        assert!(profile.outbound.supports_udp_association());
    }

    #[test]
    fn require_rejects_nonhybrid_connectors_before_endpoint_validation() {
        for kind in [
            "wireguard",
            "vmess",
            "shadowsocks",
            "socks",
            "http",
            "vless",
        ] {
            let outbound: Outbound = serde_json::from_value(serde_json::json!({
                "type": kind, "tag": "sample"
            }))
            .expect("fixture outbound");
            let error = map_outbound(&outbound, None, true).expect_err("Require refuses this path");
            assert!(error.to_string().contains("ORD3111"), "{kind}: {error}");
        }

        let outbound: Outbound = serde_json::from_value(serde_json::json!({
            "type": "vmess", "tag": "sample", "tls": {"server_name": "example.invalid"}
        }))
        .expect("VMess over TLS fixture");
        let error =
            map_outbound(&outbound, None, true).expect_err("VMess still uses shared credentials");
        assert!(error.to_string().contains("ORD3111"));
    }

    #[test]
    fn strict_profile_accepts_inner_hybrid_vless_without_an_outer_tls_layer() {
        let mut config = ordonnanz_config::import_share_link(
            "vless://00112233-4455-6677-8899-aabbccddeeff@server.example:443?encryption=mlkem768x25519plus.native.1rtt.CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ).expect("encrypted VLESS profile").config;
        config.security = Some(ordonnanz_config::SecurityConfig {
            post_quantum_policy: ordonnanz_config::PostQuantumPolicy::Require,
        });
        let profile = build_profile(&config, None).expect("inner hybrid policy");
        assert!(profile.outbound.tls().is_none());

        config.outbounds[0].encryption = Some("none".into());
        assert!(build_profile(&config, None).is_err());
    }

    #[test]
    fn strict_profile_requires_hybrid_exchange_on_reality_connectors() {
        let mut config = goal_config();
        config.security = Some(ordonnanz_config::SecurityConfig {
            post_quantum_policy: ordonnanz_config::PostQuantumPolicy::Require,
        });
        let profile = build_profile(&config, None).expect("strict REALITY profile maps");
        let primary = profile.outbound.tls().expect("TLS on the primary outbound");
        assert!(primary.require_hybrid_key_exchange);
        assert!(primary.latest_negotiation().is_none());
        assert!(!profile.outbounds.is_empty());
        assert!(profile.outbounds.values().all(|outbound| {
            outbound
                .tls()
                .is_some_and(|tls| tls.require_hybrid_key_exchange)
        }));
    }

    #[test]
    fn pinned_tls_profile_requires_an_explicit_trust_source_and_honors_strict_policy() {
        let mut config = goal_config();
        config.security = Some(ordonnanz_config::SecurityConfig {
            post_quantum_policy: ordonnanz_config::PostQuantumPolicy::Require,
        });
        let tls = config
            .outbounds
            .iter_mut()
            .find_map(|outbound| outbound.tls.as_mut())
            .expect("fixture TLS settings");
        tls.reality = None;
        assert!(build_profile(&config, None).is_err());
        let tls = config
            .outbounds
            .iter_mut()
            .find_map(|outbound| outbound.tls.as_mut())
            .expect("fixture TLS settings");
        tls.certificate_sha256 = Some("a1".repeat(32));
        let profile = build_profile(&config, None).expect("pinned TLS profile");
        let settings = profile.outbound.tls().expect("mapped TLS");
        assert!(settings.require_hybrid_key_exchange);
        assert_eq!(settings.certificate_sha256, Some([0xa1; 32]));
        assert!(settings.reality.is_none());
    }

    #[test]
    fn profiles_without_dns_resolver_get_a_tunneled_default_resolver() {
        let profile = build_profile(&goal_config(), None).expect("maps");
        assert_eq!(profile.dns.final_server.as_deref(), Some("default-dns"));
        assert_eq!(
            profile
                .dns
                .servers
                .first()
                .map(|server| server.address.as_str()),
            Some("udp://1.1.1.1:53")
        );

        let mut config = goal_config();
        config.dns.servers.push(ordonnanz_config::DnsServer {
            tag: "explicit".to_string(),
            address: "udp://9.9.9.9:53".to_string(),
            detour: None,
        });
        let profile = build_profile(&config, None).expect("maps");
        assert_eq!(profile.dns.final_server.as_deref(), Some("explicit"));
    }

    #[test]
    fn split_dns_maps_local_and_remote_resolvers_for_direct_and_proxied_routes() {
        let mut config = goal_config();
        config.route.rules.push(ordonnanz_config::RouteRule {
            outbound: Some("direct".to_string()),
            domain_suffix: vec![".ir".to_string()],
            ..Default::default()
        });
        let profile = build_profile(&config, None).expect("maps direct route");
        assert_eq!(profile.dns.final_server.as_deref(), Some("default-dns"));
        let local = profile
            .dns
            .servers
            .iter()
            .find(|server| server.tag == "local")
            .expect("synthetic local slot");
        assert_eq!(local.address, "local");
        assert_eq!(local.detour.as_deref(), Some("direct"));

        let mut config = goal_config();
        config.dns.servers.push(ordonnanz_config::DnsServer {
            tag: "system".to_string(),
            address: "local".to_string(),
            detour: None,
        });
        config.dns.servers.push(ordonnanz_config::DnsServer {
            tag: "remote".to_string(),
            address: "udp://1.1.1.1:53".to_string(),
            detour: Some("proxy".to_string()),
        });
        config.dns.rules.push(ordonnanz_config::DnsRule {
            server: "system".to_string(),
            domain_suffix: vec![".ir".to_string()],
            domain_keyword: Vec::new(),
        });
        config.dns.final_server = Some("remote".to_string());
        let profile = build_profile(&config, None).expect("maps split dns");
        let remote = profile
            .dns
            .servers
            .iter()
            .find(|server| server.tag == "remote")
            .expect("remote server");
        assert_eq!(remote.detour.as_deref(), Some("proxy"));
        assert_eq!(profile.dns.rules[0].server, "system");

        let mut config = goal_config();
        config.dns.final_server = Some("local".to_string());
        let profile = build_profile(&config, None).expect("maps reserved local final");
        assert_eq!(profile.dns.final_server.as_deref(), Some("local"));
        let local = profile
            .dns
            .servers
            .iter()
            .find(|server| server.tag == "local")
            .expect("reserved local server");
        assert_eq!(local.address, "local");
        assert_eq!(local.detour.as_deref(), Some("direct"));
    }

    #[test]
    fn optimizer_runtime_parts_use_direct_router_and_local_dns_optimization() {
        let preferences = DnsPreferences {
            remote: "cloudflare-doh".to_string(),
            local: "system".to_string(),
        };
        let (router, dns) = optimizer_runtime_parts(&preferences).expect("optimizer parts");
        let runtime = ordonnanz_client_core::Runtime::new(
            router,
            ordonnanz_dns::Pipeline::new(dns.clone()).expect("dns"),
        );
        let decision = runtime.snapshot().route(&ordonnanz_route::Query::domain(
            "otherwise-proxied.example",
            443,
            ordonnanz_route::Network::Tcp,
        ));
        assert_eq!(decision.outbound, DIRECT_OUTBOUND);
        assert!(
            dns.servers
                .iter()
                .all(|server| matches!(server.detour.as_deref(), None | Some(DIRECT_OUTBOUND))),
            "optimizer DNS must stay on the direct path: {:?}",
            dns.servers
        );
        assert!(dns.options.automatic_remote.is_empty());
        assert!(dns.options.automatic_local.iter().any(|tag| tag == "local"));
        assert!(
            dns.options
                .automatic_local
                .iter()
                .any(|tag| tag == "auto-local-cloudflare")
        );
        let local = dns
            .servers
            .iter()
            .find(|server| server.tag == "local")
            .expect("local slot");
        assert_eq!(local.address, "local");
        assert_eq!(local.detour.as_deref(), Some(DIRECT_OUTBOUND));
        assert!(
            !dns.servers
                .iter()
                .any(|server| server.tag == "remote-selected")
        );

        let explicit = DnsPreferences {
            remote: "quad9-doh".to_string(),
            local: "udp://9.9.9.9:53".to_string(),
        };
        let (_, dns) = optimizer_runtime_parts(&explicit).expect("explicit local optimizer DNS");
        let local = dns
            .servers
            .iter()
            .find(|server| server.tag == "local")
            .expect("explicit local slot");
        assert_eq!(local.address, "udp://9.9.9.9:53");
        assert_eq!(local.detour.as_deref(), Some(DIRECT_OUTBOUND));
        assert!(dns.options.automatic_local.is_empty());
        assert!(
            !dns.servers
                .iter()
                .any(|server| server.tag == "remote-selected")
        );
    }

    #[test]
    fn unsupported_settings_fail_closed_before_touching_the_machine() {
        let mut config = goal_config();
        config.outbounds[0].flow = Some("xtls-rprx-vision".to_string());
        assert!(
            build_profile(&config, None)
                .expect_err("flow refused")
                .to_string()
                .contains("flow")
        );

        let mut config = goal_config();
        config.outbounds[0]
            .transport
            .as_mut()
            .expect("transport")
            .kind = TransportKind::Ws;
        assert!(
            build_profile(&config, None)
                .expect_err("ws refused")
                .to_string()
                .contains("Ws")
        );

        let mut config = goal_config();
        config.route.final_outbound = Some("direct".to_string());
        assert!(
            build_profile(&config, None)
                .expect_err("direct refused")
                .to_string()
                .contains("direct")
        );

        let mut config = goal_config();
        config.outbounds[0].server_port = Some(0);
        assert!(build_profile(&config, None).is_err());
    }

    #[test]
    fn vision_flow_maps_on_raw_tcp_and_is_refused_on_xhttp() {
        let mut config = goal_config();
        config.outbounds[0].flow = Some("xtls-rprx-vision".to_string());
        assert!(
            build_profile(&config, None)
                .expect_err("xhttp vision refused")
                .to_string()
                .contains("flow")
        );
        config.outbounds[0].transport = None;
        let mapped = build_profile(&config, None).expect("raw tcp vision maps");
        assert_eq!(
            mapped.outbound.as_vless().expect("VLESS").flow.as_deref(),
            Some("xtls-rprx-vision")
        );
        assert!(mapped.outbound.supports_udp_association());
        assert_eq!(
            mapped.dns.final_server.as_deref(),
            Some("public-cloudflare-doh")
        );
        assert_eq!(mapped.dns.servers.len(), 6);
        assert!(
            mapped
                .dns
                .servers
                .iter()
                .all(|server| ordonnanz_dns::is_encrypted_dns_address(&server.address))
        );
    }

    #[test]
    fn vision_profiles_with_plain_udp_dns_add_public_encrypted_fallbacks() {
        let mut config = goal_config();
        config.outbounds[0].flow = Some("xtls-rprx-vision".to_string());
        config.outbounds[0].transport = None;
        config.route.rules.push(ordonnanz_config::RouteRule {
            outbound: Some("direct".to_string()),
            domain_suffix: vec![".ir".to_string()],
            ..Default::default()
        });
        let mapped = build_profile(&config, None).expect("maps vision with direct route");
        assert_eq!(
            mapped.dns.final_server.as_deref(),
            Some("public-cloudflare-doh")
        );
        assert!(
            mapped
                .dns
                .servers
                .iter()
                .any(|server| server.tag == "local" && server.address == "local")
        );

        let mut config = goal_config();
        config.outbounds[0].flow = Some("xtls-rprx-vision".to_string());
        config.outbounds[0].transport = None;
        config.dns.servers.push(ordonnanz_config::DnsServer {
            tag: "custom-udp".to_string(),
            address: "udp://9.9.9.9:53".to_string(),
            detour: None,
        });
        let profile = build_profile(&config, None).expect("maps vision with explicit DNS");
        assert_eq!(profile.dns.final_server.as_deref(), Some("custom-udp"));
        assert_eq!(profile.dns.servers.len(), 7);
        assert!(profile.dns.servers.iter().any(|server| {
            server.tag == "public-cloudflare-doh"
                && server.address == "https://cloudflare-dns.com/dns-query"
        }));
        assert!(
            profile
                .dns
                .servers
                .iter()
                .any(|server| server.tag == "public-google-dot")
        );

        let mut explicit = goal_config();
        explicit.outbounds[0].flow = Some("xtls-rprx-vision".to_string());
        explicit.outbounds[0].transport = None;
        explicit.dns.servers.push(ordonnanz_config::DnsServer {
            tag: "custom-tls".to_string(),
            address: "tls://dns.example:853".to_string(),
            detour: None,
        });
        let profile = build_profile(&explicit, None).expect("maps explicit encrypted DNS");
        assert_eq!(profile.dns.servers.len(), 7);
        assert_eq!(profile.dns.final_server.as_deref(), Some("custom-tls"));
        assert_eq!(profile.dns.options.automatic_remote.len(), 6);
    }

    #[test]
    fn automatic_dns_prefers_applied_bypass_over_detected_country() {
        let preferences = DnsPreferences {
            local: "auto".to_string(),
            ..DnsPreferences::default()
        };
        let mut config = goal_config();
        config.route.rules.push(ordonnanz_config::RouteRule {
            outbound: Some("reject".to_string()),
            geosite: vec!["geosite-ir".to_string()],
            ..Default::default()
        });
        let normal = build_dns_pipeline(&config, true, false, &preferences).expect("automatic DNS");
        assert!(
            normal
                .options
                .automatic_local
                .iter()
                .any(|tag| tag == "local")
        );
        assert_eq!(normal.options.preferred_local_country, None);
        let normal = ordonnanz_dns::Pipeline::new(normal).expect("normal pipeline");
        assert!(normal.needs_local_country_lookup());
        assert!(
            !normal
                .automatic_servers(None)
                .any(|server| server.tag == "auto-local-dci")
        );
        assert!(
            normal
                .automatic_servers(Some("IR"))
                .any(|server| server.tag == "auto-local-dci")
        );
        assert!(
            normal
                .automatic_servers(Some("DE"))
                .any(|server| server.tag == "auto-local-dns-watch")
        );

        for (region, resolver) in [("ir", "dci"), ("cn", "alidns"), ("ru", "yandex")] {
            config.route.rules = vec![ordonnanz_config::RouteRule {
                outbound: Some("direct".to_string()),
                geosite: vec![format!("geosite-{region}")],
                geoip: vec![format!("geoip-{region}")],
                ..Default::default()
            }];
            let bypass =
                build_dns_pipeline(&config, false, true, &preferences).expect("country bypass DNS");
            assert_eq!(
                bypass.options.preferred_local_country,
                Some(region.to_ascii_uppercase())
            );
            let bypass = ordonnanz_dns::Pipeline::new(bypass).expect("bypass pipeline");
            assert!(!bypass.needs_local_country_lookup());
            let regional_tag = format!("auto-local-{resolver}");
            let candidates: Vec<_> = bypass.automatic_servers(Some("DE")).collect();
            assert!(candidates.iter().any(|server| server.tag == regional_tag));
            assert!(
                !candidates
                    .iter()
                    .any(|server| server.tag == "auto-local-dns-watch")
            );
            assert!(
                candidates
                    .iter()
                    .any(|server| server.tag == "auto-local-cloudflare")
            );
            assert!(
                candidates
                    .iter()
                    .filter(|server| server.detour.as_deref() == Some("proxy"))
                    .all(|server| ordonnanz_dns::is_encrypted_dns_address(&server.address))
            );

            let public_tag = "auto-local-cloudflare".to_string();
            for (regional_latency, expected_tag) in [
                (Some(std::time::Duration::from_millis(40)), &regional_tag),
                (None, &public_tag),
            ] {
                bypass.record_probe_times(
                    HashMap::from([
                        (regional_tag.clone(), regional_latency),
                        (
                            public_tag.clone(),
                            Some(std::time::Duration::from_millis(10)),
                        ),
                    ]),
                    Some("DE".to_string()),
                );
                let selected = bypass
                    .fastest_server(ordonnanz_dns::RouteDisposition::Direct, 1)
                    .expect("reachable resolver");
                assert_eq!(&selected.tag, expected_tag);
            }
        }
    }

    #[test]
    fn explicit_remote_and_local_dns_preferences_override_the_profile_pipeline() {
        let mut config = goal_config();
        config.outbounds[0].flow = Some("xtls-rprx-vision".to_string());
        config.outbounds[0].transport = None;
        let preferences = DnsPreferences {
            remote: "cloudflare-doh".to_string(),
            local: "quad9-udp".to_string(),
        };
        let profile = build_profile_with_catalog(&config, None, None, &preferences)
            .expect("maps explicit DNS preferences");
        assert_eq!(profile.dns.final_server.as_deref(), Some("remote-selected"));
        let local = profile.dns.servers.first().expect("local slot first");
        assert_eq!(local.tag, "local");
        assert_eq!(local.address, "udp://9.9.9.9:53");
        assert_eq!(local.detour.as_deref(), Some("direct"));
        let remote = profile
            .dns
            .servers
            .iter()
            .find(|server| server.tag == "remote-selected")
            .expect("explicit remote server");
        assert_eq!(remote.address, "https://cloudflare-dns.com/dns-query");
        assert_eq!(remote.detour.as_deref(), Some("proxy"));
        assert!(
            !profile
                .dns
                .servers
                .iter()
                .any(|server| server.tag.starts_with("public-")),
            "explicit remote selection replaces automatic public resolvers"
        );

        let udp_on_vision = DnsPreferences {
            remote: "google-udp".to_string(),
            local: "system".to_string(),
        };
        let profile = build_profile_with_catalog(&config, None, None, &udp_on_vision)
            .expect("Vision XUDP can carry plain remote DNS");
        assert_eq!(profile.dns.final_server.as_deref(), Some("remote-selected"));
        config.outbounds[0].packet_encoding = Some(VlessPacketEncoding::Disabled);
        let error = build_profile_with_catalog(&config, None, None, &udp_on_vision)
            .expect_err("plain remote UDP DNS requires UDP forwarding");
        assert!(error.to_string().contains("TCP only"));

        let mut plain = goal_config();
        plain.outbounds[0].transport = None;
        let plain_preferences = DnsPreferences {
            remote: "quad9-dot".to_string(),
            local: "system".to_string(),
        };
        let profile = build_profile_with_catalog(&plain, None, None, &plain_preferences)
            .expect("UDP remote preference works on a UDP-capable profile");
        assert_eq!(
            profile
                .dns
                .servers
                .iter()
                .find(|server| server.tag == "remote-selected")
                .map(|server| server.address.as_str()),
            Some("tls://dns.quad9.net:853")
        );
        assert_eq!(profile.dns.final_server.as_deref(), Some("remote-selected"));
    }

    #[test]
    fn explicit_ip_and_host_resolution_produce_the_permit_endpoint() {
        let mut outbound = build_profile(&goal_config(), None).expect("maps").outbound;
        outbound.pin_server(SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), 34517)));
        assert_eq!(
            resolve_outbound_server(&outbound).expect("resolves"),
            SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), 34517))
        );
        let mut vless = outbound.as_vless().expect("VLESS").clone();
        vless.server = "localhost".to_string();
        let resolved = resolve_outbound_server(&vless.into()).expect("localhost resolves");
        assert_eq!(resolved.port(), 34517);
        assert!(resolved.ip().is_loopback());
    }
}
