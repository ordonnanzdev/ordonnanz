//! The DNS pipeline: hosts, FakeIP, split rules, per-server cache and loop avoidance.
//!
//! Invariants: every query has exactly one documented exit; a query never falls back to the
//! system resolver silently; resolving a resolver's own hostname uses the bootstrap path and
//! never re-enters this pipeline; cache entries are keyed per server and honour TTL and the
//! serve-stale window.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

pub mod audit;
pub mod blocklist;
pub mod doh;
mod endpoint;
pub mod profiles;
pub use endpoint::{EncryptedDnsEndpoint, parse_encrypted_endpoint};

pub use audit::{
    BlockCountRow, BlockCounters, ChainError, DailyRoot, DailyRootMlDsa65Proof, GENESIS_HASH,
    MerkleSigner, PolicyAuditLog, PolicyChangeRecord, day_merkle_root, record_hash,
    verify_daily_root, verify_daily_root_v2,
};
pub use blocklist::{
    AppException, BlockCategory, BlockDecision, BlockKind, BlockPolicy, BlockQuery, CompileReport,
    NativeBlocklist, SkippedEntry, compile,
};
pub use doh::{
    DDR_PROBE_NAME, DOH_BOOTSTRAP_NAMES, DOH_BYPASS_CATEGORY, DOH_LIMITS, DohBlock, DohPolicy,
    FlowBlock, FlowDecision,
};
pub use profiles::{
    ALLOWED_LICENCES, BlocklistProfile, BlocklistSource, PROFILES, ProfileError, SourceLedger,
    compile_profile, compile_source, default_policy, ledger, policy_from_profiles, profile,
    source_text,
};

/// Record type a query asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    /// IPv4 address.
    A,
    /// IPv6 address.
    Aaaa,
}

/// One DNS question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    /// Queried name.
    pub name: String,
    /// Requested record type.
    pub qtype: RecordType,
}

/// One configured resolver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    /// Stable tag rules reference.
    pub tag: String,
    /// Address such as `udp://198.51.100.53:53` or `https://dns.example/dns-query`.
    pub address: String,
    /// Outbound path for queries to this resolver: `Some("direct")` forces the physical
    /// path, any other tag forces the tunnel, and `None` follows the destination's route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detour: Option<String>,
}

/// How the active routing policy will carry the destination behind a DNS question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDisposition {
    /// The destination leaves directly over the physical path.
    Direct,
    /// The destination is carried by a proxy/tunnel outbound.
    Proxy,
    /// The destination is rejected by routing policy and does not need resolving.
    Blocked,
}

/// One well-known public DNS provider that speaks encrypted DNS (DoH and DoT).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicDnsResolver {
    /// Stable identifier such as `cloudflare`.
    pub id: &'static str,
    /// Human-readable provider name.
    pub label: &'static str,
    /// DNS-over-HTTPS endpoint URL.
    pub doh: &'static str,
    /// DNS-over-TLS endpoint URL.
    pub dot: &'static str,
}

/// One selectable DNS resolver preset for the remote (proxied) or local (direct) path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsResolverPreset {
    /// Stable preset identifier stored in preferences.
    pub id: &'static str,
    /// Human-readable label shown in the app.
    pub label: &'static str,
    /// Resolver address (`https://`, `tls://`, `udp://` or `local`).
    pub address: &'static str,
    /// Protocol marker: `auto`, `system`, `doh`, `dot` or `udp`.
    pub protocol: &'static str,
}

/// Remote DNS presets for proxied names, in display order.
pub const REMOTE_DNS_PRESETS: [DnsResolverPreset; 10] = [
    DnsResolverPreset {
        id: "auto",
        label: "Automatic (measure through the VPN)",
        address: "",
        protocol: "auto",
    },
    DnsResolverPreset {
        id: "cloudflare-doh",
        label: "Cloudflare DoH",
        address: "https://cloudflare-dns.com/dns-query",
        protocol: "doh",
    },
    DnsResolverPreset {
        id: "cloudflare-dot",
        label: "Cloudflare DoT",
        address: "tls://one.one.one.one:853",
        protocol: "dot",
    },
    DnsResolverPreset {
        id: "quad9-doh",
        label: "Quad9 DoH",
        address: "https://dns.quad9.net/dns-query",
        protocol: "doh",
    },
    DnsResolverPreset {
        id: "quad9-dot",
        label: "Quad9 DoT",
        address: "tls://dns.quad9.net:853",
        protocol: "dot",
    },
    DnsResolverPreset {
        id: "google-doh",
        label: "Google DoH",
        address: "https://dns.google/dns-query",
        protocol: "doh",
    },
    DnsResolverPreset {
        id: "google-dot",
        label: "Google DoT",
        address: "tls://dns.google:853",
        protocol: "dot",
    },
    DnsResolverPreset {
        id: "cloudflare-udp",
        label: "Cloudflare UDP (1.1.1.1)",
        address: "udp://1.1.1.1:53",
        protocol: "udp",
    },
    DnsResolverPreset {
        id: "quad9-udp",
        label: "Quad9 UDP (9.9.9.9)",
        address: "udp://9.9.9.9:53",
        protocol: "udp",
    },
    DnsResolverPreset {
        id: "google-udp",
        label: "Google UDP (8.8.8.8)",
        address: "udp://8.8.8.8:53",
        protocol: "udp",
    },
];

/// Local DNS presets for direct-routed names, in display order.
pub const LOCAL_DNS_PRESETS: [DnsResolverPreset; 5] = [
    DnsResolverPreset {
        id: "auto",
        label: "Automatic (measure on the direct network)",
        address: "local",
        protocol: "auto",
    },
    DnsResolverPreset {
        id: "system",
        label: "System DNS (captured before tunnel)",
        address: "local",
        protocol: "system",
    },
    DnsResolverPreset {
        id: "cloudflare-udp",
        label: "Cloudflare UDP (1.1.1.1)",
        address: "udp://1.1.1.1:53",
        protocol: "udp",
    },
    DnsResolverPreset {
        id: "quad9-udp",
        label: "Quad9 UDP (9.9.9.9)",
        address: "udp://9.9.9.9:53",
        protocol: "udp",
    },
    DnsResolverPreset {
        id: "google-udp",
        label: "Google UDP (8.8.8.8)",
        address: "udp://8.8.8.8:53",
        protocol: "udp",
    },
];

/// Reserved DNS tag for the direct/local resolver slot.
pub const SYSTEM_LOCAL_TAG: &str = "local";

/// User-selected remote and local resolver presets or custom endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsPreferences {
    /// Remote preset id or endpoint; `auto` can rank encrypted resolvers on the VPN path.
    pub remote: String,
    /// Local preset id or UDP endpoint; `auto` measures physical resolvers and `system` uses captured DNS.
    pub local: String,
}

impl Default for DnsPreferences {
    fn default() -> Self {
        Self {
            remote: "auto".to_string(),
            local: "system".to_string(),
        }
    }
}

/// Look up a remote DNS preset by id.
pub fn remote_dns_preset(id: &str) -> Option<&'static DnsResolverPreset> {
    REMOTE_DNS_PRESETS
        .iter()
        .find(|preset| preset.id == id.trim())
}

/// Look up a local DNS preset by id.
pub fn local_dns_preset(id: &str) -> Option<&'static DnsResolverPreset> {
    LOCAL_DNS_PRESETS
        .iter()
        .find(|preset| preset.id == id.trim())
}

fn udp_resolver_address(input: &str) -> Option<String> {
    let address = input.strip_prefix("udp://").unwrap_or(input);
    let socket = address
        .parse::<SocketAddr>()
        .or_else(|_| address.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .ok()?;
    (socket.port() != 0).then(|| format!("udp://{socket}"))
}

fn valid_custom_encrypted_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
        || (host.len() <= 253
            && host
                .strip_suffix('.')
                .unwrap_or(host)
                .split('.')
                .all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                }))
}

/// Validate a remote resolver preference and normalize literal UDP addresses.
///
/// # Errors
///
/// Rejects invalid endpoints and UDP resolvers on profiles that cannot carry UDP.
pub fn normalize_remote_dns_preference(input: &str, udp_available: bool) -> Result<String, String> {
    let input = input.trim();
    let (choice, requires_udp) = if let Some(preset) = remote_dns_preset(input) {
        (preset.id.to_string(), preset.protocol == "udp")
    } else if let Some(address) = udp_resolver_address(input) {
        (address, true)
    } else {
        let endpoint = parse_encrypted_endpoint(input).ok().flatten();
        if input.len() > 2048
            || input
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
            || input.contains(['@', '?', '#', '\\'])
            || !endpoint.is_some_and(|endpoint| valid_custom_encrypted_host(&endpoint.host))
        {
            return Err("Choose a remote DNS preset or enter a UDP IP address, a tls:// endpoint, or an https:// endpoint without credentials, query, or fragment.".to_string());
        }
        (input.to_string(), false)
    };
    if requires_udp && !udp_available {
        return Err("The active profile carries TCP only and cannot carry UDP. Choose DoH, DoT or Automatic for remote DNS.".to_string());
    }
    Ok(choice)
}

/// Validate a local resolver preference and normalize literal UDP addresses.
///
/// # Errors
///
/// The physical resolver path requires a UDP endpoint with a literal IP address.
pub fn normalize_local_dns_preference(input: &str) -> Result<String, String> {
    let input = input.trim();
    if let Some(preset) = local_dns_preset(input) {
        return Ok(preset.id.to_string());
    }
    udp_resolver_address(input).ok_or_else(|| {
        "Choose a local DNS preset or enter a UDP IP address, such as udp://192.0.2.53:53."
            .to_string()
    })
}

/// Apply explicit remote/local DNS preferences onto a built pipeline configuration.
///
/// The local choice is always materialized as the reserved `local` slot (system DNS or an
/// explicit physical-path UDP resolver). An explicit remote choice replaces automatic
/// public resolvers and becomes the final tunneled resolver while explicit profile DNS rules
/// and servers remain available as fallbacks. `auto` keeps the profile-derived pipeline.
///
/// # Errors
///
/// Returns a validation error for invalid endpoints or a UDP remote resolver on a
/// TCP-only outbound.
pub fn apply_dns_preferences(
    config: &mut PipelineConfig,
    preferences: &DnsPreferences,
    udp_available: bool,
) -> Result<(), String> {
    let local = normalize_local_dns_preference(&preferences.local)?;
    let remote = normalize_remote_dns_preference(&preferences.remote, udp_available)?;
    let has_local_slot = config.servers.iter().any(is_local_slot);
    let local_referenced = config
        .rules
        .iter()
        .any(|rule| rule.server == "local" || rule.server == SYSTEM_LOCAL_TAG);
    if local != "system" || has_local_slot || local_referenced {
        let local_address =
            local_dns_preset(&local).map_or(local, |preset| preset.address.to_string());
        if let Some(server) = config
            .servers
            .iter_mut()
            .find(|server| server.tag == SYSTEM_LOCAL_TAG)
        {
            server.address = local_address;
            server.detour = Some("direct".to_string());
        } else {
            config.servers.insert(
                0,
                Server {
                    tag: SYSTEM_LOCAL_TAG.to_string(),
                    address: local_address,
                    detour: Some("direct".to_string()),
                },
            );
        }
    }

    if remote != "auto" {
        config.servers.retain(|server| {
            if server.tag == "remote-selected" {
                return false;
            }
            if server.tag.starts_with("public-")
                && !config.rules.iter().any(|rule| rule.server == server.tag)
            {
                return false;
            }
            true
        });
        let insert_at = config
            .servers
            .iter()
            .position(|server| server.tag != SYSTEM_LOCAL_TAG)
            .unwrap_or(config.servers.len());
        config.servers.insert(
            insert_at,
            Server {
                tag: "remote-selected".to_string(),
                address: remote_dns_preset(&remote)
                    .map_or(remote, |preset| preset.address.to_string()),
                detour: Some("proxy".to_string()),
            },
        );
        config.final_server = Some("remote-selected".to_string());
    }
    Ok(())
}

/// Public encrypted DNS providers in recommended fallback order.
pub const PUBLIC_DNS_RESOLVERS: [PublicDnsResolver; 3] = [
    PublicDnsResolver {
        id: "cloudflare",
        label: "Cloudflare",
        doh: "https://cloudflare-dns.com/dns-query",
        dot: "tls://one.one.one.one:853",
    },
    PublicDnsResolver {
        id: "quad9",
        label: "Quad9",
        doh: "https://dns.quad9.net/dns-query",
        dot: "tls://dns.quad9.net:853",
    },
    PublicDnsResolver {
        id: "google",
        label: "Google",
        doh: "https://dns.google/dns-query",
        dot: "tls://dns.google:853",
    },
];

/// Whether a resolver address names an encrypted DNS endpoint (DoH or DoT).
pub fn is_encrypted_dns_address(address: &str) -> bool {
    let address = address.trim();
    address.starts_with("https://") || address.starts_with("tls://")
}

/// Ordered fallback resolvers for encrypted public DNS: DoH first, then DoT.
///
/// The `detour` tag keeps these resolvers on the tunneled path even when the profile routes
/// some names direct.
pub fn public_encrypted_dns_servers() -> Vec<Server> {
    let mut servers = Vec::with_capacity(PUBLIC_DNS_RESOLVERS.len() * 2);
    for resolver in &PUBLIC_DNS_RESOLVERS {
        servers.push(Server {
            tag: format!("public-{}-doh", resolver.id),
            address: resolver.doh.to_string(),
            detour: Some("proxy".to_string()),
        });
    }
    for resolver in &PUBLIC_DNS_RESOLVERS {
        servers.push(Server {
            tag: format!("public-{}-dot", resolver.id),
            address: resolver.dot.to_string(),
            detour: Some("proxy".to_string()),
        });
    }
    servers
}

/// One split-DNS rule. Empty condition lists match every name.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Rule {
    /// Resolver tag that answers matching queries.
    pub server: String,
    /// Domain suffixes on label boundaries.
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    /// Substrings that must appear in the name.
    #[serde(default)]
    pub domain_keyword: Vec<String>,
}

/// What an upstream returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamAnswer {
    /// Addresses the upstream returned, before filtering.
    pub addresses: Vec<IpAddr>,
    /// Time to live in seconds.
    pub ttl: u32,
    /// CNAME chain targets in order, before the final address records.
    #[serde(default)]
    pub cnames: Vec<String>,
}

/// The upstream transport seam.
pub trait Upstream {
    /// Query one configured server for a client question.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Upstream`] when the transport or server failed.
    fn query(&self, server: &Server, question: &Question) -> Result<UpstreamAnswer, DnsError>;

    /// Query using the same routing generation as the resolver's policy decision.
    /// Transports with no generation-specific routing use their normal query path.
    ///
    /// # Errors
    ///
    /// Returns an upstream error if the routing generation changed or the query failed.
    fn query_at_generation(
        &self,
        server: &Server,
        question: &Question,
        _generation: u64,
    ) -> Result<UpstreamAnswer, DnsError> {
        self.query(server, question)
    }

    /// Resolve a resolver's own hostname outside the tunnel.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Upstream`] when the bootstrap resolver failed.
    fn bootstrap(&self, host: &str) -> Result<Vec<IpAddr>, DnsError>;
}

/// Where an answer came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerSource {
    /// A predefined hosts entry.
    Hosts,
    /// The FakeIP pool.
    FakeIp,
    /// A fresh cache entry.
    Cache,
    /// A stale cache entry served because upstream gave nothing.
    CachedStale,
    /// A configured upstream server.
    Upstream,
}

/// A resolved answer with its provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    /// Filtered addresses; never empty on success.
    pub answers: Vec<IpAddr>,
    /// Where the answer came from.
    pub source: AnswerSource,
    /// Server tag that answered, when an upstream or its cache did.
    pub server: Option<String>,
}

/// Why a query could not be answered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    /// The queried name is not a valid DNS name.
    #[error("invalid DNS name `{0}`")]
    InvalidName(String),
    /// A rule or the final selector names a resolver that is not configured.
    #[error("resolver `{0}` is not configured")]
    UnknownServer(String),
    /// No rule matched and no final resolver is configured.
    #[error("no resolver rule matched and no final resolver is configured")]
    NoResolver,
    /// Every candidate resolver returned nothing usable and no stale entry exists.
    #[error("no resolver returned an answer")]
    NoAnswers,
    /// The FakeIP pool has no free address.
    #[error("the FakeIP pool is exhausted")]
    FakePoolExhausted,
    /// The upstream transport failed.
    #[error("upstream failed: {0}")]
    Upstream(String),
    /// The block policy refused the name before resolution.
    #[error("blocked `{name}` ({kind}) by {category} ({matched})")]
    Blocked {
        /// Queried name.
        name: String,
        /// Answer shape name, for example `nxdomain`.
        kind: String,
        /// Category or `hard_deny`.
        category: String,
        /// Pattern that matched.
        matched: String,
    },
    /// An upstream CNAME chain contained a blocked target.
    #[error("blocked `{name}` via CNAME `{target}` ({kind}) by {category} ({matched})")]
    BlockedCname {
        /// Queried name.
        name: String,
        /// Blocked target in the chain.
        target: String,
        /// Answer shape name.
        kind: String,
        /// Category or `hard_deny`.
        category: String,
        /// Pattern that matched the target.
        matched: String,
    },
}

/// A deterministic IPv4 FakeIP pool with reverse mapping.
#[derive(Debug, Clone)]
pub struct FakeIpPool {
    base: u32,
    size: u32,
    next: u32,
    by_name: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
}

impl FakeIpPool {
    /// Build a pool starting at `base` with `size` addresses (`size` must fit the range).
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Upstream`] when the size is zero or overflows the address space.
    pub fn new(base: Ipv4Addr, size: u32) -> Result<Self, DnsError> {
        if size == 0 || u32::from(base).checked_add(size - 1).is_none() {
            return Err(DnsError::Upstream(
                "FakeIP pool size is out of range".to_string(),
            ));
        }
        Ok(Self {
            base: u32::from(base),
            size,
            next: 0,
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
        })
    }

    /// The default pool, `198.18.0.0/15` (131072 addresses).
    pub fn default_pool() -> Self {
        // SAFETY of the constants: 198.18.0.0 and 2^17 fit the checked constructor.
        Self::new(Ipv4Addr::new(198, 18, 0, 0), 131_072).unwrap_or(Self {
            base: u32::from(Ipv4Addr::new(198, 18, 0, 0)),
            size: 0,
            next: 0,
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
        })
    }

    /// The synthetic address for `name`, allocating on first use.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::FakePoolExhausted`] when every address has been allocated.
    pub fn allocate(&mut self, name: &str) -> Result<Ipv4Addr, DnsError> {
        if let Some(ip) = self.by_name.get(name) {
            return Ok(*ip);
        }
        if self.next >= self.size {
            return Err(DnsError::FakePoolExhausted);
        }
        let ip = Ipv4Addr::from(self.base + self.next);
        self.next += 1;
        self.by_name.insert(name.to_string(), ip);
        self.by_ip.insert(ip, name.to_string());
        Ok(ip)
    }

    /// The original domain for a synthetic address.
    pub fn reverse(&self, ip: Ipv4Addr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
    }
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::default_pool()
    }
}

/// Pipeline tuning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineOptions {
    /// LRU capacity; values below 1024 are ignored and the default 4096 is used.
    pub cache_capacity: usize,
    /// How long expired entries may still be served when upstream gives nothing.
    pub serve_stale_secs: u64,
    /// Reject private, loopback, link-local and multicast answers.
    pub reject_private: bool,
    /// Resolver tags to measure on the physical path, in fallback order.
    pub automatic_local: Vec<String>,
    /// Resolver tags to measure through the VPN, in fallback order.
    pub automatic_remote: Vec<String>,
    /// Country restriction for selected Local Automatic candidates, keyed by resolver tag.
    pub regional_local: HashMap<String, String>,
    /// Country explicitly selected by the applied routing policy.
    pub preferred_local_country: Option<String>,
}

impl Default for PipelineOptions {
    fn default() -> Self {
        Self {
            cache_capacity: 4096,
            serve_stale_secs: 3 * 24 * 60 * 60,
            reject_private: false,
            automatic_local: Vec::new(),
            automatic_remote: Vec::new(),
            regional_local: HashMap::new(),
            preferred_local_country: None,
        }
    }
}

/// Configuration for one compiled pipeline.
#[derive(Debug, Clone, Default)]
pub struct PipelineConfig {
    /// Resolvers in preference order; the order after the selected server is the fallback list.
    pub servers: Vec<Server>,
    /// Split rules in file order.
    pub rules: Vec<Rule>,
    /// Resolver used when no rule matches.
    pub final_server: Option<String>,
    /// Predefined exact-name answers.
    pub hosts: HashMap<String, Vec<IpAddr>>,
    /// FakeIP pool, when enabled.
    pub fake_ip: Option<FakeIpPool>,
    /// Block policy applied before hosts, FakeIP and resolver selection.
    pub blocklist: Option<BlockPolicy>,
    /// DoH/DoT bypass policy applied before hosts, FakeIP and resolver selection.
    pub doh: Option<DohPolicy>,
    /// Tuning.
    pub options: PipelineOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    server: String,
    name: String,
    qtype: RecordType,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    addresses: Vec<IpAddr>,
    cnames: Vec<String>,
    expires_at: u64,
    stale_until: u64,
}

struct Cache {
    entries: HashMap<CacheKey, CacheEntry>,
    order: VecDeque<CacheKey>,
    capacity: usize,
}

impl Cache {
    fn new(capacity: usize) -> Self {
        let capacity = if capacity < 1024 { 4096 } else { capacity };
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    fn get(&mut self, key: &CacheKey) -> Option<&CacheEntry> {
        if !self.entries.contains_key(key) {
            return None;
        }
        if let Some(position) = self.order.iter().position(|candidate| candidate == key) {
            self.order.remove(position);
        }
        self.order.push_back(key.clone());
        self.entries.get(key)
    }

    fn insert(&mut self, key: CacheKey, entry: CacheEntry) {
        if self.entries.contains_key(&key) {
            if let Some(position) = self.order.iter().position(|candidate| *candidate == key) {
                self.order.remove(position);
            }
        } else {
            while self.entries.len() >= self.capacity {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key.clone(), entry);
        self.order.push_back(key);
    }
}

/// The compiled DNS pipeline.
pub struct Pipeline {
    servers: Vec<Server>,
    rules: Vec<Rule>,
    final_server: Option<String>,
    hosts: HashMap<String, Vec<IpAddr>>,
    fake_ip: Option<Mutex<FakeIpPool>>,
    blocklist: Option<BlockPolicy>,
    doh: Option<DohPolicy>,
    options: PipelineOptions,
    state: Mutex<ResolverState>,
}

// Network I/O never holds this lock. A flush also invalidates in-flight cache writes.
struct ResolverState {
    epoch: u64,
    cache: Cache,
    preferred_server: Option<String>,
    failed_until: HashMap<String, u64>,
    probe_times: HashMap<String, Option<std::time::Duration>>,
    local_country: Option<String>,
}

impl fmt::Debug for Pipeline {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Pipeline")
            .field("servers", &self.servers.len())
            .field("rules", &self.rules.len())
            .field("final_server", &self.final_server)
            .field("fake_ip", &self.fake_ip.is_some())
            .finish_non_exhaustive()
    }
}

impl Pipeline {
    /// Compile a pipeline, validating resolver references.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::UnknownServer`] for a duplicate/empty tag or a rule or final
    /// selector that names an undefined resolver.
    pub fn new(config: PipelineConfig) -> Result<Self, DnsError> {
        let mut tags = HashMap::new();
        for server in &config.servers {
            if server.tag.trim().is_empty() {
                return Err(DnsError::UnknownServer(String::new()));
            }
            if tags
                .insert(server.tag.clone(), server.address.clone())
                .is_some()
            {
                return Err(DnsError::UnknownServer(server.tag.clone()));
            }
        }
        for rule in &config.rules {
            if !tags.contains_key(&rule.server) {
                return Err(DnsError::UnknownServer(rule.server.clone()));
            }
        }
        if let Some(final_server) = &config.final_server {
            if !tags.contains_key(final_server) {
                return Err(DnsError::UnknownServer(final_server.clone()));
            }
        }
        let mut hosts = HashMap::new();
        for (name, addresses) in config.hosts {
            if let Some(normalized) = normalize_name(&name) {
                hosts.insert(normalized, addresses);
            }
        }
        let cache = Cache::new(config.options.cache_capacity);
        Ok(Self {
            servers: config.servers,
            rules: config.rules,
            final_server: config.final_server,
            hosts,
            fake_ip: config.fake_ip.map(Mutex::new),
            blocklist: config.blocklist,
            doh: config.doh,
            options: config.options,
            state: Mutex::new(ResolverState {
                epoch: 0,
                cache,
                preferred_server: None,
                failed_until: HashMap::new(),
                probe_times: HashMap::new(),
                local_country: None,
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, ResolverState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn matches_country(&self, server: &Server, country: Option<&str>) -> bool {
        let country = self.options.preferred_local_country.as_deref().or(country);
        self.options
            .regional_local
            .get(&server.tag)
            .is_none_or(|required| country == Some(required.as_str()))
    }

    /// Whether automatic local DNS needs to detect the direct connection's country.
    pub fn needs_local_country_lookup(&self) -> bool {
        !self.options.automatic_local.is_empty() && self.options.preferred_local_country.is_none()
    }

    fn measured_priority(&self, server: &Server) -> u8 {
        if self.options.preferred_local_country.is_some()
            && self.options.regional_local.contains_key(&server.tag)
        {
            0
        } else {
            1
        }
    }

    /// Resolvers opted into automatic latency checks for the current network country.
    pub fn automatic_servers<'a>(
        &'a self,
        country: Option<&'a str>,
    ) -> impl Iterator<Item = &'a Server> {
        self.servers.iter().filter(move |server| {
            self.options.automatic_remote.contains(&server.tag)
                || (self.options.automatic_local.contains(&server.tag)
                    && self.matches_country(server, country))
        })
    }

    /// Save a batch of timings and the observed country. A missing duration means a failed probe.
    pub fn record_probe_times(
        &self,
        results: HashMap<String, Option<std::time::Duration>>,
        country: Option<String>,
    ) {
        let mut state = self.state();
        state.probe_times = results;
        state.local_country = country;
    }

    /// Return the highest-ranked reachable automatic resolver on the requested path.
    pub fn fastest_server(&self, route: RouteDisposition, now: u64) -> Option<&Server> {
        let tags = match route {
            RouteDisposition::Direct => &self.options.automatic_local,
            RouteDisposition::Proxy => &self.options.automatic_remote,
            RouteDisposition::Blocked => return None,
        };
        let state = self.state();
        self.servers
            .iter()
            .filter(|server| {
                tags.contains(&server.tag)
                    && self.matches_country(server, state.local_country.as_deref())
            })
            .filter(|server| {
                state
                    .failed_until
                    .get(&server.tag)
                    .is_none_or(|until| *until <= now)
            })
            .filter_map(|server| {
                state
                    .probe_times
                    .get(&server.tag)
                    .copied()
                    .flatten()
                    .map(|time| (time, server))
            })
            .min_by_key(|(time, server)| (self.measured_priority(server), *time))
            .map(|(_, server)| server)
    }

    /// Resolvers and split rules in this pipeline generation.
    pub fn configuration(&self) -> (&[Server], &[Rule], Option<&str>) {
        (&self.servers, &self.rules, self.final_server.as_deref())
    }

    /// Number of live entries in the pipeline cache.
    pub fn cache_len(&self) -> usize {
        self.state().cache.entries.len()
    }

    /// Drop every cached answer, returning how many entries were removed.
    pub fn flush_cache(&self) -> usize {
        let mut state = self.state();
        state.epoch = state.epoch.wrapping_add(1);
        let dropped = state.cache.entries.len();
        state.cache.entries.clear();
        state.cache.order.clear();
        dropped
    }

    /// The domain a FakeIP address was allocated for.
    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(address) = ip else { return None };
        self.fake_ip
            .as_ref()?
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .reverse(address)
            .map(str::to_owned)
    }

    /// Resolve a resolver's own hostname through the bootstrap path, never the pipeline.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::UnknownServer`] or the bootstrap error.
    pub fn bootstrap_server(
        &self,
        server_tag: &str,
        upstream: &dyn Upstream,
    ) -> Result<Vec<IpAddr>, DnsError> {
        let server = self
            .servers
            .iter()
            .find(|server| server.tag == server_tag)
            .ok_or_else(|| DnsError::UnknownServer(server_tag.to_string()))?;
        match server_host(&server.address) {
            Some(ServerHost::Ip(ip)) => Ok(vec![ip]),
            Some(ServerHost::Name(name)) => upstream.bootstrap(&name),
            None => Err(DnsError::UnknownServer(server_tag.to_string())),
        }
    }

    /// Run one question through the pipeline.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] when the name is invalid, no resolver is configured, or every
    /// candidate returned nothing usable.
    pub fn resolve(
        &mut self,
        question: &Question,
        upstream: &dyn Upstream,
        now: u64,
    ) -> Result<Resolution, DnsError> {
        self.resolve_with_route(question, upstream, now, None)
    }

    /// Run one question through the pipeline using the routing decision for its destination.
    ///
    /// Explicit DNS rules still select their configured server. Without a matching rule, a
    /// `direct` destination selects a local resolver slot and a proxied destination selects a
    /// tunneled resolver slot; fallback candidates stay on the same path so a direct name is
    /// never leaked to the tunnel and a proxied name is never sent to a physical resolver.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] when the name is invalid, blocked, no compatible resolver exists,
    /// or every candidate returned nothing usable.
    pub fn resolve_for_route(
        &mut self,
        question: &Question,
        upstream: &dyn Upstream,
        now: u64,
        route: RouteDisposition,
    ) -> Result<Resolution, DnsError> {
        self.resolve_with_route(question, upstream, now, Some(route))
    }

    /// Resolve concurrently under the same policy with an optional routing decision.
    /// No cache or allocation lock is held during an upstream exchange.
    ///
    /// # Errors
    ///
    /// Returns the same validation, policy and resolver errors as [`Self::resolve`].
    pub fn resolve_with_route(
        &self,
        question: &Question,
        upstream: &dyn Upstream,
        now: u64,
        route: Option<RouteDisposition>,
    ) -> Result<Resolution, DnsError> {
        let name = normalize_name(&question.name)
            .ok_or_else(|| DnsError::InvalidName(question.name.clone()))?;

        // Content blocking runs before hosts, FakeIP and resolver selection, so a blocked
        // name never gets a synthetic address or reaches an upstream.
        if let Some(policy) = &self.blocklist {
            let decision = policy.decide(&BlockQuery {
                name: &name,
                app: None,
            });
            if let BlockDecision::Block {
                kind,
                category,
                matched,
            } = decision
            {
                return Err(DnsError::Blocked {
                    name,
                    kind: kind.as_str().to_string(),
                    category,
                    matched,
                });
            }
        }

        // DoH bootstrap names and the DDR probe are refused before hosts and resolution.
        if let Some(policy) = &self.doh {
            if let Some(block) = policy.decide_name(&name) {
                return Err(DnsError::Blocked {
                    name,
                    kind: block.kind.as_str().to_string(),
                    category: block.category,
                    matched: block.matched,
                });
            }
        }

        // 2. Predefined hosts answers win before FakeIP and rules.
        if let Some(addresses) = self.hosts.get(&name) {
            let answers = filter_answers(addresses, question.qtype, self.options.reject_private);
            if !answers.is_empty() {
                return Ok(Resolution {
                    answers,
                    source: AnswerSource::Hosts,
                    server: None,
                });
            }
        }

        // 3. FakeIP (IPv4) answers before rules and remembers the domain. CNAME
        // inspection needs an upstream answer, so it never runs under FakeIP.
        if question.qtype == RecordType::A {
            if let Some(pool) = &self.fake_ip {
                let ip = pool
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .allocate(&name)?;
                return Ok(Resolution {
                    answers: vec![IpAddr::V4(ip)],
                    source: AnswerSource::FakeIp,
                    server: None,
                });
            }
        }

        // 4. Split rules choose the primary server; without a matching rule the route
        // selects the local or tunneled slot. Remaining servers on the same path are the
        // fallback list, and the system resolver is never consulted silently.
        let rule_server = self.matching_rule_server(&name);
        let primary = match (route, &rule_server) {
            (Some(RouteDisposition::Blocked), _) | (_, None) => self.route_primary(&name, route)?,
            (_, Some(server)) => server.clone(),
        };
        let automatic = if rule_server.as_deref() == Some(SYSTEM_LOCAL_TAG) {
            &self.options.automatic_local
        } else {
            match (rule_server.is_none(), route) {
                (true, Some(RouteDisposition::Direct)) => &self.options.automatic_local,
                (true, Some(RouteDisposition::Proxy)) => &self.options.automatic_remote,
                _ => &[] as &[String],
            }
        };
        let primary_server = self
            .servers
            .iter()
            .find(|server| server.tag == primary)
            .ok_or_else(|| DnsError::UnknownServer(primary.clone()))?;
        let primary_path = route.map(|route| server_path(primary_server, route));
        let primary_is_local_slot = is_local_slot(primary_server);
        let mut candidates: Vec<&Server> = Vec::new();
        candidates.push(primary_server);
        for server in &self.servers {
            if server.tag == primary {
                continue;
            }
            if let (Some(route), Some(wanted)) = (route, primary_path) {
                if server_path(server, route) != wanted {
                    continue;
                }
                if primary_is_local_slot && !is_local_slot(server) {
                    continue;
                }
            }
            candidates.push(server);
        }

        let mut stale: Option<(String, Vec<IpAddr>, Vec<String>)> = None;
        let mut state = self.state();
        let epoch = state.epoch;
        state.failed_until.retain(|_, until| *until > now);
        candidates.retain(|server| {
            !self.options.regional_local.contains_key(&server.tag)
                || (automatic.contains(&server.tag)
                    && self.matches_country(server, state.local_country.as_deref()))
        });
        // Try the recently successful server first and push recently failed servers to the
        // back so a dead primary resolver does not add a timeout to every new query.
        candidates.sort_by_key(|server| {
            let failed = state.failed_until.contains_key(&server.tag);
            if !automatic.is_empty() {
                let (rank, time) = match state.probe_times.get(&server.tag) {
                    Some(Some(time)) if automatic.contains(&server.tag) => {
                        (self.measured_priority(server), *time)
                    }
                    Some(None) => (3, std::time::Duration::ZERO),
                    _ if server.tag == primary => (2, std::time::Duration::ZERO),
                    _ => (3, std::time::Duration::ZERO),
                };
                return (failed, rank, time);
            }
            let preferred = state.preferred_server.as_deref() == Some(server.tag.as_str());
            // A name-specific rule must get the first attempt when its server is healthy.
            let first = rule_server
                .as_ref()
                .map_or(preferred, |tag| server.tag == *tag);
            (failed, u8::from(!first), std::time::Duration::ZERO)
        });

        for server in candidates {
            let key = CacheKey {
                server: server.tag.clone(),
                name: name.clone(),
                qtype: question.qtype,
            };

            // 5. Fresh cache hit answers without touching the network. A cached chain is
            // re-evaluated so a policy change is not bypassed by a cache entry.
            if let Some(entry) = state.cache.get(&key).cloned() {
                if now < entry.expires_at {
                    if let Some(policy) = &self.blocklist {
                        check_cname_chain(policy, &name, &entry.cnames)?;
                    }
                    state.preferred_server = Some(server.tag.clone());
                    return Ok(Resolution {
                        answers: entry.addresses,
                        source: AnswerSource::Cache,
                        server: Some(server.tag.clone()),
                    });
                }
                if now < entry.stale_until && stale.is_none() {
                    stale = Some((server.tag.clone(), entry.addresses, entry.cnames));
                }
            }

            // 6/7. Ask this server and filter its answers.
            drop(state);
            let result = upstream.query(server, question);
            state = self.state();
            if state.epoch != epoch {
                stale = None;
            }
            match result {
                Ok(answer) => {
                    // CNAME chain inspection needs the upstream answer and runs only
                    // after the name-level miss (FakeIP already returned above).
                    if let Some(policy) = &self.blocklist {
                        check_cname_chain(policy, &name, &answer.cnames)?;
                    }
                    let answers = filter_answers(
                        &answer.addresses,
                        question.qtype,
                        self.options.reject_private,
                    );
                    if answers.is_empty() {
                        // 8. On empty result move to the next server in the list.
                        continue;
                    }
                    state.preferred_server = Some(server.tag.clone());
                    state.failed_until.remove(&server.tag);
                    let expires_at = now.saturating_add(u64::from(answer.ttl));
                    let stale_until = expires_at.saturating_add(self.options.serve_stale_secs);
                    if state.epoch == epoch {
                        state.cache.insert(
                            key,
                            CacheEntry {
                                addresses: answers.clone(),
                                cnames: answer.cnames,
                                expires_at,
                                stale_until,
                            },
                        );
                    }
                    return Ok(Resolution {
                        answers,
                        source: AnswerSource::Upstream,
                        server: Some(server.tag.clone()),
                    });
                }
                Err(_) => {
                    state
                        .failed_until
                        .insert(server.tag.clone(), now.saturating_add(60));
                    continue;
                }
            }
        }

        // 9. Serve a stale entry when upstream gave nothing and it is still inside the window.
        if let Some((server, answers, cnames)) = stale {
            if let Some(policy) = &self.blocklist {
                check_cname_chain(policy, &name, &cnames)?;
            }
            state.preferred_server = Some(server.clone());
            return Ok(Resolution {
                answers,
                source: AnswerSource::CachedStale,
                server: Some(server),
            });
        }

        Err(DnsError::NoAnswers)
    }

    fn matching_rule_server(&self, name: &str) -> Option<String> {
        for rule in &self.rules {
            let has_conditions = !rule.domain_suffix.is_empty() || !rule.domain_keyword.is_empty();
            let matched = if !has_conditions {
                true
            } else {
                let suffix = rule.domain_suffix.iter().any(|suffix| {
                    let suffix = suffix.trim_start_matches('.').to_ascii_lowercase();
                    !suffix.is_empty()
                        && (name == suffix
                            || (name.len() > suffix.len()
                                && name.ends_with(&suffix)
                                && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'))
                });
                let keyword = rule.domain_keyword.iter().any(|keyword| {
                    !keyword.is_empty() && name.contains(&keyword.to_ascii_lowercase())
                });
                suffix || keyword
            };
            if matched {
                return Some(rule.server.clone());
            }
        }
        None
    }

    fn route_primary(
        &self,
        name: &str,
        route: Option<RouteDisposition>,
    ) -> Result<String, DnsError> {
        let Some(route) = route else {
            return self.final_server.clone().ok_or(DnsError::NoResolver);
        };
        match route {
            RouteDisposition::Blocked => Err(DnsError::Blocked {
                name: name.to_string(),
                kind: "nxdomain".to_string(),
                category: "route".to_string(),
                matched: "routing policy".to_string(),
            }),
            RouteDisposition::Direct => {
                if self
                    .options
                    .automatic_local
                    .iter()
                    .any(|tag| tag == SYSTEM_LOCAL_TAG)
                {
                    return Ok(SYSTEM_LOCAL_TAG.to_string());
                }
                if let Some(server) = self.servers.iter().find(|server| is_local_slot(server)) {
                    return Ok(server.tag.clone());
                }
                if let Some(server) = self
                    .servers
                    .iter()
                    .find(|server| normalized_detour(server).is_none())
                {
                    return Ok(server.tag.clone());
                }
                Err(DnsError::NoResolver)
            }
            RouteDisposition::Proxy => {
                if let Some(server) = self.final_server.as_deref().and_then(|tag| {
                    self.servers
                        .iter()
                        .find(|server| server.tag == tag && !is_local_slot(server))
                }) {
                    return Ok(server.tag.clone());
                }
                if let Some(server) = self.servers.iter().find(|server| !is_local_slot(server)) {
                    return Ok(server.tag.clone());
                }
                Err(DnsError::NoResolver)
            }
        }
    }
}

fn normalized_detour(server: &Server) -> Option<&str> {
    server
        .detour
        .as_deref()
        .map(str::trim)
        .filter(|detour| !detour.is_empty())
}

fn is_local_slot(server: &Server) -> bool {
    server.address.trim() == "local"
        || normalized_detour(server).is_some_and(|detour| detour.eq_ignore_ascii_case("direct"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerPath {
    Physical,
    Tunnel,
}

fn server_path(server: &Server, route: RouteDisposition) -> ServerPath {
    if is_local_slot(server) {
        ServerPath::Physical
    } else if normalized_detour(server).is_some() {
        ServerPath::Tunnel
    } else {
        match route {
            RouteDisposition::Direct => ServerPath::Physical,
            RouteDisposition::Proxy | RouteDisposition::Blocked => ServerPath::Tunnel,
        }
    }
}

/// Whether a resolver is reached on the physical/local path (`local`) or the tunnel path
/// (`tunnel`) for a query with the given routing disposition.
pub fn server_path_label(server: &Server, route: RouteDisposition) -> &'static str {
    match server_path(server, route) {
        ServerPath::Physical => "local",
        ServerPath::Tunnel => "tunnel",
    }
}

fn check_cname_chain(policy: &BlockPolicy, name: &str, cnames: &[String]) -> Result<(), DnsError> {
    for cname in cnames {
        let Some(target) = normalize_name(cname) else {
            continue;
        };
        if let BlockDecision::Block {
            kind,
            category,
            matched,
        } = policy.decide(&BlockQuery {
            name: &target,
            app: None,
        }) {
            return Err(DnsError::BlockedCname {
                name: name.to_string(),
                target,
                kind: kind.as_str().to_string(),
                category,
                matched,
            });
        }
    }
    Ok(())
}

pub(crate) fn normalize_name(name: &str) -> Option<String> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut normalized = String::with_capacity(trimmed.len());
    for (index, label) in trimmed.split('.').enumerate() {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if index > 0 {
            normalized.push('.');
        }
        normalized.push_str(&label.to_ascii_lowercase());
    }
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn filter_answers(addresses: &[IpAddr], qtype: RecordType, reject_private: bool) -> Vec<IpAddr> {
    let mut filtered = Vec::new();
    for address in addresses {
        let right_type = matches!(
            (qtype, address),
            (RecordType::A, IpAddr::V4(_)) | (RecordType::Aaaa, IpAddr::V6(_))
        );
        if !right_type {
            continue;
        }
        if reject_private && is_local_or_private(*address) {
            continue;
        }
        if !filtered.contains(address) {
            filtered.push(*address);
        }
    }
    filtered
}

fn is_local_or_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || (ip.segments()[0] & 0xffc0) == 0xfe80
                || ip.is_multicast()
        }
    }
}

enum ServerHost {
    Ip(IpAddr),
    Name(String),
}

fn server_host(address: &str) -> Option<ServerHost> {
    let without_scheme = address.split_once("://").map_or(address, |(_, rest)| rest);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let ip = rest[..end].parse().ok()?;
        return Some(ServerHost::Ip(ip));
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => authority,
    };
    if host.is_empty() {
        return None;
    }
    if let Ok(ip) = host.parse() {
        return Some(ServerHost::Ip(ip));
    }
    Some(ServerHost::Name(host.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct CountingUpstream {
        answers: Mutex<HashMap<String, (Vec<IpAddr>, u32)>>,
        fail: AtomicBool,
        queries: AtomicUsize,
        bootstraps: AtomicUsize,
    }

    impl CountingUpstream {
        fn new() -> Self {
            Self {
                answers: Mutex::new(HashMap::new()),
                fail: AtomicBool::new(false),
                queries: AtomicUsize::new(0),
                bootstraps: AtomicUsize::new(0),
            }
        }

        fn set(&self, name: &str, addresses: &[&str], ttl: u32) {
            let addresses = addresses
                .iter()
                .map(|address| address.parse().expect("ip"))
                .collect();
            self.answers
                .lock()
                .expect("lock")
                .insert(name.to_string(), (addresses, ttl));
        }
    }

    impl Upstream for CountingUpstream {
        fn query(&self, _server: &Server, question: &Question) -> Result<UpstreamAnswer, DnsError> {
            self.queries.fetch_add(1, Ordering::Relaxed);
            if self.fail.load(Ordering::Relaxed) {
                return Err(DnsError::Upstream("down".to_string()));
            }
            let answers = self.answers.lock().expect("lock");
            match answers.get(&question.name.to_ascii_lowercase()) {
                Some((addresses, ttl)) => Ok(UpstreamAnswer {
                    addresses: addresses.clone(),
                    ttl: *ttl,
                    cnames: Vec::new(),
                }),
                None => Ok(UpstreamAnswer {
                    addresses: vec!["203.0.113.77".parse().expect("ip")],
                    ttl: 600,
                    cnames: Vec::new(),
                }),
            }
        }

        fn bootstrap(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
            self.bootstraps.fetch_add(1, Ordering::Relaxed);
            if host == "dns.example" {
                Ok(vec!["203.0.113.53".parse().expect("ip")])
            } else {
                Err(DnsError::Upstream("unknown bootstrap host".to_string()))
            }
        }
    }

    fn remote_pipeline(options: PipelineOptions) -> Pipeline {
        Pipeline::new(PipelineConfig {
            servers: vec![Server {
                tag: "remote".to_string(),
                address: "udp://198.51.100.54:53".to_string(),
                detour: None,
            }],
            final_server: Some("remote".to_string()),
            options,
            ..PipelineConfig::default()
        })
        .expect("compiles")
    }

    fn question(name: &str) -> Question {
        Question {
            name: name.to_string(),
            qtype: RecordType::A,
        }
    }

    #[test]
    fn a_fresh_cache_entry_answers_and_an_expired_one_is_served_stale_then_dropped() {
        let mut pipeline = remote_pipeline(PipelineOptions {
            serve_stale_secs: 10,
            ..PipelineOptions::default()
        });
        let upstream = CountingUpstream::new();
        upstream.set("example.com", &["203.0.113.5"], 60);

        let first = pipeline
            .resolve(&question("example.com"), &upstream, 100)
            .expect("upstream");
        assert_eq!(first.source, AnswerSource::Upstream);
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);

        let cached = pipeline
            .resolve(&question("example.com"), &upstream, 150)
            .expect("cache");
        assert_eq!(cached.source, AnswerSource::Cache);
        assert_eq!(cached.answers, first.answers);
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);

        // Expired at 160, stale window closes at 170; upstream is now failing.
        upstream.fail.store(true, Ordering::Relaxed);
        let stale = pipeline
            .resolve(&question("example.com"), &upstream, 161)
            .expect("stale");
        assert_eq!(stale.source, AnswerSource::CachedStale);
        assert_eq!(stale.answers, first.answers);

        let gone = pipeline.resolve(&question("example.com"), &upstream, 171);
        assert_eq!(gone, Err(DnsError::NoAnswers));
    }

    #[test]
    fn the_cache_capacity_is_an_lru_and_a_small_setting_is_ignored() {
        let mut pipeline = remote_pipeline(PipelineOptions {
            cache_capacity: 1,
            ..PipelineOptions::default()
        });
        let upstream = CountingUpstream::new();
        assert!(
            pipeline
                .resolve(&question("first.example"), &upstream, 10)
                .is_ok()
        );
        assert!(
            pipeline
                .resolve(&question("first.example"), &upstream, 11)
                .is_ok()
        );
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);

        let mut pipeline = remote_pipeline(PipelineOptions {
            cache_capacity: 1024,
            ..PipelineOptions::default()
        });
        let upstream = CountingUpstream::new();
        for index in 0..1024 {
            pipeline
                .resolve(&question(&format!("name-{index}.example")), &upstream, 10)
                .expect("upstream");
        }
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1024);
        // The 1025th insert evicts the first entry.
        pipeline
            .resolve(&question("extra.example"), &upstream, 10)
            .expect("upstream");
        pipeline
            .resolve(&question("name-0.example"), &upstream, 11)
            .expect("upstream");
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1026);
    }

    #[test]
    fn the_fakeip_pool_reuses_names_and_reports_exhaustion() {
        let mut pool = FakeIpPool::new(Ipv4Addr::new(198, 18, 0, 0), 2).expect("pool");
        let first = pool.allocate("a.example").expect("first");
        assert_eq!(first, Ipv4Addr::new(198, 18, 0, 0));
        assert_eq!(pool.allocate("a.example").expect("same"), first);
        let second = pool.allocate("b.example").expect("second");
        assert_eq!(second, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(pool.allocate("c.example"), Err(DnsError::FakePoolExhausted));
        assert_eq!(pool.reverse(first), Some("a.example"));
        assert_eq!(pool.reverse(Ipv4Addr::new(198, 18, 0, 9)), None);
        assert!(FakeIpPool::new(Ipv4Addr::new(255, 255, 255, 255), 2).is_err());
    }

    #[test]
    fn resolver_names_use_bootstrap_and_client_queries_never_do() {
        let mut pipeline = Pipeline::new(PipelineConfig {
            servers: vec![Server {
                tag: "remote".to_string(),
                address: "https://dns.example/dns-query".to_string(),
                detour: None,
            }],
            final_server: Some("remote".to_string()),
            ..PipelineConfig::default()
        })
        .expect("compiles");
        let upstream = CountingUpstream::new();
        upstream.set("example.com", &["203.0.113.9"], 60);

        pipeline
            .resolve(&question("example.com"), &upstream, 10)
            .expect("resolves");
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
        assert_eq!(upstream.bootstraps.load(Ordering::Relaxed), 0);

        let addresses = pipeline
            .bootstrap_server("remote", &upstream)
            .expect("bootstraps");
        assert_eq!(
            addresses,
            vec!["203.0.113.53".parse::<IpAddr>().expect("ip")]
        );
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
        assert_eq!(upstream.bootstraps.load(Ordering::Relaxed), 1);
        assert_eq!(
            pipeline.bootstrap_server("missing", &upstream),
            Err(DnsError::UnknownServer("missing".to_string()))
        );
    }

    #[test]
    fn configuration_references_are_validated_and_the_first_rule_wins() {
        let missing_rule = Pipeline::new(PipelineConfig {
            servers: vec![Server {
                tag: "a".to_string(),
                address: "198.51.100.53".to_string(),
                detour: None,
            }],
            rules: vec![Rule {
                server: "missing".to_string(),
                ..Rule::default()
            }],
            ..PipelineConfig::default()
        });
        assert_eq!(
            missing_rule.err(),
            Some(DnsError::UnknownServer("missing".to_string()))
        );

        let missing_final = Pipeline::new(PipelineConfig {
            servers: Vec::new(),
            final_server: Some("ghost".to_string()),
            ..PipelineConfig::default()
        });
        assert_eq!(
            missing_final.err(),
            Some(DnsError::UnknownServer("ghost".to_string()))
        );

        let mut pipeline = Pipeline::new(PipelineConfig {
            servers: vec![
                Server {
                    tag: "first".to_string(),
                    address: "198.51.100.53".to_string(),
                    detour: None,
                },
                Server {
                    tag: "second".to_string(),
                    address: "198.51.100.54".to_string(),
                    detour: None,
                },
            ],
            rules: vec![
                Rule {
                    server: "first".to_string(),
                    domain_suffix: vec![".example".to_string()],
                    ..Rule::default()
                },
                Rule {
                    server: "second".to_string(),
                    domain_suffix: vec![".example".to_string()],
                    ..Rule::default()
                },
            ],
            final_server: Some("second".to_string()),
            ..PipelineConfig::default()
        })
        .expect("compiles");
        let upstream = CountingUpstream::new();
        let resolution = pipeline
            .resolve(&question("api.example"), &upstream, 10)
            .expect("resolves");
        assert_eq!(resolution.server.as_deref(), Some("first"));
    }

    #[test]
    fn a_bad_name_and_missing_final_are_refused() {
        let mut pipeline = Pipeline::new(PipelineConfig {
            servers: vec![Server {
                tag: "remote".to_string(),
                address: "198.51.100.53".to_string(),
                detour: None,
            }],
            ..PipelineConfig::default()
        })
        .expect("compiles");
        let upstream = CountingUpstream::new();
        assert!(matches!(
            pipeline.resolve(&question("bad..name"), &upstream, 1),
            Err(DnsError::InvalidName(_))
        ));
        assert_eq!(
            pipeline.resolve(&question("example.com"), &upstream, 1),
            Err(DnsError::NoResolver)
        );
        let too_long = format!("{}.com", "a".repeat(64));
        assert_eq!(
            pipeline.resolve(&question(&too_long), &upstream, 1),
            Err(DnsError::InvalidName(too_long))
        );
    }

    struct TagRecorder {
        queried: Mutex<Vec<String>>,
        fail: Mutex<Vec<String>>,
    }

    impl TagRecorder {
        fn new(fail: &[&str]) -> Self {
            Self {
                queried: Mutex::new(Vec::new()),
                fail: Mutex::new(fail.iter().map(|tag| (*tag).to_string()).collect()),
            }
        }
    }

    impl Upstream for TagRecorder {
        fn query(&self, server: &Server, _question: &Question) -> Result<UpstreamAnswer, DnsError> {
            self.queried
                .lock()
                .expect("queried")
                .push(server.tag.clone());
            if self
                .fail
                .lock()
                .expect("fail")
                .iter()
                .any(|tag| tag == &server.tag)
            {
                return Err(DnsError::Upstream("configured failure".to_string()));
            }
            Ok(UpstreamAnswer {
                addresses: vec!["203.0.113.9".parse().expect("ip")],
                ttl: 60,
                cnames: Vec::new(),
            })
        }

        fn bootstrap(&self, _host: &str) -> Result<Vec<IpAddr>, DnsError> {
            Ok(vec!["203.0.113.53".parse().expect("ip")])
        }
    }

    #[test]
    fn automatic_dns_ranks_only_successful_resolvers_on_the_queries_path() {
        let config = PipelineConfig {
            servers: [
                ("local", "local", "direct"),
                ("local-fast", "udp://192.0.2.53:53", "direct"),
                ("local-failed", "udp://192.0.2.54:53", "direct"),
                ("remote", "https://slow.example/dns-query", "proxy"),
                ("remote-fast", "https://fast.example/dns-query", "proxy"),
            ]
            .into_iter()
            .map(|(tag, address, detour)| Server {
                tag: tag.to_string(),
                address: address.to_string(),
                detour: Some(detour.to_string()),
            })
            .collect(),
            rules: vec![Rule {
                server: "remote".to_string(),
                domain_suffix: vec![".manual.example".to_string()],
                ..Rule::default()
            }],
            final_server: Some("remote".to_string()),
            options: PipelineOptions {
                automatic_local: ["local", "local-fast", "local-failed"]
                    .map(String::from)
                    .to_vec(),
                automatic_remote: ["remote", "remote-fast"].map(String::from).to_vec(),
                ..PipelineOptions::default()
            },
            ..PipelineConfig::default()
        };
        let pipeline = Pipeline::new(config).expect("automatic DNS pipeline");
        pipeline.record_probe_times(
            HashMap::from([
                (
                    "local".to_string(),
                    Some(std::time::Duration::from_millis(12)),
                ),
                (
                    "local-fast".to_string(),
                    Some(std::time::Duration::from_millis(4)),
                ),
                ("local-failed".to_string(), None),
                (
                    "remote".to_string(),
                    Some(std::time::Duration::from_millis(40)),
                ),
                (
                    "remote-fast".to_string(),
                    Some(std::time::Duration::from_millis(2)),
                ),
            ]),
            None,
        );
        let upstream = TagRecorder::new(&["local-failed"]);
        for (domain, route, expected) in [
            ("direct.example", RouteDisposition::Direct, "local-fast"),
            ("proxied.example", RouteDisposition::Proxy, "remote-fast"),
            ("a.manual.example", RouteDisposition::Proxy, "remote"),
        ] {
            let resolution = pipeline
                .resolve_with_route(&question(domain), &upstream, 1, Some(route))
                .expect("resolves on selected path");
            assert_eq!(resolution.server.as_deref(), Some(expected));
        }
        let failing = TagRecorder::new(&["local-fast", "local-failed"]);
        let resolution = pipeline
            .resolve_with_route(
                &question("fallback.example"),
                &failing,
                2,
                Some(RouteDisposition::Direct),
            )
            .expect("same-path fallback");
        assert_eq!(resolution.server.as_deref(), Some("local"));
        assert_eq!(
            *failing.queried.lock().expect("queries"),
            ["local-fast", "local"]
        );
        assert_eq!(
            pipeline
                .fastest_server(RouteDisposition::Direct, 2)
                .map(|server| server.tag.as_str()),
            Some("local")
        );
    }

    #[test]
    fn regional_dns_applies_to_the_local_slot_and_ignores_out_of_country_results() {
        let local = |tag: &str, address: &str| Server {
            tag: tag.to_string(),
            address: address.to_string(),
            detour: Some("direct".to_string()),
        };
        let pipeline = Pipeline::new(PipelineConfig {
            servers: vec![
                local("local", "local"),
                local("iran", "udp://192.0.2.1:53"),
                local("germany", "udp://192.0.2.2:53"),
            ],
            rules: vec![Rule {
                server: "local".to_string(),
                domain_suffix: vec![".routed.example".to_string()],
                ..Rule::default()
            }],
            options: PipelineOptions {
                automatic_local: ["local", "iran", "germany"].map(String::from).to_vec(),
                regional_local: HashMap::from([
                    ("iran".to_string(), "IR".to_string()),
                    ("germany".to_string(), "DE".to_string()),
                ]),
                ..PipelineOptions::default()
            },
            ..PipelineConfig::default()
        })
        .expect("regional pipeline");
        let upstream = TagRecorder::new(&[]);
        let timings = HashMap::from([
            (
                "local".to_string(),
                Some(std::time::Duration::from_millis(40)),
            ),
            (
                "iran".to_string(),
                Some(std::time::Duration::from_millis(1)),
            ),
            (
                "germany".to_string(),
                Some(std::time::Duration::from_millis(20)),
            ),
        ]);
        pipeline.record_probe_times(timings, Some("DE".to_string()));
        let resolved = pipeline
            .resolve_with_route(
                &question("a.routed.example"),
                &upstream,
                1,
                Some(RouteDisposition::Direct),
            )
            .expect("local slot respects measured region");
        assert_eq!(resolved.server.as_deref(), Some("germany"));
        assert_eq!(
            pipeline
                .fastest_server(RouteDisposition::Direct, 1)
                .map(|server| server.tag.as_str()),
            Some("germany")
        );
        assert!(matches!(
            pipeline.resolve_with_route(
                &question("b.routed.example"),
                &upstream,
                1,
                Some(RouteDisposition::Blocked)
            ),
            Err(DnsError::Blocked { .. })
        ));
        assert_eq!(*upstream.queried.lock().expect("queries"), ["germany"]);
    }

    fn split_pipeline() -> Pipeline {
        Pipeline::new(PipelineConfig {
            servers: vec![
                Server {
                    tag: "system".to_string(),
                    address: "local".to_string(),
                    detour: Some("direct".to_string()),
                },
                Server {
                    tag: "remote".to_string(),
                    address: "udp://198.51.100.54:53".to_string(),
                    detour: Some("proxy".to_string()),
                },
            ],
            rules: vec![Rule {
                server: "remote".to_string(),
                domain_suffix: vec![".rule.example".to_string()],
                ..Rule::default()
            }],
            final_server: Some("remote".to_string()),
            ..PipelineConfig::default()
        })
        .expect("compiles")
    }

    #[test]
    fn route_disposition_selects_local_and_remote_resolvers_without_cross_path_fallback() {
        let mut pipeline = split_pipeline();
        let upstream = TagRecorder::new(&[]);
        let direct = pipeline
            .resolve_for_route(
                &question("www.direct.example"),
                &upstream,
                10,
                RouteDisposition::Direct,
            )
            .expect("direct resolves");
        assert_eq!(direct.server.as_deref(), Some("system"));
        let proxied = pipeline
            .resolve_for_route(
                &question("www.proxied.example"),
                &upstream,
                10,
                RouteDisposition::Proxy,
            )
            .expect("proxy resolves");
        assert_eq!(proxied.server.as_deref(), Some("remote"));
        let rule = pipeline
            .resolve_for_route(
                &question("www.rule.example"),
                &upstream,
                10,
                RouteDisposition::Direct,
            )
            .expect("explicit rule resolves");
        assert_eq!(rule.server.as_deref(), Some("remote"));
        assert_eq!(
            *upstream.queried.lock().expect("queried"),
            vec![
                "system".to_string(),
                "remote".to_string(),
                "remote".to_string()
            ]
        );
        let blocked = pipeline.resolve_for_route(
            &question("blocked.example"),
            &upstream,
            10,
            RouteDisposition::Blocked,
        );
        assert!(matches!(blocked, Err(DnsError::Blocked { .. })));
        assert_eq!(upstream.queried.lock().expect("queried").len(), 3);

        let failing_upstream = TagRecorder::new(&["system"]);
        let result = pipeline.resolve_for_route(
            &question("www.direct-fail.example"),
            &failing_upstream,
            10,
            RouteDisposition::Direct,
        );
        assert_eq!(result, Err(DnsError::NoAnswers));
        assert_eq!(
            *failing_upstream.queried.lock().expect("queried"),
            vec!["system".to_string()],
            "a direct name must not fall back to the tunneled resolver"
        );
    }

    #[test]
    fn public_encrypted_resolvers_cover_doh_and_dot_for_three_providers() {
        assert_eq!(PUBLIC_DNS_RESOLVERS.len(), 3);
        let ids: Vec<&str> = PUBLIC_DNS_RESOLVERS.iter().map(|entry| entry.id).collect();
        assert_eq!(ids, vec!["cloudflare", "quad9", "google"]);
        assert!(
            PUBLIC_DNS_RESOLVERS
                .iter()
                .all(|entry| entry.doh.starts_with("https://"))
        );
        assert!(
            PUBLIC_DNS_RESOLVERS
                .iter()
                .all(|entry| entry.dot.starts_with("tls://"))
        );
        let servers = public_encrypted_dns_servers();
        assert_eq!(servers.len(), 6);
        assert!(
            servers
                .iter()
                .any(|server| server.tag == "public-cloudflare-doh"
                    && server.address == "https://cloudflare-dns.com/dns-query")
        );
        assert!(
            servers
                .iter()
                .any(|server| server.tag == "public-google-dot"
                    && server.address == "tls://dns.google:853")
        );
        assert!(
            servers
                .iter()
                .all(|server| server.detour.as_deref() == Some("proxy"))
        );
        assert!(
            servers
                .iter()
                .all(|server| is_encrypted_dns_address(&server.address))
        );
        assert!(!is_encrypted_dns_address("udp://1.1.1.1:53"));
    }

    #[test]
    fn pipeline_prefers_the_last_successful_resolver_after_a_fallback() {
        let mut pipeline = Pipeline::new(PipelineConfig {
            servers: vec![
                Server {
                    tag: "primary".to_string(),
                    address: "udp://198.51.100.53:53".to_string(),
                    detour: None,
                },
                Server {
                    tag: "fallback".to_string(),
                    address: "udp://198.51.100.54:53".to_string(),
                    detour: None,
                },
            ],
            final_server: Some("primary".to_string()),
            ..PipelineConfig::default()
        })
        .expect("compiles");
        let upstream = TagRecorder::new(&["primary"]);
        let first = pipeline
            .resolve(&question("first.example"), &upstream, 10)
            .expect("fallback resolves");
        assert_eq!(first.server.as_deref(), Some("fallback"));
        assert_eq!(
            *upstream.queried.lock().expect("queried"),
            vec!["primary".to_string(), "fallback".to_string()]
        );
        let second = pipeline
            .resolve(&question("second.example"), &upstream, 11)
            .expect("preferred fallback resolves");
        assert_eq!(second.server.as_deref(), Some("fallback"));
        assert_eq!(
            *upstream.queried.lock().expect("queried"),
            vec![
                "primary".to_string(),
                "fallback".to_string(),
                "fallback".to_string()
            ],
            "the recently successful resolver must be tried first"
        );
        let both_failing = TagRecorder::new(&["primary", "fallback"]);
        let failed = pipeline.resolve(&question("third.example"), &both_failing, 100);
        assert_eq!(failed, Err(DnsError::NoAnswers));
        assert_eq!(
            *both_failing.queried.lock().expect("queried"),
            vec!["fallback".to_string(), "primary".to_string()],
            "the preferred resolver stays first and the previously failed primary is last"
        );
    }

    #[test]
    fn dns_preferences_validate_presets_and_rewrite_remote_and_local_slots() {
        let base = || PipelineConfig {
            servers: public_encrypted_dns_servers(),
            final_server: Some("public-cloudflare-doh".to_string()),
            ..PipelineConfig::default()
        };
        assert_eq!(
            remote_dns_preset("cloudflare-doh").map(|preset| preset.id),
            Some("cloudflare-doh")
        );
        assert_eq!(
            local_dns_preset("system").map(|preset| preset.label),
            Some("System DNS (captured before tunnel)")
        );
        assert!(remote_dns_preset("unknown").is_none());

        let mut pipeline = base();
        apply_dns_preferences(
            &mut pipeline,
            &DnsPreferences {
                remote: "cloudflare-dot".to_string(),
                local: "quad9-udp".to_string(),
            },
            false,
        )
        .expect("applies explicit preferences");
        assert_eq!(pipeline.final_server.as_deref(), Some("remote-selected"));
        assert_eq!(pipeline.servers[0].tag, "local");
        assert_eq!(pipeline.servers[0].address, "udp://9.9.9.9:53");
        assert_eq!(pipeline.servers[0].detour.as_deref(), Some("direct"));
        let remote = pipeline
            .servers
            .iter()
            .find(|server| server.tag == "remote-selected")
            .expect("remote slot");
        assert_eq!(remote.address, "tls://one.one.one.one:853");
        assert_eq!(remote.detour.as_deref(), Some("proxy"));
        assert!(
            !pipeline
                .servers
                .iter()
                .any(|server| server.tag.starts_with("public-"))
        );
        assert_eq!(
            server_path_label(&pipeline.servers[0], RouteDisposition::Proxy),
            "local"
        );
        assert_eq!(server_path_label(remote, RouteDisposition::Proxy), "tunnel");

        let mut auto = base();
        apply_dns_preferences(
            &mut auto,
            &DnsPreferences {
                remote: "auto".to_string(),
                local: "system".to_string(),
            },
            false,
        )
        .expect("auto keeps public resolvers");
        assert_eq!(auto.final_server.as_deref(), Some("public-cloudflare-doh"));
        assert!(
            auto.servers
                .iter()
                .any(|server| server.tag == "public-quad9-dot")
        );
        assert!(
            !auto
                .servers
                .iter()
                .any(|server| server.tag == SYSTEM_LOCAL_TAG),
            "default preferences do not inject an unused local slot"
        );

        let mut refused = base();
        let error = apply_dns_preferences(
            &mut refused,
            &DnsPreferences {
                remote: "google-udp".to_string(),
                local: "system".to_string(),
            },
            false,
        )
        .expect_err("plain UDP remote DNS cannot traverse a TCP-only flow");
        assert!(error.contains("TCP only"));

        let unknown = apply_dns_preferences(
            &mut refused,
            &DnsPreferences {
                remote: "missing".to_string(),
                local: "system".to_string(),
            },
            true,
        )
        .expect_err("unknown preset refused");
        assert!(unknown.contains("Choose a remote DNS preset"));
    }

    #[test]
    fn custom_resolvers_follow_their_own_paths() {
        let mut config = PipelineConfig::default();
        apply_dns_preferences(
            &mut config,
            &DnsPreferences {
                remote: "https://resolver.example:8443/dns-query".to_string(),
                local: "2001:db8::53".to_string(),
            },
            false,
        )
        .expect("custom preferences");
        assert_eq!(config.final_server.as_deref(), Some("remote-selected"));
        assert_eq!(config.servers[0].address, "udp://[2001:db8::53]:53");
        assert_eq!(config.servers[0].detour.as_deref(), Some("direct"));
        assert_eq!(
            config.servers[1].address,
            "https://resolver.example:8443/dns-query"
        );
        assert_eq!(config.servers[1].detour.as_deref(), Some("proxy"));
        assert_eq!(
            normalize_remote_dns_preference("192.0.2.53", true).unwrap(),
            "udp://192.0.2.53:53"
        );
        assert!(normalize_remote_dns_preference("192.0.2.53", false).is_err());
        assert_eq!(
            normalize_remote_dns_preference("tls://[2001:db8::53]:8853", false).unwrap(),
            "tls://[2001:db8::53]:8853"
        );
        assert!(normalize_local_dns_preference("https://resolver.example/dns-query").is_err());
        for invalid in [
            "udp://resolver.example:53",
            "udp://192.0.2.53:0",
            "https://name:password@resolver.example/dns-query",
            "https://resolver.example/dns-query?token=example",
            "tls://[invalid]",
        ] {
            assert!(
                normalize_remote_dns_preference(invalid, true).is_err(),
                "{invalid}"
            );
        }
    }
}
