//! The typed configuration model.
//!
//! Field names, defaults and doc comments are the contract. The committed JSON Schema
//! is derived from this file and nothing else, so an editor, the CLI and the LSP can
//! never describe a field differently.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The configuration version this build understands.
pub const SUPPORTED_CONFIG_VERSION: u32 = 1;

/// Reserved outbound tag that leaves through the host's own path.
pub const DIRECT_OUTBOUND: &str = "direct";

/// Reserved outbound tag that drops the flow.
pub const REJECT_OUTBOUND: &str = "reject";

/// Reserved DNS server tag that means "the operating system resolver".
pub const SYSTEM_DNS_SERVER: &str = "local";

/// Root of one ordonnanz configuration document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RootConfig {
    /// Version of this document's shape. Never written by hand unless migrating.
    #[serde(rename = "config_version", alias = "version")]
    pub config_version: u32,

    /// Logging behaviour.
    #[serde(default)]
    pub log: LogConfig,

    /// Resolver stack and split-DNS policy.
    #[serde(default)]
    pub dns: DnsConfig,

    /// Listeners owned by this process.
    #[serde(default)]
    pub inbounds: Vec<Inbound>,

    /// Named egress paths.
    #[serde(default)]
    pub outbounds: Vec<Outbound>,

    /// Routing rules, evaluated in file order.
    #[serde(default)]
    pub route: RouteConfig,

    /// Connection security policy. Omit this section to inherit the local policy.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "SecurityConfig::deserialize_present"
    )]
    #[schemars(with = "SecurityConfig")]
    pub security: Option<SecurityConfig>,

    /// Unknown fields, preserved so a newer config survives a round trip.
    #[serde(flatten)]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

impl RootConfig {
    /// Whether this profile requires a verified hybrid exchange on managed connections.
    pub fn requires_hybrid_key_exchange(&self) -> bool {
        self.security
            .is_some_and(|security| security.post_quantum_policy == PostQuantumPolicy::Require)
    }
}

/// Security policy carried by a portable profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// What to do when a managed connection lacks verified hybrid key exchange.
    pub post_quantum_policy: PostQuantumPolicy,
}

impl SecurityConfig {
    fn deserialize_present<'de, D>(deserializer: D) -> Result<Option<Self>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Self::deserialize(deserializer).map(Some)
    }
}

/// Policy for post-quantum key exchange on managed connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PostQuantumPolicy {
    /// Prefer hybrid key exchange and keep older peers usable.
    Warn,
    /// Require verified hybrid key exchange. Builds without enforcement refuse the profile.
    Require,
}

/// Logging behaviour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LogConfig {
    /// Minimum level that reaches the log.
    #[serde(default)]
    pub level: LogLevel,

    /// Whether records carry a wall-clock timestamp.
    #[serde(default = "default_true")]
    pub timestamp: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::default(),
            timestamp: true,
        }
    }
}

/// Log verbosity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Every frame and decision; for a single-flow debug session only.
    Trace,
    /// Diagnostics useful while developing a profile.
    Debug,
    /// The default operator level.
    #[default]
    Info,
    /// Only recoverable problems.
    Warn,
    /// Only failures.
    Error,
}

/// Resolver stack and split-DNS policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DnsConfig {
    /// Named resolvers this configuration may use.
    #[serde(default)]
    pub servers: Vec<DnsServer>,

    /// Per-destination resolver selection, evaluated in file order.
    #[serde(default)]
    pub rules: Vec<DnsRule>,

    /// Resolver tag used when no rule matches.
    #[serde(default, rename = "final", skip_serializing_if = "Option::is_none")]
    pub final_server: Option<String>,
}

/// One named resolver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DnsServer {
    /// Tag other sections reference.
    pub tag: String,

    /// Address of the resolver, for example `https://1.1.1.1/dns-query`.
    pub address: String,

    /// Outbound tag whose path the queries take; omitted means the routing decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detour: Option<String>,
}

/// One split-DNS rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DnsRule {
    /// Resolver tag that answers matching queries.
    pub server: String,

    /// Domains whose subtrees this rule covers, for example `.ir`.
    #[serde(default)]
    pub domain_suffix: Vec<String>,

    /// Substrings that must appear in the queried name.
    #[serde(default)]
    pub domain_keyword: Vec<String>,
}

/// A listener owned by this process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Inbound {
    /// Protocol this listener speaks.
    #[serde(rename = "type")]
    pub kind: InboundKind,

    /// Tag other sections reference.
    pub tag: String,

    /// Address to bind; omitted means all interfaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,

    /// TCP or UDP port to bind; `0` lets the kernel choose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,

    /// Identifiers resolved against the server's typed client table.
    ///
    /// Credentials never live in a configuration document; a client config carries its
    /// own secret inside the profile, and the server resolves these names in SQLite.
    #[serde(default)]
    pub users: Vec<String>,

    /// Unknown fields, preserved on read-modify-write.
    #[serde(flatten)]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Protocol a listener speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum InboundKind {
    /// SOCKS5 and HTTP on one port.
    Mixed,
    /// SOCKS5 only.
    Socks,
    /// Layer-3 tunnel device.
    Tun,
    /// VLESS, including REALITY and Vision.
    Vless,
    /// Trojan.
    Trojan,
    /// Shadowsocks 2022.
    Shadowsocks,
    /// WireGuard.
    Wireguard,
}

/// A named egress path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Outbound {
    /// Protocol this path speaks.
    #[serde(rename = "type")]
    pub kind: OutboundKind,

    /// Tag route rules reference.
    pub tag: String,

    /// Server name or address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,

    /// Server port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_port: Option<u16>,

    /// Outbound tag this path is dialed through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detour: Option<String>,

    /// VLESS/VMess user UUID (also the authentication credential).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,

    /// Password credential for Trojan, Shadowsocks 2022 and Hysteria2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,

    /// Shadowsocks cipher method, for example `2022-blake3-aes-128-gcm`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,

    /// Hysteria2 obfuscation mode, for example `salamander`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<String>,

    /// Hysteria2 obfuscation password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_password: Option<String>,

    /// VLESS flow, for example `xtls-rprx-vision`; omitted for a plain stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,

    /// How this VLESS profile carries UDP. If omitted, Vision uses XUDP and ordinary
    /// VLESS uses length-prefixed datagrams.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_encoding: Option<VlessPacketEncoding>,

    /// VLESS inner encryption. Use `none` or paste the complete provider value
    /// beginning with `mlkem768x25519plus.native.1rtt.` and including its public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<String>,

    /// TLS or REALITY parameters; omitted means no transport security.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsSettings>,

    /// Stream transport; omitted means raw TCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportSettings>,

    /// Unknown fields, preserved on read-modify-write.
    #[serde(flatten)]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// UDP mode for a VLESS profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum VlessPacketEncoding {
    /// Do not send UDP through this profile.
    Disabled,
    /// Use the ordinary VLESS UDP association.
    LengthPrefixed,
    /// Carry datagrams in a single XUDP Mux session.
    Xudp,
}

/// TLS parameters for an outbound.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TlsSettings {
    /// Server name for SNI and certificate validation. Never defaulted from the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,

    /// ClientHello fingerprint profile, for example `chrome`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,

    /// SHA-256 of the server's DER leaf certificate, encoded as 64 hex digits.
    /// Obtain the fingerprint from a trusted source before using pinned TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = "^[0-9A-Fa-f]{64}$"))]
    pub certificate_sha256: Option<String>,

    /// REALITY parameters when the connection uses REALITY instead of plain TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<RealitySettings>,
}

/// Decode the exact 64 hexadecimal digits used by a TLS certificate fingerprint.
pub fn parse_certificate_sha256(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut decoded = [0; 32];
    for (index, byte) in decoded.iter_mut().enumerate() {
        let digits = value.get(index * 2..index * 2 + 2)?;
        *byte = u8::from_str_radix(digits, 16).ok()?;
    }
    Some(decoded)
}

/// REALITY client parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RealitySettings {
    /// Server public key (`pbk`), base64url X25519.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,

    /// Short id (`sid`), hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_id: Option<String>,

    /// Spider X path (`spx`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spider_x: Option<String>,

    /// Post-quantum verification value (`pqv`); carried, never ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqv: Option<String>,
}

/// Stream transport parameters for an outbound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TransportSettings {
    /// Transport kind.
    #[serde(rename = "type")]
    pub kind: TransportKind,

    /// HTTP path, for example `/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,

    /// XHTTP mode, for example `auto`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,

    /// XHTTP padding range, for example `100-1000`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_padding_bytes: Option<String>,

    /// Host header or virtual host, when the transport uses one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// Stream transport kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    /// Raw TCP.
    Raw,
    /// XHTTP.
    Xhttp,
    /// WebSocket.
    Ws,
    /// gRPC.
    Grpc,
    /// HTTPUpgrade.
    Httpupgrade,
    /// HTTP/2 or HTTP/1.1 request transport.
    Http,
    /// QUIC.
    Quic,
}

/// Protocol an egress path speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OutboundKind {
    /// WireGuard.
    Wireguard,
    /// VLESS, including REALITY and Vision.
    Vless,
    /// VMess with AEAD.
    Vmess,
    /// Trojan.
    Trojan,
    /// Shadowsocks 2022.
    Shadowsocks,
    /// Hysteria 2.
    Hysteria2,
    /// TUIC.
    Tuic,
    /// AnyTLS.
    Anytls,
    /// SOCKS5 upstream.
    Socks,
    /// HTTP CONNECT upstream.
    Http,
}

/// Routing policy, evaluated in file order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RouteConfig {
    /// Rules, first match wins.
    #[serde(default)]
    pub rules: Vec<RouteRule>,

    /// Outbound used when no rule matches.
    #[serde(default, rename = "final", skip_serializing_if = "Option::is_none")]
    pub final_outbound: Option<String>,

    /// Balancer group used when no rule matches, in place of a single final outbound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_balancer: Option<String>,

    /// Named groups that distribute new flows across several outbounds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub balancers: Vec<crate::BalancerConfig>,

    /// Optional probes that measure whether the group members can carry traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observatory: Option<crate::ObservatoryConfig>,
}

impl RouteConfig {
    /// Whether this route uses balancer targets, group definitions or observatory settings.
    pub fn uses_balancing(&self) -> bool {
        !self.balancers.is_empty()
            || self.observatory.is_some()
            || self.final_balancer.is_some()
            || self.rules.iter().any(|rule| rule.balancer.is_some())
    }
}

/// One routing rule. An empty matcher matches everything, which is only useful last.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RouteRule {
    /// Egress chosen when this rule matches; omitted means the rule only sets metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,

    /// Balancer group selected by this rule, in place of a single outbound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balancer: Option<String>,

    /// Match only traffic from these inbound tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbound_tag: Vec<String>,

    /// Exact hostnames.
    #[serde(default)]
    pub domain: Vec<String>,

    /// Hostname suffixes, for example `.ir`.
    #[serde(default)]
    pub domain_suffix: Vec<String>,

    /// Substrings that must appear in the hostname.
    #[serde(default)]
    pub domain_keyword: Vec<String>,

    /// Hostname regular expressions.
    #[serde(default)]
    pub domain_regex: Vec<String>,

    /// Destination CIDRs.
    #[serde(default)]
    pub ip_cidr: Vec<String>,

    /// GeoIP codes, for example `ir`.
    #[serde(default)]
    pub geoip: Vec<String>,

    /// Geosite codes, for example `category-ads-all`.
    #[serde(default)]
    pub geosite: Vec<String>,

    /// Network this rule applies to; omitted means both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,

    /// Process names this rule applies to.
    #[serde(default)]
    pub process_name: Vec<String>,

    /// Sniffed application protocol, for example `tls` or `quic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

/// Transport protocol a flow uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// Stream traffic.
    Tcp,
    /// Datagram traffic.
    Udp,
}

fn default_true() -> bool {
    true
}
