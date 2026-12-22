//! Compatibility canonical model (`M-01`).
//!
//! Importers and exporters share this typed representation: source metadata, endpoints with
//! credentials/security/transport/udp/multiplexing and provenance, route and DNS policy, and
//! the loss report. It is independent of any foreign format and round-trips through JSON and
//! the generated schema; credentials never print through `Debug` because the credential enum
//! redacts itself.

use std::fmt;
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{DnsRule, Outbound, OutboundKind, RootConfig, RouteRule, TransportKind};
use crate::share_link::Loss;

/// Source format identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FormatId {
    /// sing-box JSON configuration.
    SingBox,
    /// Xray-core JSON configuration.
    Xray,
    /// WireGuard `wg-quick` INI.
    WgQuick,
    /// VLESS share link or canonical profile.
    Vless,
    /// Trojan share link.
    Trojan,
    /// SIP002 Shadowsocks URI.
    Ss,
    /// Hysteria2 URI.
    Hysteria2,
    /// Ordonnanz canonical model itself.
    Canonical,
}

/// Metadata describing one imported document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SourceMeta {
    /// Source format.
    pub format: FormatId,
    /// Upstream tool version or pinned commit, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_version: Option<String>,
    /// SHA-256 of the source bytes, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Where one value came from in a foreign document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Provenance {
    /// Source format.
    pub format: FormatId,
    /// JSON Pointer, URI component or INI key path.
    pub pointer: String,
}

/// Endpoint host: domain or literal address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum EndpointHost {
    /// Domain name.
    Domain {
        /// Hostname.
        name: String,
    },
    /// Literal IP address.
    Ip {
        /// Address.
        address: IpAddr,
    },
}

/// Endpoint address and port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EndpointAddr {
    /// Host part.
    pub host: EndpointHost,
    /// TCP/UDP port.
    pub port: u16,
}

/// Protocol credential. Debug is redacted manually below.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Credential {
    /// VLESS user UUID.
    Vless {
        /// User UUID text.
        uuid: String,
    },
    /// VMess user UUID.
    Vmess {
        /// User UUID text.
        uuid: String,
    },
    /// Password-based protocol credential (Trojan/SS2022 module).
    Password {
        /// Password or key material.
        secret: String,
    },
    /// WireGuard key pair.
    WireGuard {
        /// Base64 private key.
        private_key: String,
        /// Base64 peer public key.
        public_key: String,
        /// Optional pre-shared key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preshared_key: Option<String>,
    },
    /// SIP002 userinfo and AEAD-2022 method.
    Sip002 {
        /// Cipher method.
        method: String,
        /// Password text.
        password: String,
    },
    /// No credential (direct-style endpoint).
    None,
}

impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Vless { .. } => "vless",
            Self::Vmess { .. } => "vmess",
            Self::Password { .. } => "password",
            Self::WireGuard { .. } => "wireguard",
            Self::Sip002 { .. } => "sip002",
            Self::None => "none",
        };
        formatter
            .debug_tuple("Credential")
            .field(&format_args!("<redacted:{kind}>"))
            .finish()
    }
}

/// TLS parameters in canonical form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TlsParams {
    /// Server name for SNI and validation; never defaulted silently.
    pub server_name: String,
    /// ClientHello fingerprint profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// SHA-256 fingerprint of the DER leaf certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
}

/// REALITY parameters in canonical form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RealityParams {
    /// Server public key.
    pub public_key: String,
    /// Short id hex.
    pub short_id: String,
    /// TLS server name used as REALITY camouflage.
    pub server_name: String,
    /// Optional post-quantum verification value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqv: Option<String>,
    /// Optional spider path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spider_x: Option<String>,
}

/// Security layer of an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Security {
    /// Plaintext transport.
    None,
    /// TLS 1.3.
    Tls {
        /// TLS parameters.
        params: TlsParams,
    },
    /// REALITY over TLS.
    Reality {
        /// REALITY parameters.
        params: RealityParams,
    },
}

/// Stream transport of an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Transport {
    /// Raw TCP.
    Tcp,
    /// WebSocket.
    Ws {
        /// HTTP path.
        path: String,
        /// Optional Host header.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
    /// gRPC over HTTP/2.
    Grpc {
        /// Service name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_name: Option<String>,
    },
    /// HTTPUpgrade.
    HttpUpgrade {
        /// HTTP path.
        path: String,
        /// Optional Host header.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
    /// QUIC.
    Quic,
    /// UDP datagram transport (for example WireGuard).
    Udp,
    /// XHTTP.
    Xhttp {
        /// HTTP path.
        path: String,
        /// Mode (`auto`, `stream-one`, ...).
        mode: String,
        /// Optional Host header.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
    /// A format-specific transport this build cannot execute.
    Unsupported {
        /// Original transport name.
        name: String,
    },
}

/// UDP carrying mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum UdpMode {
    /// No UDP association.
    Disabled,
    /// Legacy packet-addr framing.
    PacketAddr,
    /// Extended UDP over multiplexing.
    Xudp,
}

/// Multiplexing capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Multiplex {
    /// No multiplexing.
    None,
    /// Mux.Cool streams.
    MuxCool,
    /// XUDP streams.
    Xudp,
}

/// One canonical endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Endpoint {
    /// Stable tag route rules reference.
    pub tag: String,
    /// Server address and port.
    pub addr: EndpointAddr,
    /// Credential (redacted in Debug).
    pub credential: Credential,
    /// Security layer.
    pub security: Security,
    /// Stream transport.
    pub transport: Transport,
    /// UDP mode.
    pub udp: UdpMode,
    /// Multiplexing mode.
    pub multiplex: Multiplex,
    /// Where this endpoint came from.
    pub provenance: Provenance,
}

/// Canonical route policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RoutePolicy {
    /// Rules in evaluation order.
    #[serde(default)]
    pub rules: Vec<RouteRule>,
    /// Final outbound tag.
    #[serde(default, rename = "final", skip_serializing_if = "Option::is_none")]
    pub final_outbound: Option<String>,
    /// Final balancer group, when selected in place of an outbound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_balancer: Option<String>,
    /// Named outbound groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub balancers: Vec<crate::BalancerConfig>,
    /// Probe settings for measuring outbound health.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observatory: Option<crate::ObservatoryConfig>,
}

/// Canonical DNS policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DnsPolicy {
    /// Named resolvers.
    #[serde(default)]
    pub servers: Vec<CanonicalDnsServer>,
    /// Split rules.
    #[serde(default)]
    pub rules: Vec<DnsRule>,
    /// Final resolver tag.
    #[serde(default, rename = "final", skip_serializing_if = "Option::is_none")]
    pub final_server: Option<String>,
}

/// Canonical DNS server entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CanonicalDnsServer {
    /// Resolver tag.
    pub tag: String,
    /// Address URI or `local`.
    pub address: String,
    /// Optional outbound detour tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detour: Option<String>,
}

/// The format-independent canonical configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CanonicalConfig {
    /// Source document metadata.
    pub meta: SourceMeta,
    /// Endpoints.
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
    /// Route policy.
    #[serde(default)]
    pub route: RoutePolicy,
    /// DNS policy.
    #[serde(default)]
    pub dns: DnsPolicy,
    /// Import loss report.
    #[serde(default)]
    pub losses: Vec<Loss>,
}

impl CanonicalConfig {
    /// Validate uniqueness of endpoint tags and non-empty tags.
    ///
    /// # Errors
    ///
    /// Returns a message for an empty or duplicate tag.
    pub fn validate(&self) -> Result<(), String> {
        let mut tags = std::collections::BTreeSet::new();
        for endpoint in &self.endpoints {
            if endpoint.tag.trim().is_empty() {
                return Err("endpoint tag must not be empty".to_string());
            }
            if !tags.insert(endpoint.tag.as_str()) {
                return Err(format!("duplicate endpoint tag `{}`", endpoint.tag));
            }
        }
        Ok(())
    }

    /// Convert a native `RootConfig` into the canonical model for export.
    pub fn from_root_config(config: &RootConfig, format: FormatId) -> Self {
        let endpoints = config
            .outbounds
            .iter()
            .map(|outbound| endpoint_from_outbound(outbound, format))
            .collect();
        let dns = DnsPolicy {
            servers: config
                .dns
                .servers
                .iter()
                .map(|server| CanonicalDnsServer {
                    tag: server.tag.clone(),
                    address: server.address.clone(),
                    detour: server.detour.clone(),
                })
                .collect(),
            rules: config.dns.rules.clone(),
            final_server: config.dns.final_server.clone(),
        };
        Self {
            meta: SourceMeta {
                format,
                upstream_version: None,
                sha256: None,
            },
            endpoints,
            route: RoutePolicy {
                rules: config.route.rules.clone(),
                final_outbound: config.route.final_outbound.clone(),
                final_balancer: config.route.final_balancer.clone(),
                balancers: config.route.balancers.clone(),
                observatory: config.route.observatory.clone(),
            },
            dns,
            losses: Vec::new(),
        }
    }
}

fn endpoint_from_outbound(outbound: &Outbound, format: FormatId) -> Endpoint {
    let host = outbound
        .server
        .as_deref()
        .and_then(|server| server.parse::<IpAddr>().ok())
        .map_or_else(
            || EndpointHost::Domain {
                name: outbound.server.clone().unwrap_or_default(),
            },
            |address| EndpointHost::Ip { address },
        );
    let credential = match outbound.kind {
        OutboundKind::Vless => Credential::Vless {
            uuid: outbound.uuid.clone().unwrap_or_default(),
        },
        OutboundKind::Vmess => Credential::Vmess {
            uuid: outbound.uuid.clone().unwrap_or_default(),
        },
        OutboundKind::Trojan | OutboundKind::Shadowsocks => Credential::Password {
            secret: outbound.uuid.clone().unwrap_or_default(),
        },
        _ => Credential::None,
    };
    let security = match &outbound.tls {
        None => Security::None,
        Some(tls) if tls.reality.is_some() => {
            let reality = tls.reality.clone().unwrap_or_default();
            Security::Reality {
                params: RealityParams {
                    public_key: reality.public_key.unwrap_or_default(),
                    short_id: reality.short_id.unwrap_or_default(),
                    server_name: tls.server_name.clone().unwrap_or_default(),
                    pqv: reality.pqv,
                    spider_x: reality.spider_x,
                },
            }
        }
        Some(tls) => Security::Tls {
            params: TlsParams {
                server_name: tls.server_name.clone().unwrap_or_default(),
                fingerprint: tls.fingerprint.clone(),
                certificate_sha256: tls.certificate_sha256.clone(),
            },
        },
    };
    let transport = match outbound.transport.as_ref().map(|transport| transport.kind) {
        None | Some(TransportKind::Raw) => Transport::Tcp,
        Some(TransportKind::Httpupgrade) => Transport::HttpUpgrade {
            path: outbound
                .transport
                .as_ref()
                .and_then(|transport| transport.path.clone())
                .unwrap_or_else(|| "/".to_string()),
            host: outbound
                .transport
                .as_ref()
                .and_then(|transport| transport.host.clone()),
        },
        Some(TransportKind::Xhttp) => {
            let transport = outbound.transport.as_ref();
            Transport::Xhttp {
                path: transport
                    .and_then(|transport| transport.path.clone())
                    .unwrap_or_else(|| "/".to_string()),
                mode: transport
                    .and_then(|transport| transport.mode.clone())
                    .unwrap_or_else(|| "auto".to_string()),
                host: transport.and_then(|transport| transport.host.clone()),
            }
        }
        Some(TransportKind::Ws) => Transport::Ws {
            path: outbound
                .transport
                .as_ref()
                .and_then(|transport| transport.path.clone())
                .unwrap_or_else(|| "/".to_string()),
            host: outbound
                .transport
                .as_ref()
                .and_then(|transport| transport.host.clone()),
        },
        Some(TransportKind::Grpc) => Transport::Grpc {
            service_name: outbound
                .transport
                .as_ref()
                .and_then(|transport| transport.path.clone()),
        },
        Some(TransportKind::Quic) => Transport::Quic,
        Some(other) => Transport::Unsupported {
            name: format!("{other:?}"),
        },
    };
    Endpoint {
        tag: outbound.tag.clone(),
        addr: EndpointAddr {
            host,
            port: outbound.server_port.unwrap_or(0),
        },
        credential,
        security,
        transport,
        udp: UdpMode::Disabled,
        multiplex: Multiplex::None,
        provenance: Provenance {
            format,
            pointer: format!("/outbounds/{}", outbound.tag),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/compat/canonical.json");

    #[test]
    fn canonical_fixture_round_trips_and_debug_redacts_credentials() {
        let config: CanonicalConfig = serde_json::from_str(FIXTURE).expect("fixture parses");
        config.validate().expect("valid tags");
        let rendered = serde_json::to_value(&config).expect("serializes");
        let original: serde_json::Value = serde_json::from_str(FIXTURE).expect("json");
        assert_eq!(rendered, original);
        let debug = format!("{config:?}");
        for secret in ["11111111-1111-1111-1111-111111111111", "super-secret"] {
            assert!(!debug.contains(secret), "debug leaked {secret}: {debug}");
        }
        let schema = schemars::schema_for!(CanonicalConfig);
        let text = serde_json::to_string(&schema).expect("schema json");
        for key in [
            "meta",
            "endpoints",
            "credential",
            "transport",
            "multiplex",
            "losses",
        ] {
            assert!(text.contains(key), "schema mentions {key}");
        }
    }

    #[test]
    fn conversion_from_root_config_produces_a_valid_canonical_model() {
        let config = crate::import_share_link(
            "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443?security=reality&sni=dl.google.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&type=xhttp&path=%2F&mode=auto#goal",
        )
        .expect("import");
        let canonical = CanonicalConfig::from_root_config(&config.config, FormatId::Canonical);
        canonical.validate().expect("valid");
        assert_eq!(canonical.endpoints.len(), 1);
        assert_eq!(canonical.endpoints[0].tag, "goal");
        assert!(matches!(
            canonical.endpoints[0].security,
            Security::Reality { .. }
        ));
        assert!(matches!(
            canonical.endpoints[0].transport,
            Transport::Xhttp { .. }
        ));
        assert!(!format!("{:?}", canonical).contains("11111111"));
    }
}
