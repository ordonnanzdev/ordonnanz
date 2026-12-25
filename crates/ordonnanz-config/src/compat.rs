//! Compatibility importers (`M-02`, `M-03`, `M-04`).
//!
//! Each importer parses a foreign configuration as data only into the shared
//! [`CanonicalConfig`], carrying a structured loss report with JSON/INI pointers. Nothing here
//! executes foreign commands, shell hooks or plugins; unsupported fields and wg-quick
//! `PostUp`/`PreUp`/`PostDown`/`PreDown` snippets are stored only as `Ignored`/`Lossy` entries.

use std::net::IpAddr;

use serde_json::Value;

use crate::canonical::{
    CanonicalConfig, CanonicalDnsServer, Credential, DnsPolicy, Endpoint, EndpointAddr,
    EndpointHost, FormatId, Multiplex, Provenance, RealityParams, RoutePolicy, Security,
    SourceMeta, TlsParams, Transport, UdpMode,
};
use crate::share_link::{Loss, LossSeverity};

mod balancing;

/// Why a compatibility document could not be imported.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CompatError {
    /// The document is not valid JSON or INI.
    #[error("invalid {format} document: {reason}")]
    Malformed {
        /// Format name.
        format: &'static str,
        /// What is wrong.
        reason: String,
    },
    /// No supported endpoint was found.
    #[error("{0} contains no supported endpoint")]
    Empty(&'static str),
}

fn malformed(format: &'static str, reason: impl Into<String>) -> CompatError {
    CompatError::Malformed {
        format,
        reason: reason.into(),
    }
}

fn host_from_text(text: &str) -> EndpointHost {
    text.parse::<IpAddr>().map_or_else(
        |_| EndpointHost::Domain {
            name: text.to_string(),
        },
        |address| EndpointHost::Ip { address },
    )
}

fn parse_json(format: &'static str, bytes: &[u8]) -> Result<Value, CompatError> {
    serde_json::from_slice(bytes).map_err(|error| malformed(format, error.to_string()))
}

fn loss(severity: LossSeverity, pointer: impl Into<String>, reason: impl Into<String>) -> Loss {
    Loss {
        severity,
        pointer: pointer.into(),
        reason: reason.into(),
    }
}

#[allow(clippy::too_many_arguments)]
fn endpoint(
    tag: String,
    server: &str,
    port: u16,
    credential: Credential,
    security: Security,
    transport: Transport,
    udp: UdpMode,
    multiplex: Multiplex,
    format: FormatId,
    pointer: String,
) -> Endpoint {
    Endpoint {
        tag,
        addr: EndpointAddr {
            host: host_from_text(server),
            port,
        },
        credential,
        security,
        transport,
        udp,
        multiplex,
        provenance: Provenance { format, pointer },
    }
}

fn transport_from_name(
    name: &str,
    path: Option<String>,
    host: Option<String>,
    service: Option<String>,
) -> Transport {
    match name {
        "tcp" | "raw" | "" => Transport::Tcp,
        "ws" | "websocket" => Transport::Ws {
            path: path.unwrap_or_else(|| "/".to_string()),
            host,
        },
        "grpc" => Transport::Grpc {
            service_name: service,
        },
        "httpupgrade" => Transport::HttpUpgrade {
            path: path.unwrap_or_else(|| "/".to_string()),
            host,
        },
        "xhttp" => Transport::Xhttp {
            path: path.unwrap_or_else(|| "/".to_string()),
            mode: "auto".to_string(),
            host,
        },
        "quic" => Transport::Quic,
        "http" | "h2" => Transport::Tcp,
        other => Transport::Unsupported {
            name: other.to_string(),
        },
    }
}

fn singbox_security(value: &Value, losses: &mut Vec<Loss>, pointer: &str) -> Security {
    let Some(tls) = value.get("tls") else {
        return Security::None;
    };
    if tls.get("enabled").and_then(Value::as_bool) == Some(false) {
        return Security::None;
    }
    if tls.get("insecure").and_then(Value::as_bool) == Some(true) {
        losses.push(loss(
            LossSeverity::Lossy,
            format!("{pointer}.tls.insecure"),
            "insecure certificate validation flag is not applied",
        ));
    }
    if let Some(reality) = tls.get("reality")
        && reality.get("enabled").and_then(Value::as_bool) != Some(false)
    {
        return Security::Reality {
            params: RealityParams {
                public_key: reality
                    .get("public_key")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                short_id: reality
                    .get("short_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                server_name: reality
                    .get("server_name")
                    .or_else(|| tls.get("server_name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                pqv: None,
                spider_x: None,
            },
        };
    }
    Security::Tls {
        params: TlsParams {
            server_name: tls
                .get("server_name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            fingerprint: tls
                .get("utls")
                .and_then(|utls| utls.get("fingerprint"))
                .and_then(Value::as_str)
                .map(str::to_string),
            certificate_sha256: None,
        },
    }
}

fn singbox_transport(value: &Value) -> Transport {
    let Some(transport) = value.get("transport") else {
        return Transport::Tcp;
    };
    let kind = transport
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("tcp");
    let path = transport
        .get("path")
        .and_then(Value::as_str)
        .map(str::to_string);
    let host = transport
        .get("headers")
        .and_then(|headers| headers.get("Host"))
        .or_else(|| transport.get("host"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let service = transport
        .get("service_name")
        .and_then(Value::as_str)
        .map(str::to_string);
    transport_from_name(kind, path, host, service)
}

/// Import a sing-box JSON subset into the canonical model.
///
/// # Errors
///
/// Returns [`CompatError`] for malformed JSON or a document without supported endpoints.
pub fn import_singbox(bytes: &[u8]) -> Result<CanonicalConfig, CompatError> {
    let value = parse_json("sing-box", bytes)?;
    let outbounds = value
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("sing-box", "missing outbounds array"))?;
    let mut losses = Vec::new();
    let mut endpoints = Vec::new();
    for (index, outbound) in outbounds.iter().enumerate() {
        let pointer = format!("$.outbounds[{index}]");
        let kind = outbound
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let tag = outbound
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("proxy")
            .to_string();
        if matches!(kind, "direct" | "block" | "dns") {
            continue;
        }
        if !matches!(kind, "vless" | "trojan" | "shadowsocks") {
            losses.push(loss(
                LossSeverity::Rejected,
                format!("{pointer}.type"),
                format!("outbound type `{kind}` is not imported"),
            ));
            continue;
        }
        let server = outbound
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let port = outbound
            .get("server_port")
            .and_then(Value::as_u64)
            .and_then(|port| u16::try_from(port).ok())
            .unwrap_or(0);
        if server.is_empty() || port == 0 {
            return Err(malformed(
                "sing-box",
                format!("outbound {index} lacks server/server_port"),
            ));
        }
        let credential = match kind {
            "vless" => Credential::Vless {
                uuid: outbound
                    .get("uuid")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            },
            "trojan" => Credential::Password {
                secret: outbound
                    .get("password")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            },
            _ => Credential::Sip002 {
                method: outbound
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                password: outbound
                    .get("password")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            },
        };
        let security = singbox_security(outbound, &mut losses, &pointer);
        let transport = singbox_transport(outbound);
        endpoints.push(endpoint(
            tag,
            &server,
            port,
            credential,
            security,
            transport,
            UdpMode::Disabled,
            Multiplex::None,
            FormatId::SingBox,
            pointer,
        ));
    }
    if endpoints.is_empty() {
        return Err(CompatError::Empty("sing-box"));
    }
    let mut dns = DnsPolicy::default();
    if let Some(servers) = value
        .get("dns")
        .and_then(|dns| dns.get("servers"))
        .and_then(Value::as_array)
    {
        for (index, server) in servers.iter().enumerate() {
            let Some(tag) = server.get("tag").and_then(Value::as_str) else {
                losses.push(loss(
                    LossSeverity::Ignored,
                    format!("$.dns.servers[{index}]"),
                    "DNS server without tag is skipped",
                ));
                continue;
            };
            let address = server
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            dns.servers.push(CanonicalDnsServer {
                tag: tag.to_string(),
                address,
                detour: server
                    .get("detour")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            });
        }
    }
    let final_outbound = value
        .get("route")
        .and_then(|route| route.get("final"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| endpoints.first().map(|endpoint| endpoint.tag.clone()));
    if let Some(route) = value.get("route").and_then(Value::as_object) {
        if route
            .get("rules")
            .and_then(Value::as_array)
            .is_some_and(|rules| !rules.is_empty())
        {
            losses.push(loss(
                LossSeverity::Rejected,
                "$.route.rules",
                "route rules are not imported; only route.final is preserved",
            ));
        }
        for key in route.keys() {
            if !matches!(key.as_str(), "final" | "rules") {
                losses.push(loss(
                    LossSeverity::Ignored,
                    format!("$.route.{key}"),
                    "route option is not imported",
                ));
            }
        }
    }
    Ok(CanonicalConfig {
        meta: SourceMeta {
            format: FormatId::SingBox,
            upstream_version: None,
            sha256: None,
        },
        endpoints,
        route: RoutePolicy {
            final_outbound,
            ..RoutePolicy::default()
        },
        dns,
        losses,
    })
}

/// Import an Xray-core JSON subset into the canonical model.
///
/// # Errors
///
/// Returns [`CompatError`] for malformed JSON or a document without supported endpoints.
pub fn import_xray(bytes: &[u8]) -> Result<CanonicalConfig, CompatError> {
    let value = parse_json("xray", bytes)?;
    if let Some(version) = value.get("__version") {
        let _ = version;
    }
    let outbounds = value
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("xray", "missing outbounds array"))?;
    let mut losses = Vec::new();
    let mut endpoints = Vec::new();
    for (index, outbound) in outbounds.iter().enumerate() {
        let pointer = format!("$.outbounds[{index}]");
        let tag = outbound
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("proxy")
            .to_string();
        let protocol = outbound
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !matches!(protocol, "vless" | "vmess" | "trojan" | "shadowsocks") {
            losses.push(loss(
                LossSeverity::Rejected,
                format!("{pointer}.protocol"),
                format!("protocol `{protocol}` is not imported"),
            ));
            continue;
        }
        let settings = outbound.get("settings").cloned().unwrap_or(Value::Null);
        let (server, port, credential) = match protocol {
            "vless" | "vmess" => {
                let Some(vnext) = settings
                    .get("vnext")
                    .and_then(Value::as_array)
                    .and_then(|items| items.first())
                else {
                    return Err(malformed("xray", format!("outbound {index} lacks vnext")));
                };
                let server = vnext
                    .get("address")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let port = vnext
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|port| u16::try_from(port).ok())
                    .unwrap_or(0);
                let user = vnext
                    .get("users")
                    .and_then(Value::as_array)
                    .and_then(|items| items.first())
                    .cloned()
                    .unwrap_or(Value::Null);
                let uuid = user
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let credential = if protocol == "vless" {
                    Credential::Vless { uuid }
                } else {
                    Credential::Vmess { uuid }
                };
                (server, port, credential)
            }
            _ => {
                let Some(server_obj) = settings
                    .get("servers")
                    .and_then(Value::as_array)
                    .and_then(|items| items.first())
                else {
                    return Err(malformed("xray", format!("outbound {index} lacks servers")));
                };
                let server = server_obj
                    .get("address")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let port = server_obj
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|port| u16::try_from(port).ok())
                    .unwrap_or(0);
                let credential = if protocol == "trojan" {
                    Credential::Password {
                        secret: server_obj
                            .get("password")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    }
                } else {
                    Credential::Sip002 {
                        method: server_obj
                            .get("method")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        password: server_obj
                            .get("password")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    }
                };
                (server, port, credential)
            }
        };
        if server.is_empty() || port == 0 {
            return Err(malformed(
                "xray",
                format!("outbound {index} lacks address/port"),
            ));
        }
        let stream = outbound
            .get("streamSettings")
            .cloned()
            .unwrap_or(Value::Null);
        let security_name = stream
            .get("security")
            .and_then(Value::as_str)
            .unwrap_or("none");
        let security = match security_name {
            "reality" => {
                let reality = stream
                    .get("realitySettings")
                    .cloned()
                    .unwrap_or(Value::Null);
                Security::Reality {
                    params: RealityParams {
                        public_key: reality
                            .get("publicKey")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        short_id: reality
                            .get("shortId")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        server_name: reality
                            .get("serverName")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        pqv: None,
                        spider_x: reality
                            .get("spiderX")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    },
                }
            }
            "tls" => {
                let tls = stream.get("tlsSettings").cloned().unwrap_or(Value::Null);
                if tls.get("allowInsecure").and_then(Value::as_bool) == Some(true) {
                    losses.push(loss(
                        LossSeverity::Lossy,
                        format!("{pointer}.streamSettings.tlsSettings.allowInsecure"),
                        "insecure certificate validation flag is not applied",
                    ));
                }
                Security::Tls {
                    params: TlsParams {
                        server_name: tls
                            .get("serverName")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        fingerprint: tls
                            .get("fingerprint")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        certificate_sha256: None,
                    },
                }
            }
            _ => Security::None,
        };
        let network = stream
            .get("network")
            .and_then(Value::as_str)
            .unwrap_or("tcp");
        let transport = match network {
            "ws" => {
                let ws = stream.get("wsSettings").cloned().unwrap_or(Value::Null);
                Transport::Ws {
                    path: ws
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("/")
                        .to_string(),
                    host: ws
                        .get("headers")
                        .and_then(|headers| headers.get("Host"))
                        .and_then(Value::as_str)
                        .map(str::to_string),
                }
            }
            "grpc" => Transport::Grpc {
                service_name: stream
                    .get("grpcSettings")
                    .and_then(|grpc| grpc.get("serviceName"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
            },
            "httpupgrade" => {
                let upgrade = stream
                    .get("httpupgradeSettings")
                    .cloned()
                    .unwrap_or(Value::Null);
                Transport::HttpUpgrade {
                    path: upgrade
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("/")
                        .to_string(),
                    host: upgrade
                        .get("host")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                }
            }
            "xhttp" => {
                let xhttp = stream.get("xhttpSettings").cloned().unwrap_or(Value::Null);
                Transport::Xhttp {
                    path: xhttp
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("/")
                        .to_string(),
                    mode: xhttp
                        .get("mode")
                        .and_then(Value::as_str)
                        .unwrap_or("auto")
                        .to_string(),
                    host: xhttp
                        .get("host")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                }
            }
            "tcp" | "raw" => Transport::Tcp,
            other => Transport::Unsupported {
                name: other.to_string(),
            },
        };
        endpoints.push(endpoint(
            tag,
            &server,
            port,
            credential,
            security,
            transport,
            UdpMode::Disabled,
            Multiplex::None,
            FormatId::Xray,
            pointer,
        ));
    }
    if endpoints.is_empty() {
        return Err(CompatError::Empty("xray"));
    }
    let route = balancing::import_policy(&value, outbounds, &endpoints)?;
    Ok(CanonicalConfig {
        meta: SourceMeta {
            format: FormatId::Xray,
            upstream_version: None,
            sha256: None,
        },
        endpoints,
        route,
        dns: DnsPolicy::default(),
        losses,
    })
}

/// Import a `wg-quick` INI profile as data only; all hooks are inert losses.
///
/// # Errors
///
/// Returns [`CompatError`] for malformed INI or missing Interface/Peer fields.
pub fn import_wg_quick(bytes: &[u8]) -> Result<CanonicalConfig, CompatError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| malformed("wg-quick", "file is not UTF-8"))?;
    let mut section = String::new();
    let mut interface = std::collections::BTreeMap::new();
    let mut peer = std::collections::BTreeMap::new();
    let mut losses = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(['[', ']']).trim().to_ascii_lowercase();
            if !matches!(section.as_str(), "interface" | "peer") {
                losses.push(loss(
                    LossSeverity::Ignored,
                    format!("line {}", index + 1),
                    format!("section `{section}` is not imported"),
                ));
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(malformed(
                "wg-quick",
                format!("line {} is not key = value", index + 1),
            ));
        };
        let key = key.trim();
        let value = value.trim();
        let lower = key.to_ascii_lowercase();
        if matches!(lower.as_str(), "preup" | "postup" | "predown" | "postdown") {
            let label = if section == "interface" {
                "Interface"
            } else {
                "Peer"
            };
            losses.push(loss(
                LossSeverity::Ignored,
                format!("[{label}] {key}"),
                "shell hooks are stored inert and never executed",
            ));
            continue;
        }
        match section.as_str() {
            "interface" => {
                if !matches!(
                    lower.as_str(),
                    "privatekey" | "address" | "dns" | "listenport" | "mtu"
                ) {
                    losses.push(loss(
                        LossSeverity::Ignored,
                        format!("[Interface] {key}"),
                        "unknown Interface key is not applied",
                    ));
                    continue;
                }
                interface.insert(lower, value.to_string());
            }
            "peer" => {
                if !matches!(
                    lower.as_str(),
                    "publickey"
                        | "presharedkey"
                        | "endpoint"
                        | "allowedips"
                        | "persistentkeepalive"
                ) {
                    losses.push(loss(
                        LossSeverity::Ignored,
                        format!("[Peer] {key}"),
                        "unknown Peer key is not applied",
                    ));
                    continue;
                }
                peer.insert(lower, value.to_string());
            }
            _ => {}
        }
    }
    let private_key = interface
        .get("privatekey")
        .cloned()
        .ok_or_else(|| malformed("wg-quick", "missing Interface PrivateKey"))?;
    let public_key = peer
        .get("publickey")
        .cloned()
        .ok_or_else(|| malformed("wg-quick", "missing Peer PublicKey"))?;
    let endpoint_text = peer
        .get("endpoint")
        .ok_or_else(|| malformed("wg-quick", "missing Peer Endpoint"))?;
    let (server, port) = endpoint_text
        .rsplit_once(':')
        .ok_or_else(|| malformed("wg-quick", "Peer Endpoint must be host:port"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| malformed("wg-quick", "Peer Endpoint port is invalid"))?;
    let endpoint = endpoint(
        "wireguard".to_string(),
        server,
        port,
        Credential::WireGuard {
            private_key,
            public_key,
            preshared_key: peer.get("presharedkey").cloned(),
        },
        Security::None,
        Transport::Udp,
        UdpMode::PacketAddr,
        Multiplex::None,
        FormatId::WgQuick,
        "$.interface/peer".to_string(),
    );
    Ok(CanonicalConfig {
        meta: SourceMeta {
            format: FormatId::WgQuick,
            upstream_version: None,
            sha256: None,
        },
        endpoints: vec![endpoint],
        route: RoutePolicy {
            final_outbound: Some("wireguard".to_string()),
            ..RoutePolicy::default()
        },
        dns: DnsPolicy::default(),
        losses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singbox_fixture_imports_supported_subset_with_losses() {
        let raw = include_str!("../../../tests/fixtures/compat/singbox.json");
        let config = import_singbox(raw.as_bytes()).expect("imports");
        config.validate().expect("valid");
        assert_eq!(config.meta.format, FormatId::SingBox);
        assert_eq!(config.endpoints.len(), 1);
        let endpoint = &config.endpoints[0];
        assert_eq!(endpoint.tag, "proxy");
        assert!(matches!(endpoint.credential, Credential::Vless { .. }));
        assert!(matches!(endpoint.security, Security::Reality { .. }));
        assert!(matches!(endpoint.transport, Transport::Xhttp { .. }));
        assert_eq!(config.route.final_outbound.as_deref(), Some("proxy"));
        assert_eq!(config.dns.servers[0].tag, "remote");
        assert!(
            config
                .losses
                .iter()
                .any(|loss| loss.pointer == "$.outbounds[1].type"
                    && loss.severity == LossSeverity::Rejected)
        );
        assert!(
            config
                .losses
                .iter()
                .any(|loss| loss.pointer == "$.outbounds[0].tls.insecure"
                    && loss.severity == LossSeverity::Lossy)
        );
    }

    #[test]
    fn singbox_route_rules_are_reported_instead_of_silently_dropped() {
        let mut value: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/compat/singbox.json"))
                .expect("fixture JSON");
        value["route"]["rules"] = serde_json::json!([
            {"domain_suffix": ["example.test"], "outbound": "proxy"}
        ]);
        value["route"]["rule_set"] = serde_json::json!([]);
        let config = import_singbox(&serde_json::to_vec(&value).unwrap()).expect("imports");
        assert!(config.route.rules.is_empty());
        assert!(config.losses.iter().any(|loss| {
            loss.pointer == "$.route.rules" && loss.severity == LossSeverity::Rejected
        }));
        assert!(config.losses.iter().any(|loss| {
            loss.pointer == "$.route.rule_set" && loss.severity == LossSeverity::Ignored
        }));
    }

    #[test]
    fn xray_fixture_imports_vless_reality_xhttp() {
        let raw = include_str!("../../../tests/fixtures/compat/xray.json");
        let config = import_xray(raw.as_bytes()).expect("imports");
        config.validate().expect("valid");
        assert_eq!(config.meta.format, FormatId::Xray);
        assert_eq!(
            config.endpoints.len(),
            1,
            "only the supported proxy is an endpoint"
        );
        let endpoint = &config.endpoints[0];
        assert_eq!(endpoint.tag, "proxy");
        assert!(matches!(endpoint.security, Security::Reality { .. }));
        match &endpoint.transport {
            Transport::Xhttp { path, mode, .. } => {
                assert_eq!(path, "/");
                assert_eq!(mode, "auto");
            }
            other => panic!("unexpected transport {other:?}"),
        }
        assert_eq!(config.route.final_outbound.as_deref(), Some("proxy"));
        assert!(
            config
                .losses
                .iter()
                .any(|loss| loss.pointer == "$.outbounds[1].protocol"
                    && loss.severity == LossSeverity::Rejected)
        );
    }

    #[test]
    fn wg_quick_fixture_keeps_hooks_inert_and_never_contains_them_in_transport() {
        let raw = include_str!("../../../tests/fixtures/compat/wg-quick.conf");
        let config = import_wg_quick(raw.as_bytes()).expect("imports");
        config.validate().expect("valid");
        assert_eq!(config.meta.format, FormatId::WgQuick);
        assert_eq!(config.endpoints.len(), 1);
        let endpoint = &config.endpoints[0];
        assert!(matches!(endpoint.credential, Credential::WireGuard { .. }));
        assert!(matches!(endpoint.transport, Transport::Udp));
        assert_eq!(endpoint.addr.port, 51820);
        let hooks: Vec<&Loss> = config
            .losses
            .iter()
            .filter(|loss| loss.reason.contains("hooks"))
            .collect();
        assert_eq!(hooks.len(), 2);
        assert!(
            hooks
                .iter()
                .all(|loss| loss.severity == LossSeverity::Ignored)
        );
        assert!(
            hooks
                .iter()
                .any(|loss| loss.pointer == "[Interface] PostUp")
        );
        assert!(hooks.iter().any(|loss| loss.pointer == "[Peer] PreDown"));
        assert!(
            config
                .losses
                .iter()
                .any(|loss| loss.pointer == "[Interface] Table")
        );
    }
}
