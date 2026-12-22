//! Share-link import and export into the canonical configuration model.
//!
//! Import accepts `vless://`, `trojan://`, `ss://`, `vmess://` and
//! `hysteria2://`/`hy2://`, `anytls://` and `tuic://` links, plus SOCKS5 and HTTP proxy endpoints.
//! Parsing percent-decodes once per URI component, validates the scheme-specific fields, and
//! sends parameters that do not map verbatim to the loss report with a pointer and a reason.
//! Parameters that would weaken security (certificate validation flags) are reported as
//! `lossy` and never applied; unknown parameters are reported as `ignored`.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{
    DnsConfig, LogConfig, Outbound, OutboundKind, RealitySettings, RootConfig, RouteConfig,
    SUPPORTED_CONFIG_VERSION, TlsSettings, TransportKind, TransportSettings, VlessPacketEncoding,
};

/// How much a source parameter was changed or dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum LossSeverity {
    /// Semantics preserved, presentation not.
    Lossy,
    /// Behaviour may differ at the edges.
    Approximated,
    /// Inert by policy and not applied.
    Ignored,
    /// Import of the endpoint aborted.
    Rejected,
}

/// One loss report entry with a URI-pointer-like path and reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Loss {
    /// How much was lost.
    pub severity: LossSeverity,
    /// Where in the source the parameter lived, for example `?flow`.
    pub pointer: String,
    /// Human-readable reason.
    pub reason: String,
}

/// The result of importing a share link.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportOutcome {
    /// Canonical configuration with one outbound and the route final pointing at it.
    pub config: RootConfig,
    /// Tag of the imported outbound.
    pub tag: String,
    /// Parameters that were not applied verbatim.
    pub losses: Vec<Loss>,
}

/// Why a share link could not be imported or exported.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    /// The URI scheme is not supported by this importer.
    #[error("unsupported share-link scheme `{0}`")]
    UnsupportedScheme(String),
    /// The link is structurally malformed.
    #[error("malformed link: {0}")]
    Malformed(&'static str),
    /// A base64 payload is not valid base64.
    #[error("invalid base64 payload")]
    InvalidBase64,
    /// A percent escape is invalid or not UTF-8.
    #[error("invalid percent encoding in the link")]
    InvalidEncoding,
    /// The user-info is not a UUID.
    #[error("invalid VLESS UUID `{0}`")]
    InvalidUuid(String),
    /// The port is missing or not 1..65535.
    #[error("invalid server port `{0}`")]
    InvalidPort(String),
    /// The link uses a transport this model cannot represent.
    #[error("unsupported transport `{0}`")]
    UnsupportedTransport(String),
    /// The link uses a security mode this build refuses.
    #[error("unsupported security `{0}`")]
    UnsupportedSecurity(String),
    /// The link uses an unknown flow value.
    #[error("unsupported flow `{0}`")]
    UnsupportedFlow(String),
    /// The link requests an unsupported VLESS UDP encoding.
    #[error("unsupported VLESS packet encoding; use xudp, none, or disabled")]
    UnsupportedPacketEncoding,
    /// The link requests an unsupported or malformed VLESS Encryption value.
    #[error(
        "set VLESS encryption to none, or supply a native 1-RTT value with one public key and leave Flow unset"
    )]
    UnsupportedEncryption,
    /// A required parameter for the chosen security is missing.
    #[error("missing required parameter `{0}`")]
    MissingParameter(&'static str),
    /// The same parameter appears twice with different values.
    #[error("conflicting values for parameter `{0}`")]
    ConflictingParameter(String),
    /// `extra` is not a JSON object with string values.
    #[error("invalid `extra` parameter: {0}")]
    InvalidExtra(String),
    /// A query parameter is neither known nor representable.
    #[error("unrecognised link component")]
    Unrecognised,
    /// Export named an outbound that does not exist.
    #[error("outbound `{0}` does not exist")]
    UnknownOutbound(String),
    /// Export targeted an outbound that is not VLESS.
    #[error("outbound `{0}` is not a VLESS outbound")]
    NotVless(String),
    /// Export needs a field the outbound does not carry.
    #[error("outbound `{tag}` is missing `{field}`")]
    MissingField {
        /// Outbound tag.
        tag: String,
        /// Missing field name.
        field: &'static str,
    },
}

/// Import a supported share link (`vless://`, `trojan://`, `ss://`, `vmess://`,
/// `hysteria2://`, `hy2://`, `anytls://` or `tuic://`) into a canonical configuration.
///
/// # Errors
///
/// Returns [`ImportError`] for a malformed link, invalid credential, or a rejected parameter.
pub fn import_share_link(input: &str) -> Result<ImportOutcome, ImportError> {
    let text = input.trim();
    if text.starts_with("vless://") {
        return import_vless_link(text);
    }
    if let Some(authority) = text.strip_prefix("trojan://") {
        return import_password_tls_link(authority, OutboundKind::Trojan, "trojan");
    }
    if let Some(authority) = text.strip_prefix("anytls://") {
        return import_password_tls_link(authority, OutboundKind::Anytls, "anytls");
    }
    if let Some(authority) = text.strip_prefix("tuic://") {
        return import_password_tls_link(authority, OutboundKind::Tuic, "tuic");
    }
    if text.starts_with("ss://") {
        return import_ss_link(text);
    }
    if text.starts_with("vmess://") {
        return import_vmess_link(text);
    }
    if text.starts_with("hysteria2://") || text.starts_with("hy2://") {
        return import_hysteria2_link(text);
    }
    for (scheme, kind, port) in [
        ("socks5", OutboundKind::Socks, 1080),
        ("socks", OutboundKind::Socks, 1080),
        ("http", OutboundKind::Http, 80),
    ] {
        if let Some(authority) = text
            .strip_prefix(scheme)
            .and_then(|rest| rest.strip_prefix("://"))
        {
            return import_proxy_endpoint(authority, kind, port);
        }
    }
    let scheme = text
        .split_once("://")
        .map_or("unknown", |(scheme, _)| scheme);
    Err(ImportError::UnsupportedScheme(scheme.to_string()))
}

fn import_proxy_endpoint(
    input: &str,
    kind: OutboundKind,
    default_port: u16,
) -> Result<ImportOutcome, ImportError> {
    let (endpoint, label) = input.split_once('#').unwrap_or((input, ""));
    let endpoint = endpoint.strip_suffix('/').unwrap_or(endpoint);
    if endpoint.contains(['/', '?']) {
        return Err(ImportError::Malformed(
            "proxy endpoints cannot contain a path or query",
        ));
    }
    let (credentials, endpoint) = endpoint.rsplit_once('@').unwrap_or(("", endpoint));
    let has_port = if endpoint.starts_with('[') {
        endpoint
            .rsplit_once(']')
            .is_some_and(|(_, rest)| !rest.is_empty())
    } else {
        endpoint.contains(':')
    };
    let endpoint = if has_port {
        endpoint.to_owned()
    } else {
        format!("{endpoint}:{default_port}")
    };
    let (host, port) = parse_host_port(&endpoint)?;
    let tag = if label.is_empty() {
        host.clone()
    } else {
        percent_decode(label)?
    };
    let mut extensions = BTreeMap::new();
    let (username, password) = credentials.split_once(':').unwrap_or((credentials, ""));
    if !username.is_empty() {
        extensions.insert(
            "username".into(),
            serde_json::Value::String(percent_decode(username)?),
        );
    }
    let outbound = Outbound {
        kind,
        tag: tag.clone(),
        server: Some(host),
        server_port: Some(port),
        detour: None,
        uuid: None,
        password: if password.is_empty() {
            None
        } else {
            Some(percent_decode(password)?)
        },
        method: None,
        obfs: None,
        obfs_password: None,
        flow: None,
        packet_encoding: None,
        encryption: None,
        tls: None,
        transport: None,
        extensions,
    };
    Ok(ImportOutcome {
        config: RootConfig {
            config_version: SUPPORTED_CONFIG_VERSION,
            log: LogConfig::default(),
            dns: DnsConfig::default(),
            inbounds: Vec::new(),
            outbounds: vec![outbound],
            route: RouteConfig {
                final_outbound: Some(tag.clone()),
                ..RouteConfig::default()
            },
            security: None,
            extensions: BTreeMap::new(),
        },
        tag,
        losses: Vec::new(),
    })
}

fn import_vless_link(text: &str) -> Result<ImportOutcome, ImportError> {
    let Some(rest) = text.strip_prefix("vless://") else {
        let scheme = text
            .split_once("://")
            .map_or("unknown", |(scheme, _)| scheme);
        return Err(ImportError::UnsupportedScheme(scheme.to_string()));
    };
    let (rest, fragment) = match rest.split_once('#') {
        Some((rest, fragment)) => (rest, Some(fragment)),
        None => (rest, None),
    };
    let (authority, query) = match rest.split_once('?') {
        Some((authority, query)) => (authority, Some(query)),
        None => (rest, None),
    };
    let Some((userinfo, host_port)) = authority.rsplit_once('@') else {
        return Err(ImportError::Malformed("missing user-info"));
    };
    let (host_port, url_path) = match host_port.split_once('/') {
        Some((host_port, path)) => (host_port, Some(path)),
        None => (host_port, None),
    };
    if host_port.is_empty() {
        return Err(ImportError::Malformed("missing server"));
    }
    if let Some(path) = url_path
        && !path.is_empty()
    {
        return Err(ImportError::Malformed("unexpected path before query"));
    }
    let uuid_raw = percent_decode(userinfo)?;
    let uuid = normalize_uuid(&uuid_raw).ok_or(ImportError::InvalidUuid(uuid_raw))?;
    let (host, port) = parse_host_port(host_port)?;

    let mut params: BTreeMap<String, String> = BTreeMap::new();
    if let Some(query) = query {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
            let key = percent_decode(raw_key)?;
            let value = percent_decode(raw_value)?;
            if key.is_empty() {
                continue;
            }
            if let Some(existing) = params.get(&key) {
                if existing != &value {
                    return Err(ImportError::ConflictingParameter(key));
                }
                continue;
            }
            params.insert(key, value);
        }
    }

    let tag = match fragment {
        Some(raw) => {
            let decoded = percent_decode(raw)?;
            let trimmed = decoded.trim();
            if trimmed.is_empty() {
                "proxy".to_string()
            } else {
                trimmed.to_string()
            }
        }
        None => "proxy".to_string(),
    };

    let mut losses: Vec<Loss> = Vec::new();
    let mut taken: Vec<String> = Vec::new();

    let transport_type = params.get("type").map(|value| value.to_ascii_lowercase());
    let kind = match transport_type.as_deref() {
        None | Some("tcp") | Some("raw") => TransportKind::Raw,
        Some("xhttp") => TransportKind::Xhttp,
        Some("ws") => TransportKind::Ws,
        Some("grpc") => TransportKind::Grpc,
        Some("httpupgrade") => TransportKind::Httpupgrade,
        Some("http") | Some("h2") => TransportKind::Http,
        Some("quic") => TransportKind::Quic,
        Some(other) => return Err(ImportError::UnsupportedTransport(other.to_string())),
    };
    if params.contains_key("type") {
        taken.push("type".to_string());
    }

    let security = params
        .get("security")
        .map_or_else(|| "none".to_string(), |value| value.to_ascii_lowercase());
    if params.contains_key("security") {
        taken.push("security".to_string());
    }

    // Transport parameters.
    let mut transport = TransportSettings {
        kind,
        path: None,
        mode: None,
        x_padding_bytes: None,
        host: None,
    };
    let mut transport_used = false;
    for (key, field) in [("path", 0_u8), ("mode", 1), ("host", 3)] {
        if let Some(value) = params.get(key) {
            taken.push(key.to_string());
            if !value.is_empty() {
                transport_used = true;
                match field {
                    0 => transport.path = Some(value.clone()),
                    1 => transport.mode = Some(value.clone()),
                    _ => transport.host = Some(value.clone()),
                }
            }
        }
    }
    let mut padding_from_alias: Option<String> = None;
    for key in ["x_padding_bytes", "xPaddingBytes"] {
        if let Some(value) = params.get(key) {
            taken.push(key.to_string());
            if let Some(previous) = &padding_from_alias {
                if previous != value {
                    return Err(ImportError::ConflictingParameter(
                        "x_padding_bytes".to_string(),
                    ));
                }
                losses.push(Loss {
                    severity: LossSeverity::Ignored,
                    pointer: format!("?{key}"),
                    reason: "duplicates x_padding_bytes".to_string(),
                });
                continue;
            }
            padding_from_alias = Some(value.clone());
            if !value.is_empty() {
                transport.x_padding_bytes = Some(value.clone());
                transport_used = true;
            }
        }
    }

    // `extra` either duplicates x_padding_bytes or names parameters we do not apply.
    if let Some(raw_extra) = params.get("extra") {
        taken.push("extra".to_string());
        let parsed: serde_json::Value = serde_json::from_str(raw_extra)
            .map_err(|error| ImportError::InvalidExtra(error.to_string()))?;
        let Some(object) = parsed.as_object() else {
            return Err(ImportError::InvalidExtra(
                "extra must be a JSON object".to_string(),
            ));
        };
        for (key, value) in object {
            if key == "xPaddingBytes" {
                let Some(text) = value.as_str() else {
                    return Err(ImportError::InvalidExtra(
                        "extra.xPaddingBytes must be a string".to_string(),
                    ));
                };
                if let Some(current) = &transport.x_padding_bytes {
                    if current == text {
                        losses.push(Loss {
                            severity: LossSeverity::Ignored,
                            pointer: "?extra".to_string(),
                            reason: "duplicates x_padding_bytes".to_string(),
                        });
                    } else {
                        return Err(ImportError::ConflictingParameter(
                            "extra.xPaddingBytes".to_string(),
                        ));
                    }
                } else {
                    transport.x_padding_bytes = Some(text.to_string());
                    transport_used = true;
                }
            } else {
                losses.push(Loss {
                    severity: LossSeverity::Ignored,
                    pointer: format!("?extra.{key}"),
                    reason: format!("extra parameter `{key}` is not applied by this build"),
                });
            }
        }
    }

    // TLS / REALITY parameters.
    let sni = params.get("sni").cloned();
    let fp = params.get("fp").cloned();
    let pbk_value = match (params.get("pbk"), params.get("password")) {
        (Some(left), Some(right)) if left != right => {
            return Err(ImportError::ConflictingParameter("pbk".to_string()));
        }
        (Some(value), _) | (None, Some(value)) => Some(value.clone()),
        (None, None) => None,
    };
    let sid = params.get("sid").cloned();
    let spx = params.get("spx").cloned();
    let pqv = params.get("pqv").cloned();
    let certificate_sha256 = tls_pin_from_query(&params, &security)?;
    for key in [
        "sni",
        "fp",
        "pbk",
        "password",
        "sid",
        "spx",
        "pqv",
        "certificate_sha256",
    ] {
        if params.contains_key(key) {
            taken.push(key.to_string());
        }
    }

    let tls = match security.as_str() {
        "none" => {
            for (key, value) in [
                ("sni", &sni),
                ("fp", &fp),
                ("pbk", &pbk_value),
                ("sid", &sid),
                ("spx", &spx),
                ("pqv", &pqv),
            ] {
                if value.is_some() {
                    losses.push(Loss {
                        severity: LossSeverity::Ignored,
                        pointer: format!("?{key}"),
                        reason: "TLS/REALITY parameter ignored because security=none".to_string(),
                    });
                }
            }
            None
        }
        "tls" => {
            for (key, value) in [
                ("pbk", &pbk_value),
                ("sid", &sid),
                ("spx", &spx),
                ("pqv", &pqv),
            ] {
                if value.is_some() {
                    losses.push(Loss {
                        severity: LossSeverity::Ignored,
                        pointer: format!("?{key}"),
                        reason: "REALITY parameter ignored because security=tls".to_string(),
                    });
                }
            }
            Some(TlsSettings {
                server_name: sni.clone(),
                fingerprint: fp.clone(),
                certificate_sha256,
                reality: None,
            })
        }
        "reality" => {
            let Some(pbk) = pbk_value.clone() else {
                return Err(ImportError::MissingParameter("pbk"));
            };
            Some(TlsSettings {
                server_name: sni.clone(),
                fingerprint: fp.clone(),
                certificate_sha256: None,
                reality: Some(RealitySettings {
                    public_key: Some(pbk),
                    short_id: sid.clone(),
                    spider_x: spx.clone(),
                    pqv: pqv.clone(),
                }),
            })
        }
        other => return Err(ImportError::UnsupportedSecurity(other.to_string())),
    };

    // Flow and encryption.
    let flow = match params.get("flow") {
        None => None,
        Some(value) if value.is_empty() || value == "none" => {
            taken.push("flow".to_string());
            None
        }
        Some(value)
            if matches!(
                value.as_str(),
                "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
            ) =>
        {
            taken.push("flow".to_string());
            Some(value.clone())
        }
        Some(value) => return Err(ImportError::UnsupportedFlow(value.clone())),
    };
    let camel_encoding = params.get("packetEncoding");
    let snake_encoding = params.get("packet_encoding");
    if matches!((camel_encoding, snake_encoding), (Some(camel), Some(snake)) if camel != snake) {
        return Err(ImportError::ConflictingParameter("packetEncoding".into()));
    }
    let packet_encoding = match camel_encoding.or(snake_encoding).map(String::as_str) {
        None => None,
        Some("xudp") => Some(VlessPacketEncoding::Xudp),
        Some("" | "none" | "length-prefixed") => Some(VlessPacketEncoding::LengthPrefixed),
        Some("disabled") => Some(VlessPacketEncoding::Disabled),
        Some(_) => return Err(ImportError::UnsupportedPacketEncoding),
    };
    let encryption = match params.get("encryption") {
        None => None,
        Some(value) if value.eq_ignore_ascii_case("none") => {
            taken.push("encryption".to_string());
            Some("none".to_string())
        }
        Some(value)
            if ordonnanz_core::vless_encryption::parse(Some(value))
                .is_ok_and(|key| key.is_some())
                && flow.is_none() =>
        {
            taken.push("encryption".to_string());
            Some(value.clone())
        }
        Some(_) => return Err(ImportError::UnsupportedEncryption),
    };

    // Any remaining parameter is named in the loss report instead of being dropped silently.
    let known_handled = [
        "type",
        "security",
        "sni",
        "fp",
        "pbk",
        "password",
        "sid",
        "spx",
        "pqv",
        "flow",
        "packetEncoding",
        "packet_encoding",
        "encryption",
        "path",
        "mode",
        "host",
        "x_padding_bytes",
        "xPaddingBytes",
        "extra",
    ];
    for key in params.keys() {
        if known_handled.contains(&key.as_str()) || taken.contains(key) {
            continue;
        }
        let lower = key.to_ascii_lowercase();
        let (severity, reason) = if lower.contains("insecure") {
            (
                LossSeverity::Lossy,
                format!(
                    "parameter `{key}` would disable certificate validation and is not applied"
                ),
            )
        } else {
            (
                LossSeverity::Ignored,
                format!("parameter `{key}` is not applied by this build"),
            )
        };
        losses.push(Loss {
            severity,
            pointer: format!("?{key}"),
            reason,
        });
    }

    let outbound = Outbound {
        kind: OutboundKind::Vless,
        tag: tag.clone(),
        server: Some(host),
        server_port: Some(port),
        detour: None,
        uuid: Some(uuid),
        password: None,
        method: None,
        obfs: None,
        obfs_password: None,
        flow,
        packet_encoding,
        encryption,
        tls,
        transport: if transport_used {
            Some(transport)
        } else {
            None
        },
        extensions: BTreeMap::new(),
    };
    let config = RootConfig {
        config_version: SUPPORTED_CONFIG_VERSION,
        log: LogConfig::default(),
        dns: DnsConfig::default(),
        inbounds: Vec::new(),
        outbounds: vec![outbound],
        route: RouteConfig {
            final_outbound: Some(tag.clone()),
            ..RouteConfig::default()
        },
        security: None,
        extensions: BTreeMap::new(),
    };
    Ok(ImportOutcome {
        config,
        tag,
        losses,
    })
}

fn split_fragment(text: &str) -> (&str, Option<&str>) {
    match text.split_once('#') {
        Some((body, fragment)) => (body, Some(fragment)),
        None => (text, None),
    }
}

fn link_tag(fragment: Option<&str>, default: &str) -> Result<String, ImportError> {
    match fragment {
        Some(raw) => {
            let decoded = percent_decode(raw)?;
            let trimmed = decoded.trim();
            if trimmed.is_empty() {
                Ok(default.to_string())
            } else {
                Ok(trimmed.to_string())
            }
        }
        None => Ok(default.to_string()),
    }
}

fn parse_query_map(query: Option<&str>) -> Result<BTreeMap<String, String>, ImportError> {
    let mut params = BTreeMap::new();
    if let Some(query) = query {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
            let key = percent_decode(raw_key)?;
            let value = percent_decode(raw_value)?;
            if key.is_empty() {
                continue;
            }
            if let Some(existing) = params.get(&key)
                && existing != &value
            {
                return Err(ImportError::ConflictingParameter(key));
            }
            params.insert(key, value);
        }
    }
    Ok(params)
}

fn build_single_outbound(outbound: Outbound, tag: String) -> RootConfig {
    RootConfig {
        config_version: SUPPORTED_CONFIG_VERSION,
        log: LogConfig::default(),
        dns: DnsConfig::default(),
        inbounds: Vec::new(),
        outbounds: vec![outbound],
        route: RouteConfig {
            final_outbound: Some(tag),
            ..RouteConfig::default()
        },
        security: None,
        extensions: BTreeMap::new(),
    }
}

fn transport_from_query(
    params: &BTreeMap<String, String>,
    losses: &mut Vec<Loss>,
) -> Result<Option<TransportSettings>, ImportError> {
    let kind_text = params
        .get("type")
        .map_or("tcp".to_string(), |value| value.to_ascii_lowercase());
    let kind = match kind_text.as_str() {
        "tcp" | "raw" | "none" | "" => TransportKind::Raw,
        "ws" | "websocket" => TransportKind::Ws,
        "grpc" | "gun" => TransportKind::Grpc,
        "httpupgrade" => TransportKind::Httpupgrade,
        "http" | "h2" => TransportKind::Http,
        "quic" => TransportKind::Quic,
        "xhttp" => TransportKind::Xhttp,
        other => return Err(ImportError::UnsupportedTransport(other.to_string())),
    };
    let path = params
        .get("path")
        .or_else(|| params.get("serviceName"))
        .cloned();
    let host = params
        .get("host")
        .or_else(|| params.get("authority"))
        .cloned();
    let mode = params.get("mode").cloned();
    let x_padding_bytes = params
        .get("x_padding_bytes")
        .or_else(|| params.get("xPaddingBytes"))
        .cloned();
    if matches!(kind, TransportKind::Raw) && path.is_none() && host.is_none() && mode.is_none() {
        return Ok(None);
    }
    let _ = losses;
    Ok(Some(TransportSettings {
        kind,
        path,
        mode,
        x_padding_bytes,
        host,
    }))
}

fn tls_from_query(
    params: &BTreeMap<String, String>,
    default_security: &str,
    losses: &mut Vec<Loss>,
) -> Result<Option<TlsSettings>, ImportError> {
    let security = params.get("security").map_or_else(
        || default_security.to_string(),
        |value| value.to_ascii_lowercase(),
    );
    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .filter(|value| !value.is_empty())
        .cloned();
    let fingerprint = params.get("fp").filter(|value| !value.is_empty()).cloned();
    let certificate_sha256 = tls_pin_from_query(params, &security)?;
    let tls = match security.as_str() {
        "none" => {
            for key in ["sni", "peer", "fp", "pbk", "sid", "spx", "pqv"] {
                if params.contains_key(key) {
                    losses.push(Loss {
                        severity: LossSeverity::Ignored,
                        pointer: format!("?{key}"),
                        reason: "TLS/REALITY parameter ignored because security=none".to_string(),
                    });
                }
            }
            None
        }
        "tls" => Some(TlsSettings {
            server_name: sni,
            fingerprint,
            certificate_sha256,
            reality: None,
        }),
        "reality" => {
            let pbk = params
                .get("pbk")
                .or_else(|| params.get("password"))
                .filter(|value| !value.is_empty())
                .ok_or(ImportError::MissingParameter("pbk"))?
                .clone();
            Some(TlsSettings {
                server_name: sni,
                fingerprint,
                certificate_sha256: None,
                reality: Some(RealitySettings {
                    public_key: Some(pbk),
                    short_id: params.get("sid").cloned(),
                    spider_x: params.get("spx").cloned(),
                    pqv: params.get("pqv").cloned(),
                }),
            })
        }
        other => return Err(ImportError::UnsupportedSecurity(other.to_string())),
    };
    Ok(tls)
}

fn tls_pin_from_query(
    params: &BTreeMap<String, String>,
    security: &str,
) -> Result<Option<String>, ImportError> {
    let Some(value) = params.get("certificate_sha256") else {
        return Ok(None);
    };
    if security != "tls" {
        return Err(ImportError::Malformed(
            "certificate_sha256 requires security=tls",
        ));
    }
    if crate::model::parse_certificate_sha256(value).is_none() {
        return Err(ImportError::Malformed(
            "certificate_sha256 must have 64 hexadecimal digits",
        ));
    }
    Ok(Some(value.clone()))
}

fn report_unknown_query(params: &BTreeMap<String, String>, known: &[&str], losses: &mut Vec<Loss>) {
    for key in params.keys() {
        if known.contains(&key.as_str()) {
            continue;
        }
        let lower = key.to_ascii_lowercase();
        let severity = if lower.contains("insecure") || lower.contains("allow") {
            LossSeverity::Lossy
        } else {
            LossSeverity::Ignored
        };
        let reason = if severity == LossSeverity::Lossy {
            format!("parameter `{key}` would weaken validation and is not applied")
        } else {
            format!("parameter `{key}` is not applied by this build")
        };
        losses.push(Loss {
            severity,
            pointer: format!("?{key}"),
            reason,
        });
    }
}

fn import_password_tls_link(
    rest: &str,
    kind: OutboundKind,
    scheme: &str,
) -> Result<ImportOutcome, ImportError> {
    let (rest, fragment) = split_fragment(rest);
    let (authority, query) = match rest.split_once('?') {
        Some((authority, query)) => (authority, Some(query)),
        None => (rest, None),
    };
    let (userinfo, host_port) = authority
        .rsplit_once('@')
        .ok_or(ImportError::Malformed("missing user-info"))?;
    let (uuid, password) = if kind == OutboundKind::Tuic {
        let (uuid, password) = userinfo.split_once(':').ok_or(ImportError::Malformed(
            "TUIC link requires a UUID and password",
        ))?;
        let uuid = normalize_uuid(&percent_decode(uuid)?)
            .ok_or(ImportError::Malformed("invalid TUIC UUID"))?;
        (Some(uuid), percent_decode(password)?)
    } else {
        (None, percent_decode(userinfo)?)
    };
    if password.is_empty() {
        return Err(ImportError::Malformed("empty password"));
    }
    let (server, port) = parse_host_port(host_port)?;
    let params = parse_query_map(query)?;
    let tag = link_tag(fragment, scheme)?;
    let mut losses = Vec::new();
    let tls = tls_from_query(&params, "tls", &mut losses)?;
    if matches!(kind, OutboundKind::Anytls | OutboundKind::Tuic) && tls.is_none() {
        return Err(ImportError::Malformed(
            "this protocol requires verified TLS",
        ));
    }
    let transport = transport_from_query(&params, &mut losses)?;
    report_unknown_query(
        &params,
        &[
            "security",
            "sni",
            "peer",
            "fp",
            "pbk",
            "sid",
            "spx",
            "pqv",
            "certificate_sha256",
            "type",
            "path",
            "serviceName",
            "host",
            "authority",
            "mode",
            "x_padding_bytes",
            "xPaddingBytes",
        ],
        &mut losses,
    );
    let outbound = Outbound {
        kind,
        tag: tag.clone(),
        server: Some(server),
        server_port: Some(port),
        detour: None,
        uuid,
        password: Some(password),
        method: None,
        obfs: None,
        obfs_password: None,
        flow: None,
        packet_encoding: None,
        encryption: None,
        tls,
        transport,
        extensions: BTreeMap::new(),
    };
    Ok(ImportOutcome {
        config: build_single_outbound(outbound, tag.clone()),
        tag,
        losses,
    })
}

fn base64_decode(text: &str) -> Result<Vec<u8>, ImportError> {
    let mut cleaned: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    while cleaned.last() == Some(&b'=') {
        cleaned.pop();
    }
    let mut output = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits = 0_u8;
    for byte in cleaned {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(ImportError::InvalidBase64),
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(output)
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(ALPHABET[usize::from(first >> 2)]));
        output.push(char::from(
            ALPHABET[usize::from(((first & 0x03) << 4) | (second >> 4))],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                ALPHABET[usize::from(((second & 0x0f) << 2) | (third >> 6))],
            ));
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(char::from(ALPHABET[usize::from(third & 0x3f)]));
        } else {
            output.push('=');
        }
    }
    output
}

fn import_ss_link(text: &str) -> Result<ImportOutcome, ImportError> {
    let rest = text
        .strip_prefix("ss://")
        .ok_or(ImportError::Malformed("missing ss scheme"))?;
    let (rest, fragment) = split_fragment(rest);
    let (authority, query) = match rest.split_once('?') {
        Some((authority, query)) => (authority, Some(query)),
        None => (rest, None),
    };
    let (userinfo, host_port) = if let Some((userinfo, host_port)) = authority.rsplit_once('@') {
        let decoded = percent_decode(userinfo)?;
        let decoded = if decoded.contains(':') {
            decoded
        } else {
            String::from_utf8(base64_decode(&decoded)?).map_err(|_| ImportError::InvalidBase64)?
        };
        (decoded, host_port.to_string())
    } else {
        let decoded =
            String::from_utf8(base64_decode(authority)?).map_err(|_| ImportError::InvalidBase64)?;
        let (userinfo, host_port) = decoded
            .rsplit_once('@')
            .ok_or(ImportError::Malformed("missing user-info"))?;
        (userinfo.to_string(), host_port.to_string())
    };
    let (method, password) = userinfo.split_once(':').ok_or(ImportError::Malformed(
        "ss user-info must be method:password",
    ))?;
    if method.trim().is_empty() || password.is_empty() {
        return Err(ImportError::Malformed(
            "ss method and password are required",
        ));
    }
    let (server, port) = parse_host_port(&host_port)?;
    let params = parse_query_map(query)?;
    let tag = link_tag(fragment, "ss")?;
    let mut losses = Vec::new();
    if params.contains_key("plugin") {
        losses.push(Loss {
            severity: LossSeverity::Ignored,
            pointer: "?plugin".to_string(),
            reason: "SIP002 plugins are inert and never executed".to_string(),
        });
    }
    report_unknown_query(&params, &["plugin"], &mut losses);
    let outbound = Outbound {
        kind: OutboundKind::Shadowsocks,
        tag: tag.clone(),
        server: Some(server),
        server_port: Some(port),
        detour: None,
        uuid: None,
        password: Some(password.to_string()),
        method: Some(method.to_string()),
        obfs: None,
        obfs_password: None,
        flow: None,
        packet_encoding: None,
        encryption: None,
        tls: None,
        transport: None,
        extensions: BTreeMap::new(),
    };
    Ok(ImportOutcome {
        config: build_single_outbound(outbound, tag.clone()),
        tag,
        losses,
    })
}
fn import_vmess_link(text: &str) -> Result<ImportOutcome, ImportError> {
    let payload = text
        .trim()
        .strip_prefix("vmess://")
        .ok_or(ImportError::Malformed("missing vmess scheme"))?;
    let decoded =
        String::from_utf8(base64_decode(payload)?).map_err(|_| ImportError::InvalidBase64)?;
    let value: serde_json::Value = serde_json::from_str(&decoded)
        .map_err(|_| ImportError::Malformed("vmess JSON is invalid"))?;
    let object = value
        .as_object()
        .ok_or(ImportError::Malformed("vmess payload is not an object"))?;
    let known = [
        "v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni",
        "fp", "alpn", "security", "insecure",
    ];
    let mut losses = Vec::new();
    for key in object.keys() {
        if !known.contains(&key.as_str()) {
            losses.push(Loss {
                severity: LossSeverity::Ignored,
                pointer: format!("$.{key}"),
                reason: format!("field `{key}` is not applied by this build"),
            });
        }
    }
    let version = object
        .get("v")
        .and_then(|value| value.as_str())
        .unwrap_or("2");
    if !matches!(version, "2" | "1") {
        return Err(ImportError::UnsupportedSecurity(format!("vmess {version}")));
    }
    let add = object
        .get("add")
        .and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .ok_or(ImportError::Malformed("vmess missing add"))?
        .trim()
        .to_string();
    let port = match object.get("port") {
        Some(serde_json::Value::Number(number)) => {
            number.as_u64().and_then(|value| u16::try_from(value).ok())
        }
        Some(serde_json::Value::String(text)) => text.parse::<u16>().ok(),
        _ => None,
    }
    .filter(|port| *port != 0)
    .ok_or_else(|| ImportError::InvalidPort("vmess port".to_string()))?;
    let id = object
        .get("id")
        .and_then(|value| value.as_str())
        .ok_or(ImportError::Malformed("vmess missing id"))?;
    let uuid = normalize_uuid(id).ok_or_else(|| ImportError::InvalidUuid(id.to_string()))?;
    if object
        .get("aid")
        .and_then(|value| value.as_i64())
        .is_some_and(|aid| aid != 0)
    {
        losses.push(Loss {
            severity: LossSeverity::Ignored,
            pointer: "$.aid".to_string(),
            reason: "AlterId is not supported by VMess AEAD".to_string(),
        });
    }
    let net = object
        .get("net")
        .and_then(|value| value.as_str())
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let kind = match net.as_str() {
        "tcp" | "raw" | "" => TransportKind::Raw,
        "ws" | "websocket" => TransportKind::Ws,
        "grpc" => TransportKind::Grpc,
        "h2" | "http" => TransportKind::Http,
        "httpupgrade" => TransportKind::Httpupgrade,
        "quic" => TransportKind::Quic,
        other => return Err(ImportError::UnsupportedTransport(other.to_string())),
    };
    let path = object
        .get("path")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let host = object
        .get("host")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let transport = if matches!(kind, TransportKind::Raw) && path.is_none() && host.is_none() {
        None
    } else {
        Some(TransportSettings {
            kind,
            path,
            mode: None,
            x_padding_bytes: None,
            host,
        })
    };
    let tls_mode = object
        .get("tls")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let tls = match tls_mode.as_str() {
        "" | "none" => None,
        "tls" => Some(TlsSettings {
            server_name: object
                .get("sni")
                .and_then(|value| value.as_str())
                .map(str::to_string),
            fingerprint: object
                .get("fp")
                .and_then(|value| value.as_str())
                .map(str::to_string),
            certificate_sha256: None,
            reality: None,
        }),
        other => return Err(ImportError::UnsupportedSecurity(other.to_string())),
    };
    if let Some(header_type) = object.get("type").and_then(|value| value.as_str())
        && !header_type.is_empty()
        && header_type != "none"
    {
        losses.push(Loss {
            severity: LossSeverity::Ignored,
            pointer: "$.type".to_string(),
            reason: "transport header obfuscation is not applied".to_string(),
        });
    }
    if object.contains_key("alpn") {
        losses.push(Loss {
            severity: LossSeverity::Ignored,
            pointer: "$.alpn".to_string(),
            reason: "ALPN override is not applied by this build".to_string(),
        });
    }
    if object.contains_key("insecure") || object.contains_key("security") {
        losses.push(Loss {
            severity: LossSeverity::Lossy,
            pointer: "$.insecure".to_string(),
            reason: "verification-weakening field is not applied".to_string(),
        });
    }
    let tag = object
        .get("ps")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("vmess")
        .to_string();
    let encryption = object
        .get("scy")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let outbound = Outbound {
        kind: OutboundKind::Vmess,
        tag: tag.clone(),
        server: Some(add),
        server_port: Some(port),
        detour: None,
        uuid: Some(uuid),
        password: None,
        method: None,
        obfs: None,
        obfs_password: None,
        flow: None,
        packet_encoding: None,
        encryption,
        tls,
        transport,
        extensions: BTreeMap::new(),
    };
    Ok(ImportOutcome {
        config: build_single_outbound(outbound, tag.clone()),
        tag,
        losses,
    })
}

fn import_hysteria2_link(text: &str) -> Result<ImportOutcome, ImportError> {
    let rest = text
        .strip_prefix("hysteria2://")
        .or_else(|| text.strip_prefix("hy2://"))
        .ok_or(ImportError::Malformed("missing hysteria2 scheme"))?;
    let (rest, fragment) = split_fragment(rest);
    let (authority, query) = match rest.split_once('?') {
        Some((authority, query)) => (authority, Some(query)),
        None => (rest, None),
    };
    let (userinfo, host_port) = authority
        .rsplit_once('@')
        .ok_or(ImportError::Malformed("missing user-info"))?;
    let password = percent_decode(userinfo)?;
    if password.is_empty() {
        return Err(ImportError::Malformed("empty password"));
    }
    let (server, port) = parse_host_port(host_port)?;
    let params = parse_query_map(query)?;
    let tag = link_tag(fragment, "hy2")?;
    let mut losses = Vec::new();
    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .filter(|value| !value.is_empty())
        .cloned();
    let obfs = match params.get("obfs").map(|value| value.to_ascii_lowercase()) {
        None => None,
        Some(value) if value == "salamander" => Some("salamander".to_string()),
        Some(other) => {
            losses.push(Loss {
                severity: LossSeverity::Ignored,
                pointer: "?obfs".to_string(),
                reason: format!("obfs `{other}` is not supported; only salamander is applied"),
            });
            None
        }
    };
    let obfs_password = params
        .get("obfs-password")
        .or_else(|| params.get("obfs_password"))
        .cloned();
    report_unknown_query(
        &params,
        &["sni", "peer", "obfs", "obfs-password", "obfs_password"],
        &mut losses,
    );
    let outbound = Outbound {
        kind: OutboundKind::Hysteria2,
        tag: tag.clone(),
        server: Some(server),
        server_port: Some(port),
        detour: None,
        uuid: None,
        password: Some(password),
        method: None,
        obfs,
        obfs_password,
        flow: None,
        packet_encoding: None,
        encryption: None,
        tls: sni.map(|server_name| TlsSettings {
            server_name: Some(server_name),
            fingerprint: None,
            certificate_sha256: None,
            reality: None,
        }),
        transport: Some(TransportSettings {
            kind: TransportKind::Quic,
            path: None,
            mode: None,
            x_padding_bytes: None,
            host: None,
        }),
        extensions: BTreeMap::new(),
    };
    Ok(ImportOutcome {
        config: build_single_outbound(outbound, tag.clone()),
        tag,
        losses,
    })
}
/// Export one VLESS outbound back to a canonical `vless://` share link.
///
/// # Errors
///
/// Returns [`ImportError`] when the outbound is missing, not VLESS, or lacks required fields.
pub fn export_vless_link(config: &RootConfig, tag: &str) -> Result<String, ImportError> {
    let outbound = config
        .outbounds
        .iter()
        .find(|outbound| outbound.tag == tag)
        .ok_or_else(|| ImportError::UnknownOutbound(tag.to_string()))?;
    if outbound.kind != OutboundKind::Vless {
        return Err(ImportError::NotVless(tag.to_string()));
    }
    let server = outbound
        .server
        .as_deref()
        .filter(|server| !server.is_empty())
        .ok_or_else(|| ImportError::MissingField {
            tag: tag.to_string(),
            field: "server",
        })?;
    let port = outbound
        .server_port
        .ok_or_else(|| ImportError::MissingField {
            tag: tag.to_string(),
            field: "server_port",
        })?;
    let uuid = outbound
        .uuid
        .as_deref()
        .filter(|uuid| !uuid.is_empty())
        .ok_or_else(|| ImportError::MissingField {
            tag: tag.to_string(),
            field: "uuid",
        })?;

    let mut query: Vec<(String, String)> = Vec::new();
    if let Some(transport) = &outbound.transport {
        query.push((
            "type".to_string(),
            match transport.kind {
                TransportKind::Raw => "tcp",
                TransportKind::Xhttp => "xhttp",
                TransportKind::Ws => "ws",
                TransportKind::Grpc => "grpc",
                TransportKind::Httpupgrade => "httpupgrade",
                TransportKind::Http => "http",
                TransportKind::Quic => "quic",
            }
            .to_string(),
        ));
        for (key, value) in [
            ("path", &transport.path),
            ("mode", &transport.mode),
            ("x_padding_bytes", &transport.x_padding_bytes),
            ("host", &transport.host),
        ] {
            if let Some(value) = value {
                query.push((key.to_string(), value.clone()));
            }
        }
    }
    append_tls_query(&mut query, outbound)?;
    if let Some(flow) = &outbound.flow {
        query.push(("flow".to_string(), flow.clone()));
    }
    if let Some(encoding) = outbound.packet_encoding {
        let value = match encoding {
            VlessPacketEncoding::Disabled => "disabled",
            VlessPacketEncoding::LengthPrefixed => "none",
            VlessPacketEncoding::Xudp => "xudp",
        };
        query.push(("packetEncoding".to_string(), value.to_string()));
    }
    if let Some(encryption) = &outbound.encryption {
        query.push(("encryption".to_string(), encryption.clone()));
    }

    let host = if server.contains(':') {
        format!("[{server}]")
    } else {
        server.to_string()
    };
    let mut link = format!("vless://{uuid}@{host}:{port}");
    if !query.is_empty() {
        let rendered: Vec<String> = query
            .iter()
            .map(|(key, value)| format!("{key}={}", percent_encode(value)))
            .collect();
        link.push('?');
        link.push_str(&rendered.join("&"));
    }
    link.push('#');
    link.push_str(&percent_encode(tag));
    Ok(link)
}

/// Export one outbound back to its canonical share link.
///
/// # Errors
///
/// Returns [`ImportError::UnknownOutbound`] when the tag is missing, or a field/kind error
/// when the outbound cannot be represented as a share link.
pub fn export_share_link(config: &RootConfig, tag: &str) -> Result<String, ImportError> {
    let outbound = config
        .outbounds
        .iter()
        .find(|outbound| outbound.tag == tag)
        .ok_or_else(|| ImportError::UnknownOutbound(tag.to_string()))?;
    if !matches!(
        outbound.kind,
        OutboundKind::Vless | OutboundKind::Trojan | OutboundKind::Anytls
    ) && outbound
        .tls
        .as_ref()
        .is_some_and(|tls| tls.certificate_sha256.is_some())
    {
        return Err(ImportError::Malformed(
            "this share-link scheme cannot carry a TLS certificate fingerprint",
        ));
    }
    match outbound.kind {
        OutboundKind::Vless => export_vless_link(config, tag),
        OutboundKind::Trojan => export_password_tls_link(outbound, "trojan"),
        OutboundKind::Anytls => export_password_tls_link(outbound, "anytls"),
        OutboundKind::Tuic => export_password_tls_link(outbound, "tuic"),
        OutboundKind::Shadowsocks => export_ss_link(outbound),
        OutboundKind::Vmess => export_vmess_link(outbound),
        OutboundKind::Hysteria2 => export_hysteria2_link(outbound),
        _ => Err(ImportError::UnsupportedScheme(
            format!("{:?}", outbound.kind).to_lowercase(),
        )),
    }
}

fn host_for_link(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn required_server(outbound: &Outbound) -> Result<(String, u16), ImportError> {
    let server = outbound
        .server
        .as_deref()
        .filter(|server| !server.is_empty())
        .ok_or_else(|| ImportError::MissingField {
            tag: outbound.tag.clone(),
            field: "server",
        })?;
    let port = outbound
        .server_port
        .filter(|port| *port != 0)
        .ok_or_else(|| ImportError::MissingField {
            tag: outbound.tag.clone(),
            field: "server_port",
        })?;
    Ok((server.to_string(), port))
}

fn append_tls_query(
    query: &mut Vec<(String, String)>,
    outbound: &Outbound,
) -> Result<(), ImportError> {
    let security = match &outbound.tls {
        None => "none",
        Some(tls) if tls.reality.is_some() => "reality",
        Some(_) => "tls",
    };
    query.push(("security".to_string(), security.to_string()));
    if let Some(tls) = &outbound.tls {
        if let Some(pin) = &tls.certificate_sha256 {
            if security != "tls" || crate::model::parse_certificate_sha256(pin).is_none() {
                return Err(ImportError::Malformed(
                    "certificate_sha256 requires TLS and 64 hexadecimal digits",
                ));
            }
            query.push(("certificate_sha256".into(), pin.clone()));
        }
        if let Some(sni) = &tls.server_name {
            query.push(("sni".to_string(), sni.clone()));
        }
        if let Some(fp) = &tls.fingerprint {
            query.push(("fp".to_string(), fp.clone()));
        }
        if let Some(reality) = &tls.reality {
            for (key, value) in [
                ("pbk", &reality.public_key),
                ("sid", &reality.short_id),
                ("spx", &reality.spider_x),
                ("pqv", &reality.pqv),
            ] {
                if let Some(value) = value {
                    query.push((key.to_string(), value.clone()));
                }
            }
        }
    }
    Ok(())
}

fn append_transport_query(query: &mut Vec<(String, String)>, outbound: &Outbound) {
    let Some(transport) = &outbound.transport else {
        return;
    };
    let kind = match transport.kind {
        TransportKind::Raw => "tcp",
        TransportKind::Ws => "ws",
        TransportKind::Grpc => "grpc",
        TransportKind::Httpupgrade => "httpupgrade",
        TransportKind::Http => "http",
        TransportKind::Quic => "quic",
        TransportKind::Xhttp => "xhttp",
    };
    query.push(("type".to_string(), kind.to_string()));
    if let Some(path) = &transport.path {
        query.push(("path".to_string(), path.clone()));
    }
    if let Some(mode) = &transport.mode {
        query.push(("mode".to_string(), mode.clone()));
    }
    if let Some(padding) = &transport.x_padding_bytes {
        query.push(("x_padding_bytes".to_string(), padding.clone()));
    }
    if let Some(host) = &transport.host {
        query.push(("host".to_string(), host.clone()));
    }
}

fn render_query_link(prefix: &str, query: &[(String, String)], tag: &str) -> String {
    let mut link = prefix.to_string();
    if !query.is_empty() {
        link.push('?');
        let rendered: Vec<String> = query
            .iter()
            .map(|(key, value)| format!("{key}={}", percent_encode(value)))
            .collect();
        link.push_str(&rendered.join("&"));
    }
    link.push('#');
    link.push_str(&percent_encode(tag));
    link
}

fn export_password_tls_link(outbound: &Outbound, scheme: &str) -> Result<String, ImportError> {
    let (server, port) = required_server(outbound)?;
    let password = outbound
        .password
        .as_deref()
        .filter(|password| !password.is_empty())
        .ok_or_else(|| ImportError::MissingField {
            tag: outbound.tag.clone(),
            field: "password",
        })?;
    let mut query = Vec::new();
    if outbound.tls.is_some() || outbound.kind == OutboundKind::Trojan {
        append_tls_query(&mut query, outbound)?;
    }
    append_transport_query(&mut query, outbound);
    let encoded = percent_encode(password);
    let credentials = if outbound.kind == OutboundKind::Tuic {
        let uuid = outbound
            .uuid
            .as_deref()
            .ok_or_else(|| ImportError::MissingField {
                tag: outbound.tag.clone(),
                field: "uuid",
            })?;
        let uuid = normalize_uuid(uuid).ok_or(ImportError::Malformed("invalid TUIC UUID"))?;
        format!("{uuid}:{encoded}")
    } else {
        encoded
    };
    let prefix = format!("{scheme}://{credentials}@{}:{port}", host_for_link(&server));
    Ok(render_query_link(&prefix, &query, &outbound.tag))
}

fn export_ss_link(outbound: &Outbound) -> Result<String, ImportError> {
    let (server, port) = required_server(outbound)?;
    let method = outbound
        .method
        .as_deref()
        .filter(|method| !method.is_empty())
        .ok_or_else(|| ImportError::MissingField {
            tag: outbound.tag.clone(),
            field: "method",
        })?;
    let password = outbound
        .password
        .as_deref()
        .filter(|password| !password.is_empty())
        .ok_or_else(|| ImportError::MissingField {
            tag: outbound.tag.clone(),
            field: "password",
        })?;
    Ok(format!(
        "ss://{}@{}:{port}#{}",
        percent_encode(&format!("{method}:{password}")),
        host_for_link(&server),
        percent_encode(&outbound.tag)
    ))
}

fn export_vmess_link(outbound: &Outbound) -> Result<String, ImportError> {
    let (server, port) = required_server(outbound)?;
    let uuid = outbound
        .uuid
        .as_deref()
        .filter(|uuid| !uuid.is_empty())
        .ok_or_else(|| ImportError::MissingField {
            tag: outbound.tag.clone(),
            field: "uuid",
        })?;
    let mut map = serde_json::Map::new();
    map.insert("v".to_string(), serde_json::Value::String("2".to_string()));
    map.insert(
        "ps".to_string(),
        serde_json::Value::String(outbound.tag.clone()),
    );
    map.insert("add".to_string(), serde_json::Value::String(server));
    map.insert("port".to_string(), serde_json::Value::from(port));
    map.insert(
        "id".to_string(),
        serde_json::Value::String(uuid.to_string()),
    );
    map.insert("aid".to_string(), serde_json::Value::from(0));
    map.insert(
        "scy".to_string(),
        serde_json::Value::String(
            outbound
                .encryption
                .clone()
                .unwrap_or_else(|| "auto".to_string()),
        ),
    );
    if let Some(transport) = &outbound.transport {
        let net = match transport.kind {
            TransportKind::Raw => "tcp",
            TransportKind::Ws => "ws",
            TransportKind::Grpc => "grpc",
            TransportKind::Http => "h2",
            TransportKind::Httpupgrade => "httpupgrade",
            TransportKind::Quic => "quic",
            TransportKind::Xhttp => "xhttp",
        };
        map.insert(
            "net".to_string(),
            serde_json::Value::String(net.to_string()),
        );
        if let Some(path) = &transport.path {
            map.insert("path".to_string(), serde_json::Value::String(path.clone()));
        }
        if let Some(host) = &transport.host {
            map.insert("host".to_string(), serde_json::Value::String(host.clone()));
        }
    } else {
        map.insert(
            "net".to_string(),
            serde_json::Value::String("tcp".to_string()),
        );
    }
    map.insert(
        "type".to_string(),
        serde_json::Value::String("none".to_string()),
    );
    if let Some(tls) = &outbound.tls {
        map.insert(
            "tls".to_string(),
            serde_json::Value::String("tls".to_string()),
        );
        if let Some(sni) = &tls.server_name {
            map.insert("sni".to_string(), serde_json::Value::String(sni.clone()));
        }
        if let Some(fp) = &tls.fingerprint {
            map.insert("fp".to_string(), serde_json::Value::String(fp.clone()));
        }
    } else {
        map.insert("tls".to_string(), serde_json::Value::String(String::new()));
    }
    let payload = serde_json::to_string(&serde_json::Value::Object(map))
        .map_err(|_| ImportError::Malformed("cannot encode vmess JSON"))?;
    Ok(format!("vmess://{}", base64_encode(payload.as_bytes())))
}

fn export_hysteria2_link(outbound: &Outbound) -> Result<String, ImportError> {
    let (server, port) = required_server(outbound)?;
    let password = outbound
        .password
        .as_deref()
        .filter(|password| !password.is_empty())
        .ok_or_else(|| ImportError::MissingField {
            tag: outbound.tag.clone(),
            field: "password",
        })?;
    let mut query = Vec::new();
    if let Some(sni) = outbound
        .tls
        .as_ref()
        .and_then(|tls| tls.server_name.clone())
    {
        query.push(("sni".to_string(), sni));
    }
    if let Some(obfs) = &outbound.obfs {
        query.push(("obfs".to_string(), obfs.clone()));
    }
    if let Some(obfs_password) = &outbound.obfs_password {
        query.push(("obfs-password".to_string(), obfs_password.clone()));
    }
    let prefix = format!(
        "hysteria2://{}@{}:{port}",
        percent_encode(password),
        host_for_link(&server)
    );
    Ok(render_query_link(&prefix, &query, &outbound.tag))
}
fn parse_host_port(host_port: &str) -> Result<(String, u16), ImportError> {
    let (host, port_text) = if let Some(rest) = host_port.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(ImportError::Malformed("unterminated IPv6 host"));
        };
        let port = after
            .strip_prefix(':')
            .ok_or(ImportError::Malformed("missing port after IPv6 host"))?;
        (host.to_string(), port)
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port)) => {
                if host.contains(':') {
                    return Err(ImportError::Malformed(
                        "IPv6 hosts must be wrapped in brackets",
                    ));
                }
                (host.to_string(), port)
            }
            None => (host_port.to_string(), "443"),
        }
    };
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(ImportError::Malformed(
            "server host is empty or contains whitespace",
        ));
    }
    let port: u16 = port_text
        .parse()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| ImportError::InvalidPort(port_text.to_string()))?;
    Ok((host, port))
}

fn normalize_uuid(raw: &str) -> Option<String> {
    let compact: String = raw.chars().filter(|character| *character != '-').collect();
    if compact.len() != 32
        || !compact
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return None;
    }
    let lower = compact.to_ascii_lowercase();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &lower[0..8],
        &lower[8..12],
        &lower[12..16],
        &lower[16..20],
        &lower[20..32]
    ))
}

fn percent_decode(value: &str) -> Result<String, ImportError> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = *bytes.get(index + 1).ok_or(ImportError::InvalidEncoding)?;
            let low = *bytes.get(index + 2).ok_or(ImportError::InvalidEncoding)?;
            let high = hex_value(high).ok_or(ImportError::InvalidEncoding)?;
            let low = hex_value(low).ok_or(ImportError::InvalidEncoding)?;
            decoded.push(high * 16 + low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| ImportError::InvalidEncoding)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
trait OutboundKindName {
    fn kind_to_string(&self) -> String;
}

#[cfg(test)]
impl OutboundKindName for OutboundKind {
    fn kind_to_string(&self) -> String {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria2 => "hysteria2",
            Self::Wireguard => "wireguard",
            Self::Tuic => "tuic",
            Self::Anytls => "anytls",
            Self::Socks => "socks",
            Self::Http => "http",
        }
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_str;

    fn fixture_link() -> String {
        let path = format!(
            "{}/../../tests/fixtures/share-links/vless-reality-xhttp.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw =
            std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
        let value: serde_json::Value = serde_json::from_str(&raw).expect("fixture JSON");
        value["link"].as_str().expect("link").to_string()
    }

    #[test]
    fn native_vless_encryption_round_trips_between_links_and_profiles() {
        let value = "mlkem768x25519plus.native.1rtt.CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let input = format!(
            "vless://00112233-4455-6677-8899-aabbccddeeff@server.example:443?encryption={value}"
        );
        let imported = import_share_link(&input).expect("encrypted profile");
        assert_eq!(
            imported.config.outbounds[0].encryption.as_deref(),
            Some(value)
        );
        let profile = serde_json::to_string(&imported.config).expect("canonical fields");
        assert_eq!(
            check_str(&profile)
                .config
                .expect("valid encrypted profile")
                .config()
                .outbounds[0]
                .encryption
                .as_deref(),
            Some(value)
        );
        let exported =
            export_vless_link(&imported.config, &imported.tag).expect("export encrypted profile");
        assert_eq!(
            import_share_link(&exported)
                .expect("reimport")
                .config
                .outbounds[0]
                .encryption
                .as_deref(),
            Some(value)
        );
        assert!(import_share_link(&format!("{input}&flow=xtls-rprx-vision")).is_err());
    }

    #[test]
    fn the_fixture_link_imports_cleanly_and_passes_the_checker() {
        let outcome = import_share_link(&fixture_link()).expect("imports");
        assert_eq!(outcome.tag, "goal-profile");
        assert_eq!(
            outcome.config.route.final_outbound.as_deref(),
            Some("goal-profile")
        );
        assert!(outcome.config.route.rules.is_empty());
        let outbound = &outcome.config.outbounds[0];
        assert_eq!(outbound.kind, OutboundKind::Vless);
        assert_eq!(outbound.server.as_deref(), Some("example.net"));
        assert_eq!(outbound.server_port, Some(443));
        assert_eq!(
            outbound.uuid.as_deref(),
            Some("00112233-4455-6677-8899-aabbccddeeff")
        );
        assert_eq!(outbound.flow, None);
        assert_eq!(outbound.encryption.as_deref(), Some("none"));
        let tls = outbound.tls.as_ref().expect("tls");
        assert_eq!(tls.server_name.as_deref(), Some("dl.google.com"));
        assert_eq!(tls.fingerprint.as_deref(), Some("chrome"));
        let reality = tls.reality.as_ref().expect("reality");
        assert_eq!(
            reality.public_key.as_deref(),
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        );
        assert_eq!(reality.short_id.as_deref(), Some("c5e6c93c"));
        assert_eq!(reality.spider_x.as_deref(), Some("/"));
        assert_eq!(
            reality.pqv.as_deref(),
            Some("synthetic-pq-verification-value")
        );
        let transport = outbound.transport.as_ref().expect("transport");
        assert_eq!(transport.kind, TransportKind::Xhttp);
        assert_eq!(transport.path.as_deref(), Some("/"));
        assert_eq!(transport.mode.as_deref(), Some("auto"));
        assert_eq!(transport.x_padding_bytes.as_deref(), Some("100-1000"));
        assert_eq!(
            outcome.losses,
            vec![Loss {
                severity: LossSeverity::Ignored,
                pointer: "?extra".to_string(),
                reason: "duplicates x_padding_bytes".to_string(),
            }]
        );

        let rendered = serde_json::to_string_pretty(&outcome.config).expect("config serializes");
        let checked = check_str(&rendered);
        assert!(
            checked.diagnostics.is_empty(),
            "imported profile must check clean: {:?}",
            checked.diagnostics
        );
    }

    #[test]
    fn import_export_import_is_a_fixed_point() {
        let first = import_share_link(&fixture_link()).expect("imports");
        let link = export_vless_link(&first.config, &first.tag).expect("exports");
        assert!(
            link.starts_with("vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443?"),
            "{link}"
        );
        let second = import_share_link(&link).expect("re-imports");
        assert_eq!(second.config, first.config);
        assert_eq!(second.tag, first.tag);
        assert!(second.losses.is_empty(), "{:?}", second.losses);
        assert_eq!(
            export_vless_link(&second.config, &second.tag).expect("exports again"),
            link
        );
    }

    #[test]
    fn a_root_url_path_before_the_query_is_accepted_and_other_paths_are_refused() {
        let fixture = fixture_link();
        let with_root = fixture.replacen(":443?", ":443/?", 1);
        assert_eq!(
            import_share_link(&with_root).expect("root path imports"),
            import_share_link(&fixture).expect("fixture imports")
        );
        assert_eq!(
            import_share_link(
                "vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443/extra?type=xhttp"
            ),
            Err(ImportError::Malformed("unexpected path before query"))
        );
    }

    #[test]
    fn percent_decoding_happens_once_and_special_values_survive() {
        let outcome = import_share_link(
            "vless://00112233-4455-6677-8899-AABBCCDDEEFF@example.net:8443?security=tls&sni=dl%2Egoogle%2Ecom&fp=chrome&path=%252F&type=xhttp#my%20profile",
        )
        .expect("imports");
        assert_eq!(
            outcome.config.outbounds[0].uuid.as_deref(),
            Some("00112233-4455-6677-8899-aabbccddeeff")
        );
        let outbound = &outcome.config.outbounds[0];
        assert_eq!(
            outbound
                .tls
                .as_ref()
                .and_then(|tls| tls.server_name.as_deref()),
            Some("dl.google.com")
        );
        assert_eq!(
            outbound.transport.as_ref().and_then(|t| t.path.as_deref()),
            Some("%2F"),
            "only one round of percent decoding"
        );
        assert_eq!(outcome.tag, "my profile");
    }

    #[test]
    fn imports_proxy_endpoints_with_names_and_optional_credentials() {
        let socks = import_share_link("socks5://user:example%21@[2001:db8::9]#Office%20Proxy")
            .expect("SOCKS draft");
        assert_eq!(socks.tag, "Office Proxy");
        let outbound = &socks.config.outbounds[0];
        assert_eq!(outbound.kind, OutboundKind::Socks);
        assert_eq!(outbound.server.as_deref(), Some("2001:db8::9"));
        assert_eq!(outbound.server_port, Some(1080));
        assert_eq!(outbound.password.as_deref(), Some("example!"));
        assert_eq!(outbound.extensions["username"], "user");
        let http = import_share_link("http://proxy.example.invalid:3128").expect("HTTP draft");
        assert_eq!(http.config.outbounds[0].kind, OutboundKind::Http);
        assert_eq!(http.config.outbounds[0].server_port, Some(3128));
        assert!(import_share_link("http://proxy.example.invalid/path").is_err());
    }

    #[test]
    fn authenticated_proxy_share_links_preserve_names_and_credentials() {
        for (link, kind) in [
            (
                "anytls://example%40pass@example.invalid:443?sni=example.invalid#Sample",
                OutboundKind::Anytls,
            ),
            (
                "tuic://00112233-4455-6677-8899-aabbccddeeff:example%40pass@example.invalid:443?sni=example.invalid#Sample",
                OutboundKind::Tuic,
            ),
        ] {
            let imported = import_share_link(link).expect("import");
            let outbound = &imported.config.outbounds[0];
            assert_eq!(outbound.kind, kind);
            assert_eq!(outbound.password.as_deref(), Some("example@pass"));
            assert_eq!(imported.tag, "Sample");
            let exported = export_share_link(&imported.config, &imported.tag).expect("export");
            assert_eq!(
                import_share_link(&exported).expect("reimport").config,
                imported.config
            );
        }
    }

    #[test]
    fn rejected_values_and_malformed_links_are_errors() {
        let base = "vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443";
        assert_eq!(
            import_share_link("ssh://example.net:22"),
            Err(ImportError::UnsupportedScheme("ssh".to_string()))
        );
        assert_eq!(
            import_share_link("vless://not-a-uuid@example.net:443"),
            Err(ImportError::InvalidUuid("not-a-uuid".to_string()))
        );
        assert_eq!(
            import_share_link("vless://00112233-4455-6677-8899-aabbccddeeff@example.net"),
            Ok(import_share_link(&format!("{base}#proxy")).expect("default port 443 matches"))
        );
        assert_eq!(
            import_share_link(&format!("{base}?type=websocket")),
            Err(ImportError::UnsupportedTransport("websocket".to_string()))
        );
        assert_eq!(
            import_share_link(&format!("{base}?security=xtls")),
            Err(ImportError::UnsupportedSecurity("xtls".to_string()))
        );
        assert_eq!(
            import_share_link(&format!("{base}?security=reality&sni=example.com")),
            Err(ImportError::MissingParameter("pbk"))
        );
        assert_eq!(
            import_share_link(&format!("{base}?flow=xtls-rprx-direct")),
            Err(ImportError::UnsupportedFlow("xtls-rprx-direct".to_string()))
        );
        assert_eq!(
            import_share_link(&format!("{base}?encryption=mlkem768x25519plus")),
            Err(ImportError::UnsupportedEncryption)
        );
        assert_eq!(
            import_share_link(&format!("{base}?security=tls&security=none")),
            Err(ImportError::ConflictingParameter("security".to_string()))
        );
        assert!(matches!(
            import_share_link(&format!("{base}?extra=not-json")),
            Err(ImportError::InvalidExtra(_))
        ));
        assert_eq!(
            import_share_link("vless://00112233-4455-6677-8899-aabbccddeeff@example.net:0"),
            Err(ImportError::InvalidPort("0".to_string()))
        );
        assert_eq!(
            import_share_link("vless://00112233-4455-6677-8899-aabbccddeeff@2001:db8::1:443"),
            Err(ImportError::Malformed(
                "IPv6 hosts must be wrapped in brackets"
            ))
        );
        assert_eq!(
            import_share_link(
                "vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443?path=%ZZ"
            ),
            Err(ImportError::InvalidEncoding)
        );
    }

    #[test]
    fn unapplied_parameters_are_named_in_the_loss_report() {
        let outcome = import_share_link(
            "vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443?security=none&sni=example.com&insecure=1&alpn=h2&extra=%7B%22xPaddingBytes%22%3A%221-2%22%2C%22foo%22%3A%22bar%22%7D",
        )
        .expect("imports with losses");
        let pointers: Vec<&str> = outcome
            .losses
            .iter()
            .map(|loss| loss.pointer.as_str())
            .collect();
        assert_eq!(
            pointers,
            vec!["?extra.foo", "?sni", "?alpn", "?insecure"],
            "{:?}",
            outcome.losses
        );
        let insecure = outcome
            .losses
            .iter()
            .find(|loss| loss.pointer == "?insecure")
            .expect("insecure reported");
        assert_eq!(insecure.severity, LossSeverity::Lossy);
        assert!(insecure.reason.contains("certificate validation"));
        let sni = outcome
            .losses
            .iter()
            .find(|loss| loss.pointer == "?sni")
            .expect("sni reported");
        assert_eq!(sni.severity, LossSeverity::Ignored);
        assert!(outcome.config.outbounds[0].tls.is_none());
        assert_eq!(
            outcome.config.outbounds[0]
                .transport
                .as_ref()
                .and_then(|transport| transport.x_padding_bytes.as_deref()),
            Some("1-2")
        );
    }

    #[test]
    fn brackets_surround_ipv6_hosts_and_vision_flow_is_accepted_without_loss() {
        let outcome = import_share_link(
            "vless://00112233-4455-6677-8899-aabbccddeeff@[2001:db8::1]:443?flow=xtls-rprx-vision&security=tls",
        )
        .expect("imports");
        let outbound = &outcome.config.outbounds[0];
        assert_eq!(outbound.server.as_deref(), Some("2001:db8::1"));
        assert_eq!(outbound.flow.as_deref(), Some("xtls-rprx-vision"));
        assert!(outcome.losses.is_empty(), "{:?}", outcome.losses);
        let link = export_vless_link(&outcome.config, &outcome.tag).expect("exports");
        assert!(link.contains("@[2001:db8::1]:443?"), "{link}");
    }

    #[test]
    fn vless_share_links_preserve_xudp_and_the_udp443_flow() {
        let link = "vless://00112233-4455-6677-8899-aabbccddeeff@example.com:443?security=tls&packetEncoding=xudp&flow=xtls-rprx-vision-udp443";
        let imported = import_share_link(link).expect("import");
        let exported = export_vless_link(&imported.config, &imported.tag).expect("export");
        let restored = import_share_link(&exported).expect("reimport");
        let outbound = &restored.config.outbounds[0];
        assert_eq!(outbound.packet_encoding, Some(VlessPacketEncoding::Xudp));
        assert_eq!(outbound.flow.as_deref(), Some("xtls-rprx-vision-udp443"));
        assert!(restored.losses.is_empty());
        assert!(matches!(
            import_share_link(&link.replace("packetEncoding=xudp", "packetEncoding=packetaddr")),
            Err(ImportError::UnsupportedPacketEncoding)
        ));
    }

    #[test]
    fn export_reports_missing_outbounds_and_fields() {
        let outcome = import_share_link(&fixture_link()).expect("imports");
        assert_eq!(
            export_vless_link(&outcome.config, "missing"),
            Err(ImportError::UnknownOutbound("missing".to_string()))
        );
        let mut config = outcome.config;
        config.outbounds[0].uuid = None;
        assert_eq!(
            export_vless_link(&config, "goal-profile"),
            Err(ImportError::MissingField {
                tag: "goal-profile".to_string(),
                field: "uuid"
            })
        );
        config.outbounds[0].kind = OutboundKind::Trojan;
        assert_eq!(
            export_vless_link(&config, "goal-profile"),
            Err(ImportError::NotVless("goal-profile".to_string()))
        );
    }
    #[test]
    fn pinned_tls_share_links_preserve_the_fingerprint_and_refuse_incompatible_modes() {
        let pin = "A1".repeat(32);
        for base in [
            "vless://00112233-4455-6677-8899-aabbccddeeff@server.example:443",
            "trojan://synthetic@server.example:443",
        ] {
            let link = format!("{base}?security=tls&sni=server.example&certificate_sha256={pin}");
            let imported = import_share_link(&link).expect("pinned TLS link");
            assert!(imported.losses.is_empty());
            let exported =
                export_share_link(&imported.config, &imported.tag).expect("pinned TLS export");
            let restored = import_share_link(&exported).expect("pinned TLS reimport");
            let tls = restored.config.outbounds[0]
                .tls
                .as_ref()
                .expect("TLS settings");
            assert_eq!(tls.certificate_sha256.as_deref(), Some(pin.as_str()));
            assert!(import_share_link(&link.replace("security=tls", "security=none")).is_err());
            assert!(import_share_link(&link.replace("security=tls", "security=reality")).is_err());
            assert!(import_share_link(&link.replace(&pin, "abcd")).is_err());
        }
    }

    #[test]
    fn compatibility_share_links_round_trip_with_structured_losses() {
        let raw = include_str!("../../../tests/fixtures/share-links/schemes.json");
        let fixture: serde_json::Value = serde_json::from_str(raw).expect("fixture JSON");
        let cases = fixture["cases"].as_array().expect("cases");
        for case in cases {
            let name = case["name"].as_str().expect("name");
            let link = case["link"].as_str().expect("link");
            let outcome = import_share_link(link).unwrap_or_else(|error| {
                panic!("case {name} failed to import: {error}");
            });
            assert_eq!(case["tag"], outcome.tag, "case {name}: tag");
            assert_eq!(
                case["kind"],
                outcome.config.outbounds[0].kind.kind_to_string(),
                "case {name}: kind"
            );
            let losses: Vec<serde_json::Value> = outcome
                .losses
                .iter()
                .map(|loss| serde_json::to_value(loss).expect("loss json"))
                .collect();
            let expected_losses = case["losses"].as_array().expect("losses");
            assert_eq!(&losses, expected_losses, "case {name}: loss snapshot");
            let exported = export_share_link(&outcome.config, &outcome.tag).expect("exports link");
            let second = import_share_link(&exported)
                .unwrap_or_else(|error| panic!("case {name}: reimport failed: {error}"));
            assert_eq!(
                second.config, outcome.config,
                "case {name}: fixed point config"
            );
            assert_eq!(second.tag, outcome.tag, "case {name}: fixed point tag");
            assert!(
                second.losses.is_empty(),
                "case {name}: re-export adds no losses: {:?}",
                second.losses
            );
            assert_eq!(
                export_share_link(&second.config, &second.tag).expect("exports again"),
                exported,
                "case {name}: export fixed point"
            );
        }
    }
}
