//! Parse encrypted upstream endpoint addresses without resolving or connecting to a host.

use crate::DnsError;
use std::net::Ipv6Addr;

/// A DoT or DoH upstream address.
pub struct EncryptedDnsEndpoint {
    /// Resolver hostname or IP address, without IPv6 brackets.
    pub host: String,
    /// TCP port to dial.
    pub port: u16,
    /// HTTP request path for DoH, or no path for DoT.
    pub path: Option<String>,
}

/// Parse a DoT or DoH endpoint, or return no match for another scheme.
///
/// # Errors
///
/// Returns an error for an invalid endpoint with an encrypted DNS scheme.
pub fn parse_encrypted_endpoint(address: &str) -> Result<Option<EncryptedDnsEndpoint>, DnsError> {
    let (host, port, path) = if let Some(rest) = address.strip_prefix("tls://") {
        let (host, port) = parse_host_port(rest, 853, "tls://")?;
        (host, port, None)
    } else if let Some(rest) = address.strip_prefix("https://") {
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = parse_host_port(authority, 443, "https://")?;
        let path = if path.is_empty() {
            "/dns-query".to_string()
        } else {
            format!("/{path}")
        };
        if path.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
            return Err(DnsError::Upstream(
                "DoH resolver path contains invalid characters".to_string(),
            ));
        }
        (host, port, Some(path))
    } else {
        return Ok(None);
    };
    Ok(Some(EncryptedDnsEndpoint { host, port, path }))
}

fn parse_host_port(
    authority: &str,
    default_port: u16,
    scheme: &str,
) -> Result<(String, u16), DnsError> {
    let authority = authority.trim();
    if authority.is_empty()
        || authority
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        || authority
            .bytes()
            .any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@'))
    {
        return Err(DnsError::Upstream(format!(
            "invalid {scheme} resolver host"
        )));
    }
    let (host, port_text) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(DnsError::Upstream(format!(
                "invalid IPv6 {scheme} resolver host"
            )));
        };
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(DnsError::Upstream(format!(
                "invalid IPv6 {scheme} resolver host"
            )));
        }
        let port_text = match tail.strip_prefix(':') {
            Some(port) => Some(port),
            None if tail.is_empty() => None,
            None => {
                return Err(DnsError::Upstream(format!(
                    "invalid {scheme} resolver port"
                )));
            }
        };
        (host.to_string(), port_text)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host.to_string(), Some(port))
    } else {
        (authority.to_string(), None)
    };
    if host.is_empty() {
        return Err(DnsError::Upstream(format!(
            "invalid {scheme} resolver host"
        )));
    }
    let port = match port_text {
        Some(text) => text
            .parse::<u16>()
            .map_err(|_| DnsError::Upstream(format!("invalid {scheme} resolver port `{text}`")))?,
        None => default_port,
    };
    if port == 0 {
        return Err(DnsError::Upstream(format!(
            "{scheme} resolver port is zero"
        )));
    }
    Ok((host, port))
}
