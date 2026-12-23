//! Local DNS resolver used behind the helper's port-level capture redirect.
//!
//! Queries delivered to loopback by the nftables DNAT rule are parsed, run through the shared
//! `ordonnanz-dns` pipeline (split rules, cache, policy, FakeIP) and sent to the selected
//! upstream over a marked UDP socket. The mark keeps the helper's DNAT chain from redirecting
//! the resolver's own upstream query back into itself while policy routing still sends it to
//! the tunnel table instead of the physical path.
//!
//! Invariants: every query gets one bounded response; malformed packets never panic; no query
//! is answered from the system resolver; the local listener binds loopback only.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ordonnanz_core::{Host, Target};
use ordonnanz_dns::{DnsError, Pipeline, Question, RecordType, Server, Upstream, UpstreamAnswer};
use ordonnanz_transport::xhttp::ChunkedDecoder;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

/// Firewall mark for the resolver's upstream sockets; the capture DNAT chain returns it.
pub const DNS_UPSTREAM_MARK: u32 = 4243;

/// Largest DNS message accepted from a client or upstream.
pub const MAX_DNS_MESSAGE: usize = 4096;

/// DNS wire-format failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsWireError {
    /// The packet does not contain a complete DNS header.
    #[error("truncated DNS header")]
    TruncatedHeader,
    /// The packet is a response rather than a query.
    #[error("packet is not a query")]
    NotQuery,
    /// The query does not carry exactly one question.
    #[error("expected exactly one question")]
    QuestionCount,
    /// A label or pointer is malformed or out of bounds.
    #[error("malformed DNS name")]
    MalformedName,
    /// The question class is not IN.
    #[error("unsupported question class")]
    UnsupportedClass,
    /// The record type is not A or AAAA yet.
    #[error("unsupported record type {0}")]
    UnsupportedType(u16),
    /// The question section is truncated.
    #[error("truncated DNS question")]
    TruncatedQuestion,
    /// An upstream answer is malformed.
    #[error("malformed upstream response: {0}")]
    MalformedResponse(&'static str),
}

/// A parsed client question with the offset just past its question section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedQuery {
    /// Transaction identifier.
    pub id: u16,
    /// Requested name and type.
    pub question: Question,
    /// Offset where the answer section starts.
    pub question_end: usize,
}

/// Parse one DNS query packet.
///
/// # Errors
///
/// Returns [`DnsWireError`] for a truncated, malformed or unsupported query.
pub fn parse_query(packet: &[u8]) -> Result<ParsedQuery, DnsWireError> {
    if packet.len() < 12 {
        return Err(DnsWireError::TruncatedHeader);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 != 0 {
        return Err(DnsWireError::NotQuery);
    }
    let questions = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if questions != 1 {
        return Err(DnsWireError::QuestionCount);
    }
    let (name, mut cursor) = read_name(packet, 12)?;
    if cursor + 4 > packet.len() {
        return Err(DnsWireError::TruncatedQuestion);
    }
    let qtype = u16::from_be_bytes([packet[cursor], packet[cursor + 1]]);
    let qclass = u16::from_be_bytes([packet[cursor + 2], packet[cursor + 3]]);
    cursor += 4;
    if qclass != 1 {
        return Err(DnsWireError::UnsupportedClass);
    }
    let record_type = match qtype {
        1 => RecordType::A,
        28 => RecordType::Aaaa,
        other => return Err(DnsWireError::UnsupportedType(other)),
    };
    Ok(ParsedQuery {
        id,
        question: Question {
            name,
            qtype: record_type,
        },
        question_end: cursor,
    })
}

fn read_name(packet: &[u8], start: usize) -> Result<(String, usize), DnsWireError> {
    let mut labels = Vec::new();
    let mut position = start;
    let mut consumed = None;
    let mut jumps = 0_usize;
    loop {
        let Some(byte) = packet.get(position).copied() else {
            return Err(DnsWireError::MalformedName);
        };
        if byte == 0 {
            if consumed.is_none() {
                consumed = Some(position + 1);
            }
            break;
        }
        if byte & 0xC0 == 0xC0 {
            let Some(next) = packet.get(position + 1).copied() else {
                return Err(DnsWireError::MalformedName);
            };
            if consumed.is_none() {
                consumed = Some(position + 2);
            }
            position = (usize::from(byte & 0x3F) << 8) | usize::from(next);
            jumps += 1;
            if jumps > 64 {
                return Err(DnsWireError::MalformedName);
            }
            continue;
        }
        if byte & 0xC0 != 0 {
            return Err(DnsWireError::MalformedName);
        }
        let length = usize::from(byte);
        if length == 0 || length > 63 {
            return Err(DnsWireError::MalformedName);
        }
        let label_start = position + 1;
        let label_end = label_start + length;
        let Some(label) = packet.get(label_start..label_end) else {
            return Err(DnsWireError::MalformedName);
        };
        let text = std::str::from_utf8(label).map_err(|_| DnsWireError::MalformedName)?;
        if text.is_empty()
            || text
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b'.')
        {
            return Err(DnsWireError::MalformedName);
        }
        labels.push(text.to_ascii_lowercase());
        position = label_end;
    }
    let end = consumed.ok_or(DnsWireError::MalformedName)?;
    if labels.is_empty() {
        return Err(DnsWireError::MalformedName);
    }
    Ok((labels.join("."), end))
}

/// Encode a response carrying `answers` for the query's question.
pub fn encode_response(
    query: &[u8],
    question_end: usize,
    answers: &[IpAddr],
    ttl: u32,
    rcode: u8,
) -> Vec<u8> {
    let id = if query.len() >= 2 {
        u16::from_be_bytes([query[0], query[1]])
    } else {
        0
    };
    let request_flags = if query.len() >= 4 {
        u16::from_be_bytes([query[2], query[3]])
    } else {
        0
    };
    let flags = 0x8000 | (request_flags & 0x0100) | 0x0080 | u16::from(rcode & 0x0F);
    let valid_answers: Vec<IpAddr> = if rcode == 0 {
        answers.to_vec()
    } else {
        Vec::new()
    };
    let mut response = Vec::with_capacity(question_end.max(12) + valid_answers.len() * 28);
    response.extend_from_slice(&id.to_be_bytes());
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&(valid_answers.len() as u16).to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    if query.len() >= 12 && question_end >= 12 && question_end <= query.len() {
        response.extend_from_slice(&query[12..question_end]);
    }
    for answer in valid_answers {
        response.extend_from_slice(&[0xC0, 0x0C]);
        match answer {
            IpAddr::V4(address) => {
                response.extend_from_slice(&1_u16.to_be_bytes());
                response.extend_from_slice(&1_u16.to_be_bytes());
                response.extend_from_slice(&ttl.to_be_bytes());
                response.extend_from_slice(&4_u16.to_be_bytes());
                response.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                response.extend_from_slice(&28_u16.to_be_bytes());
                response.extend_from_slice(&1_u16.to_be_bytes());
                response.extend_from_slice(&ttl.to_be_bytes());
                response.extend_from_slice(&16_u16.to_be_bytes());
                response.extend_from_slice(&address.octets());
            }
        }
    }
    response
}

fn error_response(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let flags = 0x8000
        | (u16::from_be_bytes([query[2], query[3]]) & 0x0100)
        | 0x0080
        | u16::from(rcode & 0x0F);
    let mut response = Vec::with_capacity(12);
    response.extend_from_slice(&query[0..2]);
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    Some(response)
}

fn encode_query(id: u16, question: &Question) -> Result<Vec<u8>, DnsWireError> {
    let name = question.name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return Err(DnsWireError::MalformedName);
    }
    let mut query = Vec::with_capacity(12 + name.len() + 6);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&0x0100_u16.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query.extend_from_slice(&0_u16.to_be_bytes());
    query.extend_from_slice(&0_u16.to_be_bytes());
    query.extend_from_slice(&0_u16.to_be_bytes());
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsWireError::MalformedName);
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    let qtype = match question.qtype {
        RecordType::A => 1_u16,
        RecordType::Aaaa => 28_u16,
    };
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    Ok(query)
}

fn parse_upstream_response(
    packet: &[u8],
    id: u16,
    qtype: RecordType,
) -> Result<UpstreamAnswer, DnsWireError> {
    if packet.len() < 12 {
        return Err(DnsWireError::MalformedResponse("truncated header"));
    }
    if u16::from_be_bytes([packet[0], packet[1]]) != id {
        return Err(DnsWireError::MalformedResponse("transaction id mismatch"));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(DnsWireError::MalformedResponse("response bit is clear"));
    }
    if flags & 0x000F != 0 {
        return Err(DnsWireError::MalformedResponse(
            "upstream returned an error rcode",
        ));
    }
    let questions = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let answers = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    let mut cursor = 12_usize;
    for _ in 0..questions {
        let (_, next) = read_name(packet, cursor)?;
        cursor = next + 4;
        if cursor > packet.len() {
            return Err(DnsWireError::MalformedResponse("truncated question"));
        }
    }
    let mut addresses = Vec::new();
    let mut cnames = Vec::new();
    let mut ttl = u32::MAX;
    for _ in 0..answers {
        let (_, next) = read_name(packet, cursor)?;
        if next + 10 > packet.len() {
            return Err(DnsWireError::MalformedResponse("truncated record"));
        }
        let record_type = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let class = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        let record_ttl = u32::from_be_bytes([
            packet[next + 4],
            packet[next + 5],
            packet[next + 6],
            packet[next + 7],
        ]);
        let rdlength = usize::from(u16::from_be_bytes([packet[next + 8], packet[next + 9]]));
        let data_start = next + 10;
        let data_end = data_start + rdlength;
        if data_end > packet.len() {
            return Err(DnsWireError::MalformedResponse("truncated record data"));
        }
        if class == 1 {
            match (record_type, qtype) {
                (1, RecordType::A) if rdlength == 4 => {
                    addresses.push(IpAddr::V4(Ipv4Addr::new(
                        packet[data_start],
                        packet[data_start + 1],
                        packet[data_start + 2],
                        packet[data_start + 3],
                    )));
                    ttl = ttl.min(record_ttl);
                }
                (28, RecordType::Aaaa) if rdlength == 16 => {
                    let mut octets = [0_u8; 16];
                    octets.copy_from_slice(&packet[data_start..data_end]);
                    addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
                    ttl = ttl.min(record_ttl);
                }
                (5, _) => {
                    if let Ok((target, _)) = read_name(packet, data_start) {
                        cnames.push(target);
                    }
                }
                _ => {}
            }
        }
        cursor = data_end;
    }
    Ok(UpstreamAnswer {
        addresses,
        ttl: if ttl == u32::MAX { 60 } else { ttl },
        cnames,
    })
}

fn parse_udp_server(address: &str) -> Result<SocketAddr, DnsError> {
    let rest = if let Some(rest) = address.strip_prefix("udp://") {
        rest
    } else if address.contains("://") {
        return Err(DnsError::Upstream(format!(
            "resolver scheme in `{address}` is not supported on the physical path"
        )));
    } else {
        address
    };
    let mut addresses = rest
        .to_socket_addrs()
        .map_err(|error| DnsError::Upstream(error.to_string()))?;
    addresses
        .next()
        .ok_or_else(|| DnsError::Upstream("resolver resolved to no address".to_string()))
}

/// Parsed DoH endpoint: host, port and request path.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DohEndpoint {
    host: String,
    port: u16,
    path: String,
}

/// Parsed resolver endpoint used by the tunneled DNS upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DnsEndpoint {
    /// Plain UDP DNS over a VLESS UDP association.
    Udp(SocketAddr),
    /// DNS-over-TLS over a VLESS TCP stream, default port 853.
    Dot { host: String, port: u16 },
    /// DNS-over-HTTPS over a VLESS TCP stream, default port 443.
    Doh(DohEndpoint),
}

fn parse_dns_endpoint(address: &str) -> Result<DnsEndpoint, DnsError> {
    let address = address.trim();
    if address.is_empty() {
        return Err(DnsError::Upstream("resolver address is empty".to_string()));
    }
    if let Some(endpoint) = ordonnanz_dns::parse_encrypted_endpoint(address)? {
        let ordonnanz_dns::EncryptedDnsEndpoint { host, port, path } = endpoint;
        return Ok(match path {
            Some(path) => DnsEndpoint::Doh(DohEndpoint { host, port, path }),
            None => DnsEndpoint::Dot { host, port },
        });
    }
    if address.starts_with("udp://") {
        return parse_udp_server(address).map(DnsEndpoint::Udp);
    }
    if address.contains("://") {
        return Err(DnsError::Upstream(format!(
            "resolver scheme in `{address}` is not supported; use udp://, tls:// or https://"
        )));
    }
    parse_udp_server(address).map(DnsEndpoint::Udp)
}

fn encrypted_dns_tls_config(doh: bool) -> Result<Arc<rustls::ClientConfig>, DnsError> {
    crate::outbound::system_tls_config(doh).map_err(DnsError::Upstream)
}

fn dns_target(host: &str, port: u16) -> Result<Target, DnsError> {
    let host = if let Ok(address) = host.parse::<IpAddr>() {
        match address {
            IpAddr::V4(value) => Host::Ipv4(value),
            IpAddr::V6(value) => Host::Ipv6(value),
        }
    } else {
        Host::Domain(host.to_string())
    };
    Ok(Target::new(host, port))
}

fn host_header(host: &str, port: u16) -> String {
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    }
}

async fn exchange_dot<S>(
    stream: S,
    tls_config: Arc<rustls::ClientConfig>,
    host: &str,
    id: u16,
    qtype: RecordType,
    query: &[u8],
) -> Result<UpstreamAnswer, DnsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_name =
        rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|error| {
            DnsError::Upstream(format!("invalid DoT server name `{host}`: {error}"))
        })?;
    let mut stream = TlsConnector::from(tls_config)
        .connect(server_name, stream)
        .await
        .map_err(|error| DnsError::Upstream(format!("DoT TLS handshake failed: {error}")))?;
    let length = u16::try_from(query.len())
        .map_err(|_| DnsError::Upstream("DNS query is too large for DoT".to_string()))?;
    stream
        .write_all(&length.to_be_bytes())
        .await
        .map_err(|error| DnsError::Upstream(format!("DoT write failed: {error}")))?;
    stream
        .write_all(query)
        .await
        .map_err(|error| DnsError::Upstream(format!("DoT write failed: {error}")))?;
    stream
        .flush()
        .await
        .map_err(|error| DnsError::Upstream(format!("DoT flush failed: {error}")))?;
    let mut length = [0_u8; 2];
    stream
        .read_exact(&mut length)
        .await
        .map_err(|error| DnsError::Upstream(format!("DoT read failed: {error}")))?;
    let size = usize::from(u16::from_be_bytes(length));
    if size == 0 || size > MAX_DNS_MESSAGE {
        return Err(DnsError::Upstream(format!(
            "DoT response length {size} is outside 1..={MAX_DNS_MESSAGE}"
        )));
    }
    let mut response = vec![0_u8; size];
    stream
        .read_exact(&mut response)
        .await
        .map_err(|error| DnsError::Upstream(format!("DoT read failed: {error}")))?;
    parse_upstream_response(&response, id, qtype)
        .map_err(|error| DnsError::Upstream(format!("malformed DoT response: {error}")))
}

async fn exchange_doh<S>(
    stream: S,
    tls_config: Arc<rustls::ClientConfig>,
    endpoint: &DohEndpoint,
    id: u16,
    qtype: RecordType,
    query: &[u8],
) -> Result<UpstreamAnswer, DnsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let host = endpoint.host.as_str();
    let server_name =
        rustls::pki_types::ServerName::try_from(endpoint.host.clone()).map_err(|error| {
            DnsError::Upstream(format!("invalid DoH server name `{host}`: {error}"))
        })?;
    let mut stream = TlsConnector::from(tls_config)
        .connect(server_name, stream)
        .await
        .map_err(|error| DnsError::Upstream(format!("DoH TLS handshake failed: {error}")))?;
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nUser-Agent: ordonnanz\r\nConnection: close\r\n\r\n",
        endpoint.path,
        host_header(host, endpoint.port),
        query.len()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| DnsError::Upstream(format!("DoH write failed: {error}")))?;
    stream
        .write_all(query)
        .await
        .map_err(|error| DnsError::Upstream(format!("DoH write failed: {error}")))?;
    stream
        .flush()
        .await
        .map_err(|error| DnsError::Upstream(format!("DoH flush failed: {error}")))?;
    let body = read_doh_response_body(&mut stream).await?;
    parse_upstream_response(&body, id, qtype)
        .map_err(|error| DnsError::Upstream(format!("malformed DoH response: {error}")))
}

async fn read_doh_response_body<R>(reader: &mut R) -> Result<Vec<u8>, DnsError>
where
    R: AsyncRead + Unpin,
{
    const MAX_HEAD: usize = 16 * 1024;
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 2048];
    let header_end = loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if buffer.len() > MAX_HEAD {
            return Err(DnsError::Upstream(
                "DoH response head exceeds 16 KiB".to_string(),
            ));
        }
        let read = reader
            .read(&mut chunk)
            .await
            .map_err(|error| DnsError::Upstream(format!("DoH read failed: {error}")))?;
        if read == 0 {
            return Err(DnsError::Upstream(
                "DoH server closed before sending response headers".to_string(),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    if header_end > MAX_HEAD {
        return Err(DnsError::Upstream(
            "DoH response head exceeds 16 KiB".to_string(),
        ));
    }
    let head = std::str::from_utf8(&buffer[..header_end - 4])
        .map_err(|_| DnsError::Upstream("DoH response head is not UTF-8".to_string()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or_default();
    let status = status_parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| DnsError::Upstream("malformed DoH status line".to_string()))?;
    if !version.starts_with("HTTP/1.") || status != 200 {
        return Err(DnsError::Upstream(format!(
            "DoH server returned HTTP status {status}"
        )));
    }
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            content_length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| DnsError::Upstream("invalid DoH Content-Length".to_string()))?,
            );
        }
        if name == "transfer-encoding"
            && value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        }
    }
    let mut body = buffer.split_off(header_end);
    if chunked {
        let mut decoder = ChunkedDecoder::new();
        let mut decoded = decoder
            .push(&body)
            .map_err(|error| DnsError::Upstream(format!("malformed DoH chunked body: {error}")))?;
        if decoded.len() > MAX_DNS_MESSAGE {
            return Err(DnsError::Upstream(
                "DoH response exceeds the DNS message size limit".to_string(),
            ));
        }
        while !decoder.is_finished() {
            let read = reader
                .read(&mut chunk)
                .await
                .map_err(|error| DnsError::Upstream(format!("DoH read failed: {error}")))?;
            if read == 0 {
                return Err(DnsError::Upstream(
                    "DoH server closed mid-chunked response".to_string(),
                ));
            }
            let part = decoder.push(&chunk[..read]).map_err(|error| {
                DnsError::Upstream(format!("malformed DoH chunked body: {error}"))
            })?;
            decoded.extend_from_slice(&part);
            if decoded.len() > MAX_DNS_MESSAGE {
                return Err(DnsError::Upstream(
                    "DoH response exceeds the DNS message size limit".to_string(),
                ));
            }
        }
        if decoded.is_empty() {
            return Err(DnsError::Upstream("DoH response body is empty".to_string()));
        }
        return Ok(decoded);
    }
    if let Some(length) = content_length {
        if length == 0 || length > MAX_DNS_MESSAGE {
            return Err(DnsError::Upstream(format!(
                "DoH response length {length} is outside 1..={MAX_DNS_MESSAGE}"
            )));
        }
        if body.len() > length {
            body.truncate(length);
        }
        while body.len() < length {
            let read = reader
                .read(&mut chunk)
                .await
                .map_err(|error| DnsError::Upstream(format!("DoH read failed: {error}")))?;
            if read == 0 {
                return Err(DnsError::Upstream(
                    "DoH response body is truncated".to_string(),
                ));
            }
            let remaining = length - body.len();
            let take = remaining.min(read);
            body.extend_from_slice(&chunk[..take]);
        }
        return Ok(body);
    }
    if body.len() > MAX_DNS_MESSAGE {
        return Err(DnsError::Upstream(
            "DoH response exceeds the DNS message size limit".to_string(),
        ));
    }
    loop {
        let read = reader
            .read(&mut chunk)
            .await
            .map_err(|error| DnsError::Upstream(format!("DoH read failed: {error}")))?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
        if body.len() > MAX_DNS_MESSAGE {
            return Err(DnsError::Upstream(
                "DoH response exceeds the DNS message size limit".to_string(),
            ));
        }
    }
    if body.is_empty() {
        Err(DnsError::Upstream("DoH response body is empty".to_string()))
    } else {
        Ok(body)
    }
}

fn mark_udp_socket(socket: &UdpSocket, mark: u32) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        ordonnanz_transport::apply_socket_mark(socket.as_raw_fd(), mark)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, mark);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "socket marks are only implemented on Linux",
        ))
    }
}

/// The upstream transport for the local resolver: one UDP exchange per query.
#[derive(Debug, Clone)]
pub struct UdpUpstream {
    timeout: Duration,
    mark: Option<u32>,
}

impl UdpUpstream {
    /// Build an upstream with a per-query timeout and an optional Linux firewall mark.
    pub fn new(timeout: Duration, mark: Option<u32>) -> Self {
        Self { timeout, mark }
    }
}

impl UdpUpstream {
    /// Exchange a query on an already bound UDP socket reserved for this resolver.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket, exchange or DNS response is invalid.
    pub fn query_bound(
        &self,
        socket: &UdpSocket,
        address: SocketAddr,
        question: &Question,
    ) -> Result<UpstreamAnswer, DnsError> {
        if let Some(mark) = self.mark {
            mark_udp_socket(socket, mark).map_err(|error| DnsError::Upstream(error.to_string()))?;
        }
        socket
            .set_read_timeout(Some(self.timeout))
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        socket
            .set_write_timeout(Some(self.timeout))
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        let id = next_transaction();
        let query =
            encode_query(id, question).map_err(|error| DnsError::Upstream(error.to_string()))?;
        socket
            .connect(address)
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        socket
            .send(&query)
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        let mut buffer = [0_u8; MAX_DNS_MESSAGE];
        let length = socket
            .recv(&mut buffer)
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        parse_upstream_response(&buffer[..length], id, question.qtype)
            .map_err(|error| DnsError::Upstream(error.to_string()))
    }
}

impl Upstream for UdpUpstream {
    fn query(&self, server: &Server, question: &Question) -> Result<UpstreamAnswer, DnsError> {
        let address = parse_udp_server(&server.address)?;
        let bind_address = if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket =
            UdpSocket::bind(bind_address).map_err(|error| DnsError::Upstream(error.to_string()))?;
        self.query_bound(&socket, address, question)
    }

    fn bootstrap(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        let addresses = (host, 0)
            .to_socket_addrs()
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        let resolved: Vec<IpAddr> = addresses.map(|address| address.ip()).collect();
        if resolved.is_empty() {
            Err(DnsError::Upstream(format!(
                "bootstrap resolved no address for {host}"
            )))
        } else {
            Ok(resolved)
        }
    }
}

/// A DNS upstream that carries each query through the configured VLESS outbound: plain
/// `udp://` queries use a VLESS UDP association, `tls://` queries use DNS-over-TLS and
/// `https://` queries use DNS-over-HTTPS, both over VLESS TCP streams. Vision carries
/// plain UDP DNS through XUDP when the profile and server permit it.
pub struct OutboundDnsUpstream {
    config: crate::connector::OutboundConfig,
    timeout: Duration,
    handle: tokio::runtime::Handle,
}

impl OutboundDnsUpstream {
    /// Build a tunneled upstream with a per-query timeout and a runtime handle for the
    /// blocking [`Upstream::query`] entry point.
    pub fn new(
        config: crate::connector::OutboundConfig,
        timeout: Duration,
        handle: tokio::runtime::Handle,
    ) -> Self {
        Self {
            config,
            timeout,
            handle,
        }
    }
}

impl OutboundDnsUpstream {
    fn query_with_config(
        &self,
        server: &Server,
        question: &Question,
        config: crate::connector::OutboundConfig,
    ) -> Result<UpstreamAnswer, DnsError> {
        let endpoint = parse_dns_endpoint(&server.address)?;
        let id = next_transaction();
        let query =
            encode_query(id, question).map_err(|error| DnsError::Upstream(error.to_string()))?;
        let qtype = question.qtype;
        let timeout = self.timeout;
        match endpoint {
            DnsEndpoint::Udp(address) => {
                let host = match address.ip() {
                    IpAddr::V4(value) => Host::Ipv4(value),
                    IpAddr::V6(value) => Host::Ipv6(value),
                };
                let target = Target::new(host, address.port());
                self.handle.block_on(async move {
                    let exchange = async {
                        let mut client = crate::connector::connect_outbound_udp(&config, target)
                            .await
                            .map_err(|error| DnsError::Upstream(error.to_string()))?;
                        client
                            .send(&query)
                            .await
                            .map_err(|error| DnsError::Upstream(error.to_string()))?;
                        let response = client
                            .recv()
                            .await
                            .map_err(|error| DnsError::Upstream(error.to_string()))?;
                        parse_upstream_response(&response, id, qtype)
                            .map_err(|error| DnsError::Upstream(error.to_string()))
                    };
                    tokio::time::timeout(timeout, exchange).await.map_err(|_| {
                        DnsError::Upstream("tunneled DNS query timed out".to_string())
                    })?
                })
            }
            DnsEndpoint::Dot { host, port } => self.handle.block_on(async move {
                let exchange = async {
                    let target = dns_target(&host, port)?;
                    let stream = crate::connector::connect_outbound(&config, target)
                        .await
                        .map_err(|error| DnsError::Upstream(error.to_string()))?;
                    let tls_config = encrypted_dns_tls_config(false)?;
                    exchange_dot(stream, tls_config, &host, id, qtype, &query).await
                };
                tokio::time::timeout(timeout, exchange)
                    .await
                    .map_err(|_| DnsError::Upstream("encrypted DNS query timed out".to_string()))?
            }),
            DnsEndpoint::Doh(endpoint) => self.handle.block_on(async move {
                let exchange = async {
                    let target = dns_target(&endpoint.host, endpoint.port)?;
                    let stream = crate::connector::connect_outbound(&config, target)
                        .await
                        .map_err(|error| DnsError::Upstream(error.to_string()))?;
                    let tls_config = encrypted_dns_tls_config(true)?;
                    exchange_doh(stream, tls_config, &endpoint, id, qtype, &query).await
                };
                tokio::time::timeout(timeout, exchange)
                    .await
                    .map_err(|_| DnsError::Upstream("encrypted DNS query timed out".to_string()))?
            }),
        }
    }
}

impl Upstream for OutboundDnsUpstream {
    fn query(&self, server: &Server, question: &Question) -> Result<UpstreamAnswer, DnsError> {
        self.query_with_config(server, question, self.config.clone())
    }

    fn bootstrap(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        let addresses = (host, 0)
            .to_socket_addrs()
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        let resolved: Vec<IpAddr> = addresses.map(|address| address.ip()).collect();
        if resolved.is_empty() {
            Err(DnsError::Upstream(format!(
                "bootstrap resolved no address for {host}"
            )))
        } else {
            Ok(resolved)
        }
    }
}

/// Probe one encrypted DNS endpoint through `outbound` with a fixed A query.
///
/// Returns the elapsed time on a valid DNS answer or the failure detail. Used by the daemon
/// to report which public DoH/DoT resolvers currently work.
///
/// # Errors
///
/// Returns [`DnsError`] when the endpoint is unsupported, the tunnel connection fails, TLS
/// verification fails or the resolver returns no usable answer.
pub fn probe_encrypted_dns_endpoint(
    outbound: &crate::connector::OutboundConfig,
    endpoint: &str,
    timeout: Duration,
) -> Result<Duration, DnsError> {
    let endpoint = parse_dns_endpoint(endpoint)?;
    if matches!(endpoint, DnsEndpoint::Udp(_)) {
        return Err(DnsError::Upstream(
            "encrypted DNS probes require tls:// or https:// endpoints".to_string(),
        ));
    }
    let question = Question {
        name: "example.com".to_string(),
        qtype: RecordType::A,
    };
    let id = next_transaction();
    let query =
        encode_query(id, &question).map_err(|error| DnsError::Upstream(error.to_string()))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| DnsError::Upstream(format!("cannot start probe runtime: {error}")))?;
    let started = std::time::Instant::now();
    let exchange = async {
        match endpoint {
            DnsEndpoint::Udp(_) => unreachable!("rejected above"),
            DnsEndpoint::Dot { host, port } => {
                let target = dns_target(&host, port)?;
                let stream = crate::connector::connect_outbound(outbound, target)
                    .await
                    .map_err(|error| DnsError::Upstream(error.to_string()))?;
                let tls_config = encrypted_dns_tls_config(false)?;
                exchange_dot(stream, tls_config, &host, id, RecordType::A, &query).await
            }
            DnsEndpoint::Doh(endpoint) => {
                let target = dns_target(&endpoint.host, endpoint.port)?;
                let stream = crate::connector::connect_outbound(outbound, target)
                    .await
                    .map_err(|error| DnsError::Upstream(error.to_string()))?;
                let tls_config = encrypted_dns_tls_config(true)?;
                exchange_doh(stream, tls_config, &endpoint, id, RecordType::A, &query).await
            }
        }
    };
    runtime
        .block_on(async { tokio::time::timeout(timeout, exchange).await })
        .map_err(|_| DnsError::Upstream("encrypted DNS probe timed out".to_string()))??;
    Ok(started.elapsed())
}

fn next_transaction() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0x1357);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Binds a local DNS query socket to the physical path for the target's address family.
pub trait LocalDnsBinder: Send + Sync {
    /// Apply interface or mark options to `socket` before it sends to `target`.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Upstream`] when the physical path cannot be selected.
    fn bind(&self, socket: &UdpSocket, target: SocketAddr) -> Result<(), DnsError>;
}

/// A DNS upstream that selects the physical-local or tunneled path per query.
///
/// A server with `address = "local"` (or an explicit `detour = "direct"`) leaves over the
/// physical path; an explicit named detour chooses its connector; a server without a
/// detour follows the destination's routing decision. Local queries use the
/// system resolver servers captured before DNS capture was installed.
pub struct SplitDnsUpstream {
    tunnel: Option<OutboundDnsUpstream>,
    local_servers: Vec<SocketAddr>,
    timeout: Duration,
    runtime: Arc<crate::snapshot::Runtime>,
    binder: Option<Arc<dyn LocalDnsBinder>>,
    mark: Option<u32>,
}

impl SplitDnsUpstream {
    /// Build a split upstream with captured local resolver servers and optional binding.
    pub fn new(
        config: crate::connector::OutboundConfig,
        timeout: Duration,
        handle: tokio::runtime::Handle,
        runtime: Arc<crate::snapshot::Runtime>,
        local_servers: Vec<SocketAddr>,
        binder: Option<Arc<dyn LocalDnsBinder>>,
        mark: Option<u32>,
    ) -> Self {
        Self {
            tunnel: Some(OutboundDnsUpstream::new(config, timeout, handle)),
            local_servers,
            timeout,
            runtime,
            binder,
            mark,
        }
    }

    /// Build a direct-only upstream with no tunnel connector (Optimizer-only mode).
    pub fn new_direct(
        timeout: Duration,
        runtime: Arc<crate::snapshot::Runtime>,
        local_servers: Vec<SocketAddr>,
        binder: Option<Arc<dyn LocalDnsBinder>>,
        mark: Option<u32>,
    ) -> Self {
        Self {
            tunnel: None,
            local_servers,
            timeout,
            runtime,
            binder,
            mark,
        }
    }

    fn path_is_local(server: &Server, route: &str) -> bool {
        server.address.trim() == "local"
            || server
                .detour
                .as_deref()
                .map(str::trim)
                .filter(|tag| !tag.is_empty())
                .map_or(route == "direct", |tag| tag.eq_ignore_ascii_case("direct"))
    }

    fn connector_for(
        &self,
        snapshot: &crate::snapshot::RuntimeSnapshot,
        server: &Server,
        route: &str,
    ) -> Result<crate::connector::OutboundConfig, DnsError> {
        use ordonnanz_route::balancer::Outcome;

        let detour = server
            .detour
            .as_deref()
            .map(str::trim)
            .filter(|tag| !tag.is_empty());
        let target = match detour {
            Some(tag @ ("proxy" | "tunnel"))
                if snapshot.outbound(tag).is_none()
                    && !snapshot.balancers().any(|(name, _)| name == tag) =>
            {
                if route == "direct" {
                    return self.fallback_connector();
                }
                route
            }
            Some(tag) => tag,
            None => route,
        };
        let target = match snapshot.choose_balancer(target) {
            Some(Outcome::Member(member) | Outcome::Fallback(member)) => member,
            Some(Outcome::Unavailable) => return Err(DnsError::Upstream(
                "DNS outbound group has no eligible member; check its health or configure a backup"
                    .to_string(),
            )),
            None => target,
        };
        if target == "reject" {
            return Err(DnsError::Upstream(
                "DNS forwarding was rejected by the routing policy".to_string(),
            ));
        }
        if snapshot.outbound_count() == 0 {
            return self.fallback_connector();
        }
        snapshot.outbound(target).cloned().ok_or_else(|| {
            DnsError::Upstream("DNS route has no configured outbound connector".to_string())
        })
    }

    fn fallback_connector(&self) -> Result<crate::connector::OutboundConfig, DnsError> {
        self.tunnel
            .as_ref()
            .map(|tunnel| tunnel.config.clone())
            .ok_or_else(|| {
                DnsError::Upstream(
                    "a tunneled DNS resolver requires an active VPN connection".to_string(),
                )
            })
    }

    fn query_local(
        &self,
        address: SocketAddr,
        question: &Question,
    ) -> Result<UpstreamAnswer, DnsError> {
        let bind_address = if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket =
            UdpSocket::bind(bind_address).map_err(|error| DnsError::Upstream(error.to_string()))?;
        if let Some(binder) = &self.binder {
            binder.bind(&socket, address)?;
        }
        if let Some(mark) = self.mark {
            mark_udp_socket(&socket, mark)
                .map_err(|error| DnsError::Upstream(error.to_string()))?;
        }
        socket
            .set_read_timeout(Some(self.timeout))
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        socket
            .set_write_timeout(Some(self.timeout))
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        socket
            .connect(address)
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        let id = next_transaction();
        let query =
            encode_query(id, question).map_err(|error| DnsError::Upstream(error.to_string()))?;
        socket
            .send(&query)
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        let mut buffer = [0_u8; MAX_DNS_MESSAGE];
        let length = socket
            .recv(&mut buffer)
            .map_err(|error| DnsError::Upstream(error.to_string()))?;
        parse_upstream_response(&buffer[..length], id, question.qtype)
            .map_err(|error| DnsError::Upstream(error.to_string()))
    }
}

impl SplitDnsUpstream {
    fn query_from_snapshot(
        &self,
        snapshot: &crate::snapshot::RuntimeSnapshot,
        server: &Server,
        question: &Question,
    ) -> Result<UpstreamAnswer, DnsError> {
        let route = snapshot.dns_route_outbound(&question.name);
        if Self::path_is_local(server, &route) {
            let targets: Vec<SocketAddr> = if server.address.trim() == "local" {
                if self.local_servers.is_empty() {
                    return Err(DnsError::Upstream(
                        "system DNS resolver is unavailable for local queries".to_string(),
                    ));
                }
                self.local_servers.clone()
            } else {
                vec![parse_udp_server(&server.address)?]
            };
            let mut last_error = None;
            for target in targets {
                match self.query_local(target, question) {
                    Ok(answer) => return Ok(answer),
                    Err(error) => last_error = Some(error),
                }
            }
            return Err(last_error.unwrap_or_else(|| {
                DnsError::Upstream("no local DNS server returned an answer".to_string())
            }));
        }
        let tunnel = self.tunnel.as_ref().ok_or_else(|| {
            DnsError::Upstream(
                "a tunneled DNS resolver requires an active VPN connection".to_string(),
            )
        })?;
        let connector = self.connector_for(snapshot, server, &route)?;
        tunnel.query_with_config(server, question, connector)
    }
}

impl Upstream for SplitDnsUpstream {
    fn query(&self, server: &Server, question: &Question) -> Result<UpstreamAnswer, DnsError> {
        self.query_from_snapshot(&self.runtime.snapshot(), server, question)
    }

    fn query_at_generation(
        &self,
        server: &Server,
        question: &Question,
        generation: u64,
    ) -> Result<UpstreamAnswer, DnsError> {
        let snapshot = self.runtime.snapshot();
        if snapshot.generation() != generation {
            return Err(DnsError::Upstream(
                "DNS routing changed; retry the query".to_string(),
            ));
        }
        self.query_from_snapshot(&snapshot, server, question)
    }

    fn bootstrap(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        self.tunnel.as_ref().map_or_else(
            || {
                Err(DnsError::Upstream(
                    "tunneled DNS bootstrap is unavailable without a VPN connection".to_string(),
                ))
            },
            |tunnel| tunnel.bootstrap(host),
        )
    }
}

enum ResolverPipeline {
    Fixed(Box<Mutex<Pipeline>>),
    Runtime(Arc<crate::snapshot::Runtime>),
}

/// Callback invoked after a local resolver query succeeds, used to map answer addresses
/// back to the queried hostname and distinguish stale answers for TUN scheduling.
pub type ResolutionObserver = Arc<dyn Fn(&str, &ordonnanz_dns::Resolution) + Send + Sync>;

struct ResolverCore {
    pipeline: ResolverPipeline,
    upstream: Arc<dyn Upstream + Send + Sync>,
    observer: Option<ResolutionObserver>,
    route_split: bool,
}

impl ResolverCore {
    fn resolve(
        &self,
        question: &Question,
        now: u64,
    ) -> Result<ordonnanz_dns::Resolution, DnsError> {
        match &self.pipeline {
            ResolverPipeline::Fixed(pipeline) => {
                let mut pipeline = pipeline.lock().map_err(|_| {
                    DnsError::Upstream("local resolver pipeline lock poisoned".to_string())
                })?;
                pipeline.resolve(question, self.upstream.as_ref(), now)
            }
            ResolverPipeline::Runtime(runtime) => {
                let snapshot = runtime.snapshot();
                if self.route_split {
                    snapshot.resolve_dns_for_route(question, self.upstream.as_ref(), now)
                } else {
                    snapshot.resolve_dns(question, self.upstream.as_ref(), now)
                }
            }
        }
    }

    fn respond(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let parsed = match parse_query(packet) {
            Ok(parsed) => parsed,
            Err(_) => return error_response(packet, 1),
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        match self.resolve(&parsed.question, now) {
            Ok(resolution) => {
                if let Some(observer) = &self.observer {
                    observer(&parsed.question.name, &resolution);
                }
                Some(encode_response(
                    packet,
                    parsed.question_end,
                    &resolution.answers,
                    crate::domain_cache::ANSWER_TTL_SECS,
                    0,
                ))
            }
            Err(error) => match error {
                DnsError::Blocked { kind, .. } | DnsError::BlockedCname { kind, .. } => {
                    if kind == "null_ip" {
                        let null = match parsed.question.qtype {
                            RecordType::A => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                            RecordType::Aaaa => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                        };
                        Some(encode_response(packet, parsed.question_end, &[null], 0, 0))
                    } else {
                        let rcode = if kind == "refused" { 5 } else { 3 };
                        Some(encode_response(packet, parsed.question_end, &[], 0, rcode))
                    }
                }
                _ => Some(encode_response(packet, parsed.question_end, &[], 0, 2)),
            },
        }
    }
}

/// A running local DNS listener bound to loopback with both UDP and TCP.
pub struct LocalResolver {
    port: u16,
    tasks: Vec<JoinHandle<()>>,
}

impl LocalResolver {
    /// The loopback port the helper capture rules should redirect to.
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for LocalResolver {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn bind_pair() -> std::io::Result<(std::net::TcpListener, UdpSocket, u16)> {
    for _ in 0..16 {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = tcp.local_addr()?.port();
        match UdpSocket::bind(("127.0.0.1", port)) {
            Ok(udp) => return Ok((tcp, udp, port)),
            Err(_) => continue,
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        "could not find a loopback port free for both TCP and UDP",
    ))
}

fn bind_pair_preferred(
    preferred: Option<u16>,
) -> std::io::Result<(std::net::TcpListener, UdpSocket, u16)> {
    let Some(port) = preferred.filter(|port| *port != 0) else {
        return bind_pair();
    };
    let tcp = std::net::TcpListener::bind(("127.0.0.1", port))?;
    let udp = UdpSocket::bind(("127.0.0.1", port))?;
    Ok((tcp, udp, port))
}

/// Spawn the local resolver on loopback and return its bound handle.
///
/// Must be called from inside a Tokio runtime. Dropping the handle aborts the listeners.
///
/// # Errors
///
/// Returns an I/O error when loopback listeners cannot be bound or handed to Tokio.
pub fn spawn_local_resolver(
    pipeline: Pipeline,
    upstream: Arc<dyn Upstream + Send + Sync>,
) -> std::io::Result<LocalResolver> {
    spawn_resolver(
        ResolverPipeline::Fixed(Box::new(Mutex::new(pipeline))),
        upstream,
        None,
        false,
        None,
    )
}

/// Spawn the local resolver backed by a hot-swappable runtime snapshot.
///
/// Each query takes the current runtime snapshot, so a failed or successful runtime reload
/// changes DNS answers atomically without rebinding the listeners.
///
/// # Errors
///
/// Returns an I/O error when loopback listeners cannot be bound or handed to Tokio.
pub fn spawn_runtime_resolver(
    runtime: Arc<crate::snapshot::Runtime>,
    upstream: Arc<dyn Upstream + Send + Sync>,
) -> std::io::Result<LocalResolver> {
    spawn_resolver(
        ResolverPipeline::Runtime(runtime),
        upstream,
        None,
        false,
        None,
    )
}

/// Spawn the runtime-backed local resolver with a successful-resolution observer.
///
/// # Errors
///
/// Returns an I/O error when loopback listeners cannot be bound or handed to Tokio.
pub fn spawn_runtime_resolver_with_observer(
    runtime: Arc<crate::snapshot::Runtime>,
    upstream: Arc<dyn Upstream + Send + Sync>,
    observer: ResolutionObserver,
) -> std::io::Result<LocalResolver> {
    spawn_resolver(
        ResolverPipeline::Runtime(runtime),
        upstream,
        Some(observer),
        false,
        None,
    )
}

/// Spawn the runtime-backed resolver with observer on an explicit loopback port.
///
/// Windows NRPT capture always points at `127.0.0.1:53`, so the daemon binds the resolver
/// there; other platforms keep the ephemeral port and redirect with the helper firewall.
///
/// # Errors
///
/// Returns an I/O error when loopback listeners cannot be bound or handed to Tokio.
pub fn spawn_runtime_resolver_on_port_with_observer(
    runtime: Arc<crate::snapshot::Runtime>,
    upstream: Arc<dyn Upstream + Send + Sync>,
    observer: ResolutionObserver,
    port: u16,
) -> std::io::Result<LocalResolver> {
    spawn_resolver(
        ResolverPipeline::Runtime(runtime),
        upstream,
        Some(observer),
        false,
        Some(port),
    )
}

/// Spawn the runtime-backed local resolver with route-aware split DNS selection and an
/// observer used by the macOS TUN helper path.
///
/// # Errors
///
/// Returns an I/O error when loopback listeners cannot be bound or handed to Tokio.
pub fn spawn_runtime_split_resolver_with_observer(
    runtime: Arc<crate::snapshot::Runtime>,
    upstream: Arc<dyn Upstream + Send + Sync>,
    observer: ResolutionObserver,
) -> std::io::Result<LocalResolver> {
    spawn_resolver(
        ResolverPipeline::Runtime(runtime),
        upstream,
        Some(observer),
        true,
        None,
    )
}

/// Spawn the runtime-backed route-aware split resolver on an explicit loopback port.
///
/// Windows NRPT capture always points at `127.0.0.1:53`, so the daemon binds the split
/// resolver there while keeping direct-route names on the local path.
///
/// # Errors
///
/// Returns an I/O error when loopback listeners cannot be bound or handed to Tokio.
pub fn spawn_runtime_split_resolver_on_port_with_observer(
    runtime: Arc<crate::snapshot::Runtime>,
    upstream: Arc<dyn Upstream + Send + Sync>,
    observer: ResolutionObserver,
    port: u16,
) -> std::io::Result<LocalResolver> {
    spawn_resolver(
        ResolverPipeline::Runtime(runtime),
        upstream,
        Some(observer),
        true,
        Some(port),
    )
}

const LOCAL_DNS_IO_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_LOCAL_DNS_MAX_IN_FLIGHT: usize = 64;
const DEFAULT_LOCAL_DNS_MAX_TCP_CONNECTIONS: usize = 64;

#[derive(Debug, Clone, Copy)]
struct LocalResolverLimits {
    max_in_flight: usize,
    max_tcp_connections: usize,
}

impl Default for LocalResolverLimits {
    fn default() -> Self {
        Self {
            max_in_flight: DEFAULT_LOCAL_DNS_MAX_IN_FLIGHT,
            max_tcp_connections: DEFAULT_LOCAL_DNS_MAX_TCP_CONNECTIONS,
        }
    }
}

fn spawn_resolver(
    pipeline: ResolverPipeline,
    upstream: Arc<dyn Upstream + Send + Sync>,
    observer: Option<ResolutionObserver>,
    route_split: bool,
    preferred_port: Option<u16>,
) -> std::io::Result<LocalResolver> {
    spawn_resolver_with_limits(
        pipeline,
        upstream,
        observer,
        route_split,
        preferred_port,
        LocalResolverLimits::default(),
    )
}

fn spawn_resolver_with_limits(
    pipeline: ResolverPipeline,
    upstream: Arc<dyn Upstream + Send + Sync>,
    observer: Option<ResolutionObserver>,
    route_split: bool,
    preferred_port: Option<u16>,
    limits: LocalResolverLimits,
) -> std::io::Result<LocalResolver> {
    let (tcp_std, udp_std, port) = bind_pair_preferred(preferred_port)?;
    tcp_std.set_nonblocking(true)?;
    udp_std.set_nonblocking(true)?;
    let tcp = tokio::net::TcpListener::from_std(tcp_std)?;
    let udp = Arc::new(tokio::net::UdpSocket::from_std(udp_std)?);
    let core = Arc::new(ResolverCore {
        pipeline,
        upstream,
        observer,
        route_split,
    });
    let request_slots = Arc::new(Semaphore::new(limits.max_in_flight.max(1)));
    let tcp_slots = Arc::new(Semaphore::new(limits.max_tcp_connections.max(1)));

    let udp_core = Arc::clone(&core);
    let udp_socket = Arc::clone(&udp);
    let udp_requests = Arc::clone(&request_slots);
    let udp_task = tokio::spawn(async move {
        let mut buffer = vec![0_u8; MAX_DNS_MESSAGE];
        loop {
            let (length, peer) = match udp_socket.recv_from(&mut buffer).await {
                Ok(received) => received,
                // Winsock can report a closed peer as ConnectionReset after sending a
                // reply. The listening socket can still receive requests from other clients.
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            };
            let query = buffer[..length].to_vec();
            let Ok(permit) = Arc::clone(&udp_requests).try_acquire_owned() else {
                if let Some(response) = error_response(&query, 2) {
                    let _ = udp_socket.send_to(&response, peer).await;
                }
                continue;
            };
            let core = Arc::clone(&udp_core);
            let socket = Arc::clone(&udp_socket);
            tokio::spawn(async move {
                let _permit = permit;
                let response = match tokio::task::spawn_blocking(move || core.respond(&query)).await
                {
                    Ok(response) => response,
                    Err(_) => return,
                };
                if let Some(response) = response {
                    let _ = socket.send_to(&response, peer).await;
                }
            });
        }
    });

    let tcp_core = Arc::clone(&core);
    let tcp_requests = Arc::clone(&request_slots);
    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok(permit) = Arc::clone(&tcp_slots).acquire_owned().await else {
                break;
            };
            let (mut stream, _) = match tcp.accept().await {
                Ok(accepted) => accepted,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            let core = Arc::clone(&tcp_core);
            let requests = Arc::clone(&tcp_requests);
            tokio::spawn(async move {
                let _connection_permit = permit;
                let mut length_bytes = [0_u8; 2];
                if !matches!(
                    tokio::time::timeout(
                        LOCAL_DNS_IO_TIMEOUT,
                        stream.read_exact(&mut length_bytes)
                    )
                    .await,
                    Ok(Ok(_))
                ) {
                    return;
                }
                let length = usize::from(u16::from_be_bytes(length_bytes));
                if length == 0 || length > MAX_DNS_MESSAGE {
                    return;
                }
                let mut query = vec![0_u8; length];
                if !matches!(
                    tokio::time::timeout(LOCAL_DNS_IO_TIMEOUT, stream.read_exact(&mut query)).await,
                    Ok(Ok(_))
                ) {
                    return;
                }
                let Ok(request_permit) = requests.try_acquire_owned() else {
                    if let Some(response) = error_response(&query, 2) {
                        write_tcp_dns_response(&mut stream, &response).await;
                    }
                    return;
                };
                let response = match tokio::task::spawn_blocking(move || {
                    let _request_permit = request_permit;
                    core.respond(&query)
                })
                .await
                {
                    Ok(Some(response)) => response,
                    _ => return,
                };
                write_tcp_dns_response(&mut stream, &response).await;
            });
        }
    });

    Ok(LocalResolver {
        port,
        tasks: vec![udp_task, tcp_task],
    })
}

async fn write_tcp_dns_response(stream: &mut tokio::net::TcpStream, response: &[u8]) {
    let Ok(length) = u16::try_from(response.len()) else {
        return;
    };
    let mut framed = Vec::with_capacity(2 + response.len());
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(response);
    let _ = tokio::time::timeout(LOCAL_DNS_IO_TIMEOUT, stream.write_all(&framed)).await;
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_dns::{PipelineConfig, Server};
    use std::collections::HashMap;

    struct StaticUpstream(IpAddr);

    impl Upstream for StaticUpstream {
        fn query(
            &self,
            _server: &Server,
            _question: &Question,
        ) -> Result<UpstreamAnswer, DnsError> {
            Ok(UpstreamAnswer {
                addresses: vec![self.0],
                ttl: 120,
                cnames: Vec::new(),
            })
        }
        fn bootstrap(&self, _host: &str) -> Result<Vec<IpAddr>, DnsError> {
            Ok(Vec::new())
        }
    }

    fn query_packet(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let question = Question {
            name: name.to_string(),
            qtype: if qtype == 28 {
                RecordType::Aaaa
            } else {
                RecordType::A
            },
        };
        encode_query(id, &question).expect("query encodes")
    }

    fn answer_a(response: &[u8]) -> Vec<Ipv4Addr> {
        assert!(response.len() >= 12);
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_eq!(flags & 0x800F, 0x8000, "no error rcode: {response:?}");
        let mut addresses = Vec::new();
        let count = usize::from(u16::from_be_bytes([response[6], response[7]]));
        let mut cursor = 12;
        let (_, next) = read_name(response, cursor).expect("question name");
        cursor = next + 4;
        for _ in 0..count {
            let (_, next) = read_name(response, cursor).expect("answer name");
            let record_type = u16::from_be_bytes([response[next], response[next + 1]]);
            let rdlength =
                usize::from(u16::from_be_bytes([response[next + 8], response[next + 9]]));
            let data = next + 10;
            if record_type == 1 && rdlength == 4 {
                addresses.push(Ipv4Addr::new(
                    response[data],
                    response[data + 1],
                    response[data + 2],
                    response[data + 3],
                ));
            }
            cursor = data + rdlength;
        }
        addresses
    }

    #[test]
    fn dns_connector_honors_named_detours_and_group_exhaustion() {
        use ordonnanz_route::Router;
        use ordonnanz_route::balancer::{Balancer, Membership, Strategy};

        let members = vec!["east".to_string(), "west".to_string()];
        let pool = Balancer::compile(
            &members,
            Membership::Members(&members),
            Strategy::RoundRobin,
            None,
        )
        .expect("group");
        let unavailable = Balancer::compile(
            &members,
            Membership::Members(&members),
            Strategy::LeastPing,
            None,
        )
        .expect("unavailable group");
        let connector = |server: &str| {
            crate::connector::OutboundConfig::Vless(crate::outbound::VlessOutboundConfig {
                udp_mode: Default::default(),
                server: server.to_string(),
                port: 443,
                uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
                flow: None,
                encryption: None,
                tls: None,
                xhttp: None,
                post_quantum: Default::default(),
                mark: None,
            })
        };
        let runtime = Arc::new(crate::snapshot::Runtime::with_balancers(
            Router::compile(&[], "pool").expect("router"),
            Pipeline::new(PipelineConfig::default()).expect("DNS"),
            [
                ("east".into(), connector("east.example")),
                ("west".into(), connector("west.example")),
            ]
            .into(),
            [("pool".into(), pool), ("closed".into(), unavailable)].into(),
        ));
        let worker = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("worker");
        let upstream = SplitDnsUpstream::new(
            connector("east.example"),
            Duration::from_secs(1),
            worker.handle().clone(),
            Arc::clone(&runtime),
            Vec::new(),
            None,
            None,
        );
        let snapshot = runtime.snapshot();
        let mut server = Server {
            tag: "remote".into(),
            address: "udp://192.0.2.1:53".into(),
            detour: None,
        };
        assert_eq!(
            upstream
                .connector_for(&snapshot, &server, "pool")
                .expect("first")
                .server(),
            "east.example"
        );
        assert_eq!(
            upstream
                .connector_for(&snapshot, &server, "pool")
                .expect("second")
                .server(),
            "west.example"
        );
        assert!(
            upstream
                .connector_for(&snapshot, &server, "closed")
                .is_err()
        );
        server.detour = Some("west".into());
        assert_eq!(
            upstream
                .connector_for(&snapshot, &server, "pool")
                .expect("explicit")
                .server(),
            "west.example"
        );
        server.detour = Some("missing".into());
        assert!(upstream.connector_for(&snapshot, &server, "pool").is_err());
        runtime.replace(
            Router::compile(&[], "direct").expect("new route"),
            Pipeline::new(PipelineConfig::default()).expect("new DNS"),
        );
        let question = Question {
            name: "target.example".into(),
            qtype: RecordType::A,
        };
        assert!(matches!(
            upstream.query_at_generation(&server, &question, snapshot.generation()),
            Err(DnsError::Upstream(message)) if message.contains("DNS routing changed")
        ));
    }

    #[test]
    fn split_upstream_sends_direct_names_to_the_local_resolver_and_proxied_to_the_tunnel() {
        use ordonnanz_route::{Router, Rule};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = UdpSocket::bind("127.0.0.1:0").expect("bind mock resolver");
        let local_address = listener.local_addr().expect("local address");
        listener
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_for_server = Arc::clone(&hits);
        let mock = std::thread::spawn(move || {
            let mut buffer = [0_u8; 512];
            for _ in 0..2 {
                let (length, peer) = listener.recv_from(&mut buffer).expect("receives query");
                hits_for_server.fetch_add(1, Ordering::SeqCst);
                let mut response = buffer[..length].to_vec();
                response[2] = 0x81;
                response[3] = 0x80;
                response[6] = 0;
                response[7] = 1;
                response.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 203, 0,
                    113, 42,
                ]);
                listener.send_to(&response, peer).expect("sends answer");
            }
        });
        let router = Router::compile(&[Rule::new("direct").with_suffixes(&[".ir"])], "proxy")
            .expect("router");
        let pipeline = Pipeline::new(PipelineConfig {
            servers: vec![
                Server {
                    tag: "local".to_string(),
                    address: "local".to_string(),
                    detour: Some("direct".to_string()),
                },
                Server {
                    tag: "remote".to_string(),
                    address: "udp://1.1.1.1:53".to_string(),
                    detour: Some("proxy".to_string()),
                },
            ],
            final_server: Some("remote".to_string()),
            ..PipelineConfig::default()
        })
        .expect("pipeline");
        let runtime = Arc::new(crate::snapshot::Runtime::new(router, pipeline));
        let query_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("query runtime");
        let upstream = SplitDnsUpstream::new(
            crate::connector::OutboundConfig::Vless(crate::outbound::VlessOutboundConfig {
                udp_mode: Default::default(),
                server: "127.0.0.1".to_string(),
                port: 1,
                uuid: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
                flow: None,
                encryption: Some("none".to_string()),
                tls: None,
                xhttp: None,
                post_quantum: Default::default(),
                mark: None,
            }),
            Duration::from_secs(2),
            query_runtime.handle().clone(),
            Arc::clone(&runtime),
            vec![local_address],
            None,
            None,
        );
        let direct = Question {
            name: "direct.ir".to_string(),
            qtype: RecordType::A,
        };
        let resolution = runtime
            .snapshot()
            .resolve_dns_for_route(&direct, &upstream, 10)
            .expect("local answer");
        assert_eq!(resolution.server.as_deref(), Some("local"));
        assert_eq!(
            resolution.answers,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let proxied = Question {
            name: "proxied.example".to_string(),
            qtype: RecordType::A,
        };
        assert!(
            runtime
                .snapshot()
                .resolve_dns_for_route(&proxied, &upstream, 10)
                .is_err(),
            "proxied domain must use the tunnel upstream, not the local mock"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // A server without a detour follows the route: direct names query it locally,
        // while proxied names would leave through the tunnel.
        let follow = Server {
            tag: "follow".to_string(),
            address: format!("udp://{local_address}"),
            detour: None,
        };
        let followed = upstream.query(&follow, &direct).expect("followed direct");
        assert_eq!(
            followed.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(upstream.query(&follow, &proxied).is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        mock.join().expect("mock thread");
    }

    #[test]
    fn wire_round_trip_carries_a_and_aaaa_answers() {
        let query = query_packet(0x1234, "Canary.Example", 1);
        let parsed = parse_query(&query).expect("parses");
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.question.name, "canary.example");
        assert_eq!(parsed.question.qtype, RecordType::A);
        let response = encode_response(
            &query,
            parsed.question_end,
            &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))],
            60,
            0,
        );
        assert_eq!(answer_a(&response), vec![Ipv4Addr::new(203, 0, 113, 7)]);

        let query = query_packet(7, "v6.example", 28);
        let parsed = parse_query(&query).expect("parses");
        let address: Ipv6Addr = "2001:db8::7".parse().expect("v6");
        let response = encode_response(&query, parsed.question_end, &[IpAddr::V6(address)], 60, 0);
        assert!(response.ends_with(&address.octets()));
    }

    #[tokio::test]
    async fn local_resolver_answers_udp_and_tcp_through_the_pipeline() {
        let pipeline = Pipeline::new(PipelineConfig {
            servers: vec![Server {
                tag: "test".to_string(),
                address: "127.0.0.1:1".to_string(),
                detour: None,
            }],
            final_server: Some("test".to_string()),
            hosts: HashMap::from([(
                "local.example".to_string(),
                vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 33))],
            )]),
            ..PipelineConfig::default()
        })
        .expect("pipeline");
        let resolver = spawn_local_resolver(
            pipeline,
            Arc::new(StaticUpstream(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))),
        )
        .expect("resolver binds");
        let port = resolver.port();
        let address: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");

        let query = query_packet(1, "remote.example", 1);
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("udp client");
        udp.send_to(&query, address).await.expect("sends");
        let mut buffer = [0_u8; 512];
        let (length, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buffer))
            .await
            .expect("udp reply timeout")
            .expect("receives");
        assert_eq!(
            answer_a(&buffer[..length]),
            vec![Ipv4Addr::new(198, 51, 100, 9)]
        );

        let query = query_packet(2, "local.example", 1);
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("tcp client");
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        stream.write_all(&framed).await.expect("writes");
        let mut prefix = [0_u8; 2];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut prefix))
            .await
            .expect("tcp length timeout")
            .expect("reads length");
        let mut response = vec![0_u8; usize::from(u16::from_be_bytes(prefix))];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut response))
            .await
            .expect("tcp response timeout")
            .expect("reads response");
        assert_eq!(answer_a(&response), vec![Ipv4Addr::new(192, 0, 2, 33)]);
        drop(resolver);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn local_resolver_keeps_answering_after_a_udp_client_closes() {
        let answer = Ipv4Addr::new(192, 0, 2, 33);
        let pipeline = Pipeline::new(PipelineConfig {
            hosts: HashMap::from([
                ("abandoned.example".to_string(), vec![IpAddr::V4(answer)]),
                ("live.example".to_string(), vec![IpAddr::V4(answer)]),
            ]),
            ..PipelineConfig::default()
        })
        .expect("pipeline");
        let abandoned = Arc::new(Mutex::new(Some(
            UdpSocket::bind("127.0.0.1:0").expect("first client"),
        )));
        let closed = Arc::new(tokio::sync::Notify::new());
        let observer: ResolutionObserver = {
            let abandoned = Arc::clone(&abandoned);
            let closed = Arc::clone(&closed);
            Arc::new(move |name, _| {
                if name == "abandoned.example" {
                    drop(abandoned.lock().expect("client lock").take());
                    closed.notify_one();
                }
            })
        };
        let resolver = spawn_resolver(
            ResolverPipeline::Fixed(Box::new(Mutex::new(pipeline))),
            Arc::new(StaticUpstream(IpAddr::V4(answer))),
            Some(observer),
            false,
            None,
        )
        .expect("resolver binds");
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, resolver.port()));
        abandoned
            .lock()
            .expect("client lock")
            .as_ref()
            .expect("first client still bound")
            .send_to(&query_packet(1, "abandoned.example", 1), address)
            .expect("sends first query");
        tokio::time::timeout(Duration::from_secs(2), closed.notified())
            .await
            .expect("first client closes before the resolver sends the reply");
        // Let Winsock deliver the port-unreachable notification before the next query.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let live = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("second client");
        live.send_to(&query_packet(2, "live.example", 1), address)
            .await
            .expect("sends next query");
        let mut buffer = [0; 512];
        let (length, _) = tokio::time::timeout(Duration::from_secs(2), live.recv_from(&mut buffer))
            .await
            .expect("UDP resolver remains available")
            .expect("receives next reply");
        assert_eq!(&buffer[..2], &2_u16.to_be_bytes());
        assert_eq!(answer_a(&buffer[..length]), vec![answer]);
    }

    #[tokio::test]
    async fn local_resolver_bounds_in_flight_requests_and_answers_overload() {
        use std::sync::Condvar;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct QueryGate {
            entered: AtomicBool,
            released: Mutex<bool>,
            signal: Condvar,
        }

        impl QueryGate {
            fn new() -> Self {
                Self {
                    entered: AtomicBool::new(false),
                    released: Mutex::new(false),
                    signal: Condvar::new(),
                }
            }

            fn enter_and_wait(&self) {
                self.entered.store(true, Ordering::SeqCst);
                let mut released = self.released.lock().expect("gate lock");
                while !*released {
                    released = self.signal.wait(released).expect("gate wait");
                }
            }

            fn release(&self) {
                *self.released.lock().expect("gate lock") = true;
                self.signal.notify_all();
            }
        }

        struct GateRelease(Arc<QueryGate>);

        impl Drop for GateRelease {
            fn drop(&mut self) {
                self.0.release();
            }
        }

        struct GatedUpstream {
            gate: Arc<QueryGate>,
            answer: IpAddr,
        }

        impl Upstream for GatedUpstream {
            fn query(
                &self,
                _server: &Server,
                _question: &Question,
            ) -> Result<UpstreamAnswer, DnsError> {
                self.gate.enter_and_wait();
                Ok(UpstreamAnswer {
                    addresses: vec![self.answer],
                    ttl: 30,
                    cnames: Vec::new(),
                })
            }

            fn bootstrap(&self, _host: &str) -> Result<Vec<IpAddr>, DnsError> {
                Ok(Vec::new())
            }
        }

        let pipeline = Pipeline::new(PipelineConfig {
            servers: vec![Server {
                tag: "test".to_string(),
                address: "127.0.0.1:1".to_string(),
                detour: None,
            }],
            final_server: Some("test".to_string()),
            ..PipelineConfig::default()
        })
        .expect("pipeline");
        let gate = Arc::new(QueryGate::new());
        let release_guard = GateRelease(Arc::clone(&gate));
        let upstream: Arc<dyn Upstream + Send + Sync> = Arc::new(GatedUpstream {
            gate: Arc::clone(&gate),
            answer: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        });
        let resolver = spawn_resolver_with_limits(
            ResolverPipeline::Fixed(Box::new(Mutex::new(pipeline))),
            upstream,
            None,
            false,
            None,
            LocalResolverLimits {
                max_in_flight: 1,
                max_tcp_connections: 2,
            },
        )
        .expect("resolver binds");
        let address: SocketAddr = format!("127.0.0.1:{}", resolver.port())
            .parse()
            .expect("resolver address");
        let first = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("first client");
        let second = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("second client");
        let first_query = query_packet(0x1001, "first.example", 1);
        first
            .send_to(&first_query, address)
            .await
            .expect("sends first query");
        for _ in 0..200 {
            if gate.entered.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            gate.entered.load(Ordering::SeqCst),
            "first query reaches upstream"
        );

        let second_query = query_packet(0x1002, "second.example", 1);
        second
            .send_to(&second_query, address)
            .await
            .expect("sends second query");
        let mut buffer = [0_u8; 512];
        let (_length, _) =
            tokio::time::timeout(Duration::from_secs(2), second.recv_from(&mut buffer))
                .await
                .expect("overloaded UDP reply arrives promptly")
                .expect("overloaded UDP reply received");
        assert_eq!(&buffer[..2], &0x1002_u16.to_be_bytes());
        assert_eq!(buffer[3] & 0x0f, 2, "overloaded UDP query gets SERVFAIL");

        let tcp_query = query_packet(0x1003, "third.example", 1);
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("tcp client");
        let mut framed = (tcp_query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&tcp_query);
        stream.write_all(&framed).await.expect("writes tcp query");
        let mut prefix = [0_u8; 2];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut prefix))
            .await
            .expect("overloaded TCP reply arrives promptly")
            .expect("reads tcp length");
        let mut response = vec![0_u8; usize::from(u16::from_be_bytes(prefix))];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut response))
            .await
            .expect("reads overloaded TCP response")
            .expect("reads tcp response");
        assert_eq!(&response[..2], &0x1003_u16.to_be_bytes());
        assert_eq!(response[3] & 0x0f, 2, "overloaded TCP query gets SERVFAIL");

        drop(release_guard);
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(2), first.recv_from(&mut buffer))
                .await
                .expect("first query resumes after release")
                .expect("first query reply received");
        assert_eq!(
            answer_a(&buffer[..length]),
            vec![Ipv4Addr::new(198, 51, 100, 9)]
        );
        drop(resolver);
    }

    #[tokio::test]
    async fn local_resolver_bounds_tcp_connections() {
        let pipeline = Pipeline::new(PipelineConfig {
            servers: vec![Server {
                tag: "test".to_string(),
                address: "127.0.0.1:1".to_string(),
                detour: None,
            }],
            final_server: Some("test".to_string()),
            ..PipelineConfig::default()
        })
        .expect("pipeline");
        let resolver = spawn_resolver_with_limits(
            ResolverPipeline::Fixed(Box::new(Mutex::new(pipeline))),
            Arc::new(StaticUpstream(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))),
            None,
            false,
            None,
            LocalResolverLimits {
                max_in_flight: 2,
                max_tcp_connections: 1,
            },
        )
        .expect("resolver binds");
        let address: SocketAddr = format!("127.0.0.1:{}", resolver.port())
            .parse()
            .expect("resolver address");
        let first = tokio::net::TcpStream::connect(address)
            .await
            .expect("first tcp client");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut second = tokio::net::TcpStream::connect(address)
            .await
            .expect("second tcp client");
        let query = query_packet(7, "remote.example", 1);
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        second
            .write_all(&framed)
            .await
            .expect("writes queued query");
        let mut prefix = [0_u8; 2];
        assert!(
            tokio::time::timeout(Duration::from_millis(150), second.read_exact(&mut prefix))
                .await
                .is_err(),
            "second TCP connection waits while the only connection slot is occupied"
        );
        drop(first);
        tokio::time::timeout(Duration::from_secs(2), second.read_exact(&mut prefix))
            .await
            .expect("second connection accepted after slot release")
            .expect("reads second response length");
        let mut response = vec![0_u8; usize::from(u16::from_be_bytes(prefix))];
        tokio::time::timeout(Duration::from_secs(2), second.read_exact(&mut response))
            .await
            .expect("reads second response")
            .expect("second response complete");
        assert_eq!(answer_a(&response), vec![Ipv4Addr::new(198, 51, 100, 9)]);
        drop(resolver);
    }

    #[tokio::test]
    async fn tunneled_dns_upstream_sends_dns_over_a_vless_udp_association() {
        use ordonnanz_protocols::vless::{Addons, Command, Request, Response};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buffer = Vec::new();
            let mut chunk = [0_u8; 256];
            let (request, consumed) = loop {
                let read = stream.read(&mut chunk).await.expect("reads header");
                assert!(read > 0, "client closed before the VLESS header");
                buffer.extend_from_slice(&chunk[..read]);
                if let Ok(decoded) = Request::decode(&buffer) {
                    break decoded;
                }
            };
            assert_eq!(request.command, Command::Udp);
            let header = Response {
                version: request.version,
                addons: Addons::none(),
            }
            .encode()
            .expect("response header encodes");
            stream
                .write_all(&header)
                .await
                .expect("writes response header");
            let mut pending = buffer[consumed..].to_vec();
            while pending.len() < 2 {
                let read = stream
                    .read(&mut chunk)
                    .await
                    .expect("reads UDP frame length");
                assert!(read > 0);
                pending.extend_from_slice(&chunk[..read]);
            }
            let length = usize::from(u16::from_be_bytes([pending[0], pending[1]]));
            while pending.len() < 2 + length {
                let read = stream.read(&mut chunk).await.expect("reads DNS query");
                assert!(read > 0);
                pending.extend_from_slice(&chunk[..read]);
            }
            let query = pending[2..2 + length].to_vec();
            let parsed = parse_query(&query).expect("parses DNS query");
            let response = encode_response(
                &query,
                parsed.question_end,
                &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))],
                60,
                0,
            );
            let mut frame = Vec::with_capacity(2 + response.len());
            frame.extend_from_slice(&(response.len() as u16).to_be_bytes());
            frame.extend_from_slice(&response);
            stream.write_all(&frame).await.expect("writes UDP response");
        });
        let config = crate::outbound::VlessOutboundConfig {
            udp_mode: Default::default(),
            server: "127.0.0.1".to_string(),
            port: address.port(),
            uuid: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
            flow: None,
            encryption: Some("none".to_string()),
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        };
        let upstream = OutboundDnsUpstream::new(
            config.into(),
            Duration::from_secs(2),
            tokio::runtime::Handle::current(),
        );
        let server_config = Server {
            tag: "test".to_string(),
            address: "udp://198.51.100.53:53".to_string(),
            detour: None,
        };
        let question = Question {
            name: "canary.example".to_string(),
            qtype: RecordType::A,
        };
        let answer = tokio::task::spawn_blocking(move || upstream.query(&server_config, &question))
            .await
            .expect("join")
            .expect("query succeeds");
        assert_eq!(
            answer.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]
        );
        server.await.expect("server");
    }

    #[tokio::test]
    async fn runtime_resolver_follows_hot_dns_swaps_and_keeps_old_on_failure() {
        use crate::snapshot::Runtime;
        use ordonnanz_route::{Network, Query, Router, Rule};

        let router = || {
            Router::compile(&[Rule::new("direct").with_suffixes(&["ir"])], "proxy").expect("router")
        };
        let pipeline = |address: Ipv4Addr| {
            Pipeline::new(PipelineConfig {
                servers: vec![Server {
                    tag: "test".to_string(),
                    address: "127.0.0.1:1".to_string(),
                    detour: None,
                }],
                final_server: Some("test".to_string()),
                hosts: HashMap::from([("swap.example".to_string(), vec![IpAddr::V4(address)])]),
                ..PipelineConfig::default()
            })
            .expect("pipeline")
        };
        let runtime = Arc::new(Runtime::new(
            router(),
            pipeline(Ipv4Addr::new(192, 0, 2, 1)),
        ));
        let resolver = spawn_runtime_resolver(
            Arc::clone(&runtime),
            Arc::new(StaticUpstream(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))),
        )
        .expect("resolver binds");
        let address: SocketAddr = format!("127.0.0.1:{}", resolver.port())
            .parse()
            .expect("addr");
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("udp client");
        let mut buffer = [0_u8; 512];

        let query = query_packet(1, "swap.example", 1);
        udp.send_to(&query, address).await.expect("sends");
        let (length, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buffer))
            .await
            .expect("udp reply timeout")
            .expect("receives");
        assert_eq!(
            answer_a(&buffer[..length]),
            vec![Ipv4Addr::new(192, 0, 2, 1)]
        );

        let failed: Result<u64, &'static str> = runtime.reload(|| Err("invalid profile"));
        assert_eq!(failed, Err("invalid profile"));
        assert_eq!(runtime.generation(), 1);

        let next = runtime.replace(router(), pipeline(Ipv4Addr::new(192, 0, 2, 2)));
        assert_eq!(next, 2);
        let query = query_packet(2, "swap.example", 1);
        udp.send_to(&query, address).await.expect("sends");
        let (length, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buffer))
            .await
            .expect("udp reply timeout")
            .expect("receives");
        assert_eq!(
            answer_a(&buffer[..length]),
            vec![Ipv4Addr::new(192, 0, 2, 2)]
        );
        assert_eq!(
            runtime
                .snapshot()
                .route(&Query::domain("example.com", 443, Network::Tcp))
                .outbound,
            "proxy"
        );
        drop(resolver);
    }

    #[allow(deprecated)]
    fn test_tls_client_config(doh: bool) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                include_bytes!("../../../tests/fixtures/transports/quic/ca.cert.der").to_vec(),
            ))
            .expect("test CA");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        if doh {
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        Arc::new(config)
    }

    #[allow(deprecated)]
    fn test_tls_server_config(alpn: Option<&[u8]>) -> Arc<rustls::ServerConfig> {
        let certificate = rustls::pki_types::CertificateDer::from(
            include_bytes!("../../../tests/fixtures/transports/quic/localhost.cert.der").to_vec(),
        );
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                include_bytes!("../../../tests/fixtures/transports/quic/localhost.key.der")
                    .to_vec(),
            ));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .expect("server certificate");
        if let Some(alpn) = alpn {
            config.alpn_protocols = vec![alpn.to_vec()];
        }
        Arc::new(config)
    }

    #[test]
    fn resolver_endpoints_parse_udp_dot_and_doh_and_reject_unknown_schemes() {
        assert!(matches!(
            parse_dns_endpoint("udp://198.51.100.53:53").expect("udp"),
            DnsEndpoint::Udp(_)
        ));
        assert_eq!(
            parse_dns_endpoint("tls://dns.example").expect("dot default port"),
            DnsEndpoint::Dot {
                host: "dns.example".to_string(),
                port: 853,
            }
        );
        assert_eq!(
            parse_dns_endpoint("tls://dns.example:8853").expect("dot port"),
            DnsEndpoint::Dot {
                host: "dns.example".to_string(),
                port: 8853,
            }
        );
        assert_eq!(
            parse_dns_endpoint("https://dns.example/dns-query").expect("doh"),
            DnsEndpoint::Doh(DohEndpoint {
                host: "dns.example".to_string(),
                port: 443,
                path: "/dns-query".to_string(),
            })
        );
        assert_eq!(
            parse_dns_endpoint("https://dns.example:8443").expect("doh default path"),
            DnsEndpoint::Doh(DohEndpoint {
                host: "dns.example".to_string(),
                port: 8443,
                path: "/dns-query".to_string(),
            })
        );
        for bad in [
            "",
            "quic://dns.example:853",
            "tcp://dns.example:53",
            "tls://:853",
            "tls://dns.example:0",
            "https://dns.example/bad path",
        ] {
            assert!(parse_dns_endpoint(bad).is_err(), "{bad} must be refused");
        }
    }

    #[tokio::test]
    async fn encrypted_dns_doh_body_reader_handles_content_length_and_chunked_bodies() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 4\r\n\r\nabcd";
        let mut reader: &[u8] = raw;
        assert_eq!(
            read_doh_response_body(&mut reader)
                .await
                .expect("content-length"),
            b"abcd"
        );
        let raw =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n";
        let mut reader: &[u8] = raw;
        assert_eq!(
            read_doh_response_body(&mut reader).await.expect("chunked"),
            b"abcd"
        );
        let raw = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        let mut reader: &[u8] = raw;
        let error = read_doh_response_body(&mut reader)
            .await
            .expect_err("non-200 fails");
        assert!(error.to_string().contains("HTTP status 403"));
    }

    #[tokio::test]
    async fn encrypted_dns_dot_exchange_uses_tls_length_prefixed_frames() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let acceptor = tokio_rustls::TlsAcceptor::from(test_tls_server_config(None));
            let mut tls = acceptor.accept(stream).await.expect("tls accept");
            let mut length = [0_u8; 2];
            tls.read_exact(&mut length).await.expect("length");
            let mut query = vec![0_u8; usize::from(u16::from_be_bytes(length))];
            tls.read_exact(&mut query).await.expect("query");
            let parsed = parse_query(&query).expect("parse query");
            let response = encode_response(
                &query,
                parsed.question_end,
                &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53))],
                60,
                0,
            );
            tls.write_all(&(response.len() as u16).to_be_bytes())
                .await
                .expect("response length");
            tls.write_all(&response).await.expect("response");
            tls.flush().await.expect("flush");
        });
        let stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let id = 0x4242;
        let question = Question {
            name: "dot.example".to_string(),
            qtype: RecordType::A,
        };
        let query = encode_query(id, &question).expect("encode query");
        let answer = exchange_dot(
            stream,
            test_tls_client_config(false),
            "localhost",
            id,
            RecordType::A,
            &query,
        )
        .await
        .expect("dot exchange");
        assert_eq!(
            answer.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53))]
        );
        server.await.expect("server");
    }

    #[tokio::test]
    async fn encrypted_dns_doh_exchange_posts_application_dns_message() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let acceptor =
                tokio_rustls::TlsAcceptor::from(test_tls_server_config(Some(b"http/1.1")));
            let mut tls = acceptor.accept(stream).await.expect("tls accept");
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                tls.read_exact(&mut byte).await.expect("head byte");
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).expect("utf8 head");
            assert!(head.starts_with("POST /dns-query HTTP/1.1\r\n"));
            assert!(head.contains("Content-Type: application/dns-message\r\n"));
            assert!(head.contains("Accept: application/dns-message\r\n"));
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .expect("content length");
            let mut query = vec![0_u8; length];
            tls.read_exact(&mut query).await.expect("query");
            let parsed = parse_query(&query).expect("parse query");
            let response = encode_response(
                &query,
                parsed.question_end,
                &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 54))],
                60,
                0,
            );
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                response.len()
            );
            tls.write_all(head.as_bytes()).await.expect("head");
            tls.write_all(&response).await.expect("body");
            tls.flush().await.expect("flush");
        });
        let stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let id = 0x5151;
        let question = Question {
            name: "doh.example".to_string(),
            qtype: RecordType::A,
        };
        let query = encode_query(id, &question).expect("encode query");
        let answer = exchange_doh(
            stream,
            test_tls_client_config(true),
            &DohEndpoint {
                host: "localhost".to_string(),
                port: address.port(),
                path: "/dns-query".to_string(),
            },
            id,
            RecordType::A,
            &query,
        )
        .await
        .expect("doh exchange");
        assert_eq!(
            answer.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 54))]
        );
        server.await.expect("server");
    }

    #[tokio::test]
    async fn vision_profile_encrypted_dns_uses_a_vless_tcp_stream() {
        use ordonnanz_protocols::vless::{Addons, Command, Request, Response};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buffer = Vec::new();
            let mut chunk = [0_u8; 256];
            let (request, consumed) = loop {
                let read = stream.read(&mut chunk).await.expect("reads header");
                assert!(read > 0, "client closed before the VLESS header");
                buffer.extend_from_slice(&chunk[..read]);
                if let Ok(decoded) = Request::decode(&buffer) {
                    break decoded;
                }
            };
            assert_eq!(request.command, Command::Tcp);
            assert_eq!(request.addons.flow.as_deref(), Some("xtls-rprx-vision"));
            assert_eq!(
                request.target,
                Some(Target::new(Host::Domain("dns.example".to_string()), 443))
            );
            let _ = consumed;
            let header = Response {
                version: request.version,
                addons: Addons::none(),
            }
            .encode()
            .expect("response header encodes");
            stream
                .write_all(&header)
                .await
                .expect("writes response header");
            stream.flush().await.expect("flush");
        });
        let config = crate::outbound::VlessOutboundConfig {
            udp_mode: Default::default(),
            server: "127.0.0.1".to_string(),
            port: address.port(),
            uuid: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
            flow: Some("xtls-rprx-vision".to_string()),
            encryption: Some("none".to_string()),
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        };
        let upstream = OutboundDnsUpstream::new(
            config.into(),
            Duration::from_secs(2),
            tokio::runtime::Handle::current(),
        );
        let server_config = Server {
            tag: "public-test-doh".to_string(),
            address: "https://dns.example/dns-query".to_string(),
            detour: Some("proxy".to_string()),
        };
        let question = Question {
            name: "canary.example".to_string(),
            qtype: RecordType::A,
        };
        let error = tokio::task::spawn_blocking(move || upstream.query(&server_config, &question))
            .await
            .expect("join")
            .expect_err("mock server closes during the inner TLS handshake");
        let message = error.to_string();
        assert!(
            !message.contains("Vision flow is only supported for TCP profiles"),
            "Vision profiles must use VLESS TCP for encrypted DNS: {message}"
        );
        server.await.expect("server");
    }
}
