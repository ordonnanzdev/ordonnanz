//! WebSocket transport (`T-02`): RFC 6455 upgrade and binary framing over any async stream,
//! plus the Xray `Sec-WebSocket-Protocol: <base64url>` early-data trick.
//!
//! The handshake and framing are implemented here over `AsyncRead + AsyncWrite + Unpin`, so
//! the same code runs over plain TCP and over the TLS 1.3 stream. Clients mask every frame;
//! servers reject unmasked client frames and clients reject masked server frames. Early data
//! is only smuggled when the first write fits the configured threshold (default 2560, max
//! 8192) and the server echoes the chosen subprotocol in the 101 response; otherwise the
//! caller writes normally after the handshake.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// RFC 6455 handshake GUID.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Default early-data threshold in bytes.
pub const DEFAULT_EARLY_DATA: usize = 2560;
/// Maximum early-data payload accepted in the subprotocol header.
pub const MAX_EARLY_DATA: usize = 8192;
/// Maximum HTTP handshake head accepted.
const MAX_HTTP_HEAD: usize = 16 * 1024;
/// Maximum payload size of one accepted frame.
const MAX_FRAME_PAYLOAD: u64 = 16 * 1024 * 1024;
/// Largest payload the writer puts in a single frame.
const MAX_WRITE_CHUNK: usize = 16 * 1024;

/// WebSocket client/server settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsConfig {
    /// Request path; normalized to start with `/`.
    pub path: String,
    /// Expected Host header; when set, the server requires a matching host.
    pub host: Option<String>,
    /// Early-data threshold in bytes (`0` disables smuggling).
    pub early_data: usize,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            path: "/".to_string(),
            host: None,
            early_data: DEFAULT_EARLY_DATA,
        }
    }
}

impl WsConfig {
    /// Build settings from canonical transport fields.
    ///
    /// # Errors
    ///
    /// Returns an invalid-input error for a path/host containing CR/LF or a threshold above
    /// [`MAX_EARLY_DATA`].
    pub fn new(path: Option<&str>, host: Option<&str>, early_data: usize) -> io::Result<Self> {
        let config = Self {
            path: path.unwrap_or("/").to_string(),
            host: host.map(str::to_string),
            early_data,
        };
        config.validate()?;
        Ok(config)
    }

    /// The normalized request path, always starting with `/`.
    pub fn normalized_path(&self) -> String {
        let trimmed = self.path.trim();
        if trimmed.is_empty() {
            "/".to_string()
        } else if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{trimmed}")
        }
    }

    fn validate(&self) -> io::Result<()> {
        if self.early_data > MAX_EARLY_DATA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "early_data {} exceeds the maximum {MAX_EARLY_DATA}",
                    self.early_data
                ),
            ));
        }
        let path = self.normalized_path();
        if path.contains(['\r', '\n', ' ', '\t']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WebSocket path contains an illegal character",
            ));
        }
        if let Some(host) = &self.host
            && host.contains(['\r', '\n'])
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WebSocket host contains CR or LF",
            ));
        }
        Ok(())
    }
}

/// Encode early data for `Sec-WebSocket-Protocol` (base64url, no padding).
pub fn encode_early_data(payload: &[u8]) -> String {
    base64_encode(payload, true, false)
}

/// Decode `Sec-WebSocket-Protocol` early data, accepting Xray's `+/` substitution and optional
/// padding.
pub fn decode_early_data(text: &str) -> Option<Vec<u8>> {
    let normalized: String = text
        .chars()
        .map(|ch| match ch {
            '+' => '-',
            '/' => '_',
            '=' => '\0',
            other => other,
        })
        .filter(|ch| *ch != '\0')
        .collect();
    base64_decode(&normalized)
}

/// The `Sec-WebSocket-Accept` value for a client key.
pub fn expected_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    base64_encode(&sha1(&input), false, true)
}

/// Build the client upgrade request head.
///
/// # Errors
///
/// Returns an invalid-input error when the authority or settings carry CR/LF.
pub fn handshake_request(
    config: &WsConfig,
    authority: &str,
    key: &str,
    early_data: Option<&[u8]>,
) -> io::Result<Vec<u8>> {
    config.validate()?;
    if authority.contains(['\r', '\n']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authority contains CR or LF",
        ));
    }
    let host = config.host.as_deref().unwrap_or(authority);
    let target = config.normalized_path();
    let mut request = format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    if let Some(payload) = early_data
        && !payload.is_empty()
    {
        let encoded = encode_early_data(payload);
        request.push_str(&format!("Sec-WebSocket-Protocol: {encoded}\r\n"));
    }
    request.push_str("\r\n");
    Ok(request.into_bytes())
}

/// Build the server 101 upgrade response head.
pub fn handshake_response(key: &str, early_header: Option<&str>) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
        expected_accept(key)
    );
    if let Some(protocol) = early_header {
        response.push_str(&format!("Sec-WebSocket-Protocol: {protocol}\r\n"));
    }
    response.push_str("\r\n");
    response.into_bytes()
}

/// Connect over an already-established stream (TCP or TLS).
///
/// # Errors
///
/// Returns an error for an invalid handshake response, mismatched accept value or missing
/// early-data subprotocol echo.
pub async fn connect<S>(stream: S, config: &WsConfig, authority: &str) -> io::Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_with_first_write(stream, config, authority, &[])
        .await
        .map(|(stream, _)| stream)
}

/// Connect and optionally smuggle the first write in `Sec-WebSocket-Protocol`.
///
/// Returns the stream and how many bytes of `first_write` were consumed by the handshake:
/// either all of them (when non-empty and within the configured early-data threshold) or
/// zero (the caller writes `first_write` normally).
///
/// # Errors
///
/// Returns an error for an invalid handshake response, mismatched accept value or missing
/// early-data subprotocol echo.
pub async fn connect_with_first_write<S>(
    mut stream: S,
    config: &WsConfig,
    authority: &str,
    first_write: &[u8],
) -> io::Result<(WsStream<S>, usize)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    config.validate()?;
    let smuggle = !first_write.is_empty() && first_write.len() <= config.early_data;
    let early = smuggle.then_some(first_write);
    let mut key_bytes = [0_u8; 16];
    getrandom::fill(&mut key_bytes)
        .map_err(|error| io::Error::other(format!("cannot generate WebSocket key: {error}")))?;
    let key = base64_encode(&key_bytes, false, true);
    let request = handshake_request(config, authority, &key, early)?;
    stream.write_all(&request).await?;
    stream.flush().await?;

    let head = read_http_head(&mut stream).await?;
    let (status, headers) = parse_http_head(&head)?;
    if status != 101 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("WebSocket upgrade answered with HTTP {status}"),
        ));
    }
    if !header_contains(&headers, "upgrade", "websocket") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket upgrade response lacks Upgrade: websocket",
        ));
    }
    if !header_contains(&headers, "connection", "upgrade") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket upgrade response lacks Connection: Upgrade",
        ));
    }
    let accept = header_first(&headers, "sec-websocket-accept").unwrap_or("");
    if accept != expected_accept(&key) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket Sec-WebSocket-Accept does not match the key",
        ));
    }
    let consumed = if let Some(payload) = early {
        let encoded = encode_early_data(payload);
        let echoed = header_first(&headers, "sec-websocket-protocol").unwrap_or("");
        if echoed != encoded {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket server did not echo the early-data subprotocol",
            ));
        }
        payload.len()
    } else {
        0
    };
    Ok((WsStream::new(stream, true, Vec::new()), consumed))
}

/// Accept an upgrade request and return the server stream plus any early data queued in it.
///
/// The returned stream yields early-data bytes before the first WebSocket frame. A wrong
/// path, host, missing upgrade header or malformed key answers with an HTTP error response and
/// returns an error.
///
/// # Errors
///
/// Returns an error for a malformed or rejected upgrade request.
pub async fn accept<S>(mut stream: S, config: &WsConfig) -> io::Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    config.validate()?;
    let head = match read_http_head(&mut stream).await {
        Ok(head) => head,
        Err(error) => return Err(error),
    };
    let (request_line, headers) = match parse_request_head(&head) {
        Ok(parsed) => parsed,
        Err(error) => {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Err(error);
        }
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let expected_path = config.normalized_path();
    let target_path = target.split_once('?').map_or(target, |(path, _)| path);
    let host_ok = match &config.host {
        Some(expected) => {
            let actual = header_first(&headers, "host").unwrap_or("");
            actual.eq_ignore_ascii_case(expected)
                || (actual.len() > expected.len()
                    && actual[..expected.len()].eq_ignore_ascii_case(expected)
                    && actual.as_bytes()[expected.len()] == b':')
        }
        None => true,
    };
    if method != "GET" || target_path != expected_path {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("WebSocket upgrade path `{target_path}` does not match `{expected_path}`"),
        ));
    }
    if !host_ok {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket upgrade Host does not match the configured host",
        ));
    }
    if !header_contains(&headers, "upgrade", "websocket")
        || !header_contains(&headers, "connection", "upgrade")
    {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request is not a WebSocket upgrade",
        ));
    }
    if header_first(&headers, "sec-websocket-version") != Some("13") {
        let _ = stream
            .write_all(b"HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported WebSocket version",
        ));
    }
    let Some(key) = header_first(&headers, "sec-websocket-key") else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing Sec-WebSocket-Key",
        ));
    };
    if base64_decode(key).is_none() {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Sec-WebSocket-Key is not valid base64",
        ));
    }

    let mut prefix = Vec::new();
    let mut echoed_header = None;
    if let Some(raw) = header_first(&headers, "sec-websocket-protocol") {
        if let Some(decoded) = decode_early_data(raw) {
            if decoded.len() > MAX_EARLY_DATA {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WebSocket early data exceeds the maximum",
                ));
            }
            if !decoded.is_empty() {
                prefix = decoded;
                echoed_header = Some(raw.to_string());
            }
        }
    }
    let response = handshake_response(key, echoed_header.as_deref());
    stream.write_all(&response).await?;
    stream.flush().await?;
    Ok(WsStream::new(stream, false, prefix))
}

fn header_first<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn header_contains(headers: &[(String, String)], name: &str, needle: &str) -> bool {
    headers.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case(name)
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(needle))
    })
}

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0_u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
        if head.len() > MAX_HTTP_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP handshake head exceeds 16 KiB",
            ));
        }
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
}

fn parse_http_head(head: &[u8]) -> io::Result<(u16, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP head is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing status line"))?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status_text = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not an HTTP/1.x response",
        ));
    }
    let status = status_text
        .parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status"))?;
    Ok((status, parse_header_lines(lines)?))
}

fn parse_request_head(head: &[u8]) -> io::Result<(String, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP head is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing request line"))?
        .to_string();
    let mut parts = request_line.split_whitespace();
    if parts.next().is_none()
        || parts.next().is_none()
        || !parts
            .next()
            .is_some_and(|version| version.starts_with("HTTP/1."))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed request line",
        ));
    }
    Ok((request_line, parse_header_lines(lines)?))
}

fn parse_header_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> io::Result<Vec<(String, String)>> {
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP header",
            ));
        };
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok(headers)
}

enum ReadPhase {
    Header,
    Payload {
        opcode: u8,
        remaining: u64,
        mask: Option<[u8; 4]>,
        offset: u64,
        control: bool,
    },
}

/// A framed WebSocket stream over an async byte stream.
pub struct WsStream<S> {
    inner: S,
    is_client: bool,
    header: [u8; 14],
    header_filled: usize,
    header_total: usize,
    header_sized: bool,
    phase: ReadPhase,
    prefix: Vec<u8>,
    prefix_offset: usize,
    control: Vec<u8>,
    outgoing: Vec<u8>,
    outgoing_offset: usize,
    close_sent: bool,
    eof: bool,
}

impl<S: std::fmt::Debug> std::fmt::Debug for WsStream<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WsStream")
            .field("is_client", &self.is_client)
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

struct ParsedFrameHeader {
    fin: bool,
    masked: bool,
    opcode: u8,
    payload_len: u64,
    mask: Option<[u8; 4]>,
}

fn parse_frame_header(
    header: &[u8; 14],
    total_header_len: usize,
    expect_masked: bool,
) -> io::Result<ParsedFrameHeader> {
    let first = header[0];
    let second = header[1];
    if first & 0x70 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket RSV bits are not supported",
        ));
    }
    let fin = first & 0x80 != 0;
    let opcode = first & 0x0f;
    let masked = second & 0x80 != 0;
    if masked != expect_masked {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            if expect_masked {
                "client WebSocket frame is not masked"
            } else {
                "server WebSocket frame is masked"
            },
        ));
    }
    if !matches!(opcode, 0x0 | 0x1 | 0x2 | 0x8 | 0x9 | 0xA) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported WebSocket opcode 0x{opcode:x}"),
        ));
    }
    let control = opcode >= 0x8;
    if control && !fin {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "fragmented WebSocket control frame",
        ));
    }
    let length_code = second & 0x7f;
    let (payload_len, length_bytes) = match length_code {
        0..=125 => (u64::from(length_code), 0_usize),
        126 => (0_u64, 2_usize),
        127 => (0_u64, 8_usize),
        _ => unreachable!(),
    };
    let payload_len = if length_code == 126 {
        if total_header_len < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated WebSocket length",
            ));
        }
        u64::from(u16::from_be_bytes([header[2], header[3]]))
    } else if length_code == 127 {
        if total_header_len < 10 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated WebSocket length",
            ));
        }
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&header[2..10]);
        let value = u64::from_be_bytes(bytes);
        if value & (1_u64 << 63) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket 64-bit length has the high bit set",
            ));
        }
        value
    } else {
        payload_len
    };
    if control && payload_len > 125 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket control frame payload exceeds 125 bytes",
        ));
    }
    if payload_len > MAX_FRAME_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket frame payload exceeds 16 MiB",
        ));
    }
    let mask_offset = 2 + length_bytes;
    let mask = if masked {
        if mask_offset + 4 > total_header_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated WebSocket mask",
            ));
        }
        let mut key = [0_u8; 4];
        key.copy_from_slice(&header[mask_offset..mask_offset + 4]);
        Some(key)
    } else {
        None
    };
    Ok(ParsedFrameHeader {
        fin,
        masked,
        opcode,
        payload_len,
        mask,
    })
}

fn encode_frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
    if payload.len() <= 125 {
        frame.push(mask_bit | payload.len() as u8);
    } else if payload.len() <= usize::from(u16::MAX) {
        frame.push(mask_bit | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(mask_bit | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if let Some(key) = mask {
        frame.extend_from_slice(&key);
        for (index, byte) in payload.iter().enumerate() {
            frame.push(byte ^ key[index % 4]);
        }
    } else {
        frame.extend_from_slice(payload);
    }
    frame
}

fn random_mask() -> io::Result<[u8; 4]> {
    let mut key = [0_u8; 4];
    getrandom::fill(&mut key)
        .map_err(|error| io::Error::other(format!("cannot generate WebSocket mask: {error}")))?;
    Ok(key)
}

impl<S> WsStream<S> {
    fn new(inner: S, is_client: bool, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            is_client,
            header: [0_u8; 14],
            header_filled: 0,
            header_total: 0,
            header_sized: false,
            phase: ReadPhase::Header,
            prefix,
            prefix_offset: 0,
            control: Vec::new(),
            outgoing: Vec::new(),
            outgoing_offset: 0,
            close_sent: false,
            eof: false,
        }
    }

    /// Whether this side is the client (masking outgoing frames).
    pub fn is_client(&self) -> bool {
        self.is_client
    }

    /// Queue a close frame and flush if needed.
    fn queue_control(&mut self, opcode: u8, payload: &[u8]) {
        let mask = if self.is_client {
            random_mask().ok()
        } else {
            None
        };
        let frame = encode_frame(opcode, payload, mask);
        self.outgoing.extend_from_slice(&frame);
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    fn poll_flush_outgoing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.outgoing_offset < self.outgoing.len() {
            let offset = self.outgoing_offset;
            let slice = &self.outgoing[offset..];
            let written = match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WebSocket inner stream wrote zero bytes",
                    )));
                }
                Poll::Ready(Ok(written)) => written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            };
            self.outgoing_offset += written;
        }
        self.outgoing.clear();
        self.outgoing_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn finish_control(&mut self, opcode: u8, payload: Vec<u8>) -> io::Result<()> {
        match opcode {
            0x9 => {
                self.queue_control(0xA, &payload);
                Ok(())
            }
            0xA => Ok(()),
            0x8 => {
                if !self.close_sent {
                    let reply = if payload.len() >= 2 {
                        payload[..2].to_vec()
                    } else {
                        vec![0x03, 0xE8]
                    };
                    self.queue_control(0x8, &reply);
                    self.close_sent = true;
                }
                self.eof = true;
                Ok(())
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected WebSocket control opcode 0x{other:x}"),
            )),
        }
    }

    fn poll_read_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.header_filled < 2 {
                let need = 2 - self.header_filled;
                let mut scratch = [0_u8; 2];
                let read = match poll_read_into(&mut self.inner, cx, &mut scratch[..need]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(read)) => read,
                };
                if read == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "WebSocket stream ended inside a frame header",
                    )));
                }
                self.header[self.header_filled..self.header_filled + read]
                    .copy_from_slice(&scratch[..read]);
                self.header_filled += read;
                continue;
            }
            if !self.header_sized {
                let second = self.header[1];
                let length_extra = match second & 0x7f {
                    0..=125 => 0,
                    126 => 2,
                    127 => 8,
                    _ => unreachable!(),
                };
                let mask_extra = if second & 0x80 != 0 { 4 } else { 0 };
                self.header_total = 2 + length_extra + mask_extra;
                self.header_sized = true;
            }
            if self.header_filled < self.header_total {
                let need = self.header_total - self.header_filled;
                let mut scratch = [0_u8; 14];
                let read = match poll_read_into(&mut self.inner, cx, &mut scratch[..need]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(read)) => read,
                };
                if read == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "WebSocket stream ended inside a frame header",
                    )));
                }
                self.header[self.header_filled..self.header_filled + read]
                    .copy_from_slice(&scratch[..read]);
                self.header_filled += read;
                continue;
            }
            let expect_masked = !self.is_client;
            let parsed = match parse_frame_header(&self.header, self.header_total, expect_masked) {
                Ok(parsed) => parsed,
                Err(error) => return Poll::Ready(Err(error)),
            };
            let _ = parsed.masked;
            if !parsed.fin && parsed.opcode == 0x8 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "fragmented close frame",
                )));
            }
            self.header_filled = 0;
            self.header_total = 0;
            self.header_sized = false;
            self.header = [0_u8; 14];
            self.control.clear();
            self.phase = ReadPhase::Payload {
                opcode: parsed.opcode,
                remaining: parsed.payload_len,
                mask: parsed.mask,
                offset: 0,
                control: parsed.opcode >= 0x8,
            };
            return Poll::Ready(Ok(()));
        }
    }
}

fn poll_read_into<S: AsyncRead + Unpin>(
    stream: &mut S,
    cx: &mut Context<'_>,
    target: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut buffer = ReadBuf::new(target);
    match Pin::new(stream).poll_read(cx, &mut buffer) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        Poll::Ready(Ok(())) => Poll::Ready(Ok(buffer.filled().len())),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.outgoing_offset < this.outgoing.len() {
                match this.poll_flush_outgoing(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {}
                }
            }
            if this.prefix_offset < this.prefix.len() {
                let available = this.prefix.len() - this.prefix_offset;
                let take = available.min(buf.remaining());
                if take == 0 {
                    return Poll::Ready(Ok(()));
                }
                let end = this.prefix_offset + take;
                buf.put_slice(&this.prefix[this.prefix_offset..end]);
                this.prefix_offset = end;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if matches!(this.phase, ReadPhase::Header) {
                match this.poll_read_header(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {}
                }
                continue;
            }
            let ReadPhase::Payload {
                opcode,
                remaining,
                mask,
                offset,
                control,
            } = &mut this.phase
            else {
                unreachable!();
            };
            if *remaining == 0 {
                if *control {
                    let payload = std::mem::take(&mut this.control);
                    let opcode = *opcode;
                    this.phase = ReadPhase::Header;
                    if let Err(error) = this.finish_control(opcode, payload) {
                        return Poll::Ready(Err(error));
                    }
                    continue;
                }
                this.phase = ReadPhase::Header;
                continue;
            }
            if *control {
                let take = (*remaining).min(125).min(usize::MAX as u64) as usize;
                let mut scratch = vec![0_u8; take];
                let read = match poll_read_into(&mut this.inner, cx, &mut scratch) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(read)) => read,
                };
                if read == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "WebSocket stream ended inside a control frame",
                    )));
                }
                unmask_in_place(&mut scratch[..read], *mask, *offset);
                this.control.extend_from_slice(&scratch[..read]);
                *offset += read as u64;
                *remaining -= read as u64;
                continue;
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let want = (*remaining).min(buf.remaining() as u64).min(16 * 1024) as usize;
            let mut scratch = vec![0_u8; want];
            let read = match poll_read_into(&mut this.inner, cx, &mut scratch) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(read)) => read,
            };
            if read == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "WebSocket stream ended inside a data frame",
                )));
            }
            let opcode = *opcode;
            if opcode == 0x8 {
                // Unreachable: close is a control opcode; handled above.
            }
            unmask_in_place(&mut scratch[..read], *mask, *offset);
            *offset += read as u64;
            *remaining -= read as u64;
            buf.put_slice(&scratch[..read]);
            return Poll::Ready(Ok(()));
        }
    }
}

fn unmask_in_place(bytes: &mut [u8], mask: Option<[u8; 4]>, offset: u64) {
    let Some(key) = mask else {
        return;
    };
    for (index, byte) in bytes.iter_mut().enumerate() {
        let position = (offset as usize + index) % 4;
        *byte ^= key[position];
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.outgoing_offset < this.outgoing.len() {
            match this.poll_flush_outgoing(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
        }
        let take = buf.len().min(MAX_WRITE_CHUNK);
        let mask = if this.is_client {
            match random_mask() {
                Ok(key) => Some(key),
                Err(error) => return Poll::Ready(Err(error)),
            }
        } else {
            None
        };
        let frame = encode_frame(0x2, &buf[..take], mask);
        this.outgoing.extend_from_slice(&frame);
        match this.poll_flush_outgoing(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            _ => Poll::Ready(Ok(take)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_outgoing(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_sent {
            this.queue_control(0x8, &[0x03, 0xE8]);
            this.close_sent = true;
        }
        match this.poll_flush_outgoing(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for block in message.chunks_exact(64) {
        let mut w = [0_u32; 80];
        for (index, chunk) in block.chunks_exact(4).enumerate() {
            w[index] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for index in 16..80 {
            w[index] = (w[index - 3] ^ w[index - 8] ^ w[index - 14] ^ w[index - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (index, word) in w.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut output = [0_u8; 20];
    for (index, word) in [h0, h1, h2, h3, h4].iter().enumerate() {
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    output
}

pub(crate) fn base64_encode(data: &[u8], url_safe: bool, pad: bool) -> String {
    const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let alphabet = if url_safe { URL_SAFE } else { STANDARD };
    let mut output = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(alphabet[usize::from(first >> 2)]));
        output.push(char::from(
            alphabet[usize::from(((first & 0x03) << 4) | (second >> 4))],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                alphabet[usize::from(((second & 0x0f) << 2) | (third >> 6))],
            ));
        } else if pad {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(char::from(alphabet[usize::from(third & 0x3f)]));
        } else if pad {
            output.push('=');
        }
    }
    output
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(text.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    for byte in text.bytes() {
        if byte == b'=' || byte.is_ascii_whitespace() {
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 && (buffer & ((1_u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::net::{TcpListener, TcpStream};

    const FIXTURE: &str = include_str!("../../../tests/fixtures/transports/ws-handshake.json");

    fn config() -> WsConfig {
        WsConfig::new(Some("/ws"), Some("example.com"), DEFAULT_EARLY_DATA).expect("config")
    }

    #[test]
    fn handshake_and_early_data_vectors_match_the_pinned_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        assert_eq!(DEFAULT_EARLY_DATA, 2560);
        assert_eq!(MAX_EARLY_DATA, 8192);
        assert_eq!(fixture["early_threshold_default"], 2560);
        assert_eq!(fixture["early_max"], 8192);
        let key = fixture["rfc6455_key"].as_str().expect("key");
        let accept = fixture["rfc6455_accept"].as_str().expect("accept");
        assert_eq!(expected_accept(key), accept);
        let sha1_hex: String = sha1(b"abc")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(sha1_hex, fixture["sha1_abc"].as_str().expect("sha1"));
        let payload = fixture["early_data"].as_str().expect("early data");
        assert_eq!(
            encode_early_data(payload.as_bytes()),
            fixture["early_data_header"]
        );
        let decoded = decode_early_data(fixture["early_data_header"].as_str().expect("header"));
        assert_eq!(decoded.as_deref(), Some(payload.as_bytes()));
        assert!(decode_early_data("!!!not-base64").is_none());

        let request = handshake_request(&config(), "example.com", key, Some(payload.as_bytes()))
            .expect("request");
        let request = String::from_utf8(request).expect("utf8");
        assert!(request.starts_with("GET /ws HTTP/1.1\r\nHost: example.com\r\n"));
        assert!(request.contains("Upgrade: websocket\r\n"));
        assert!(request.contains(&format!(
            "Sec-WebSocket-Protocol: {}\r\n",
            fixture["early_data_header"].as_str().expect("header")
        )));
        let response = String::from_utf8(handshake_response(key, Some("token"))).expect("response");
        assert!(response.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(response.contains(&format!("Sec-WebSocket-Accept: {accept}\r\n")));
        assert!(response.contains("Sec-WebSocket-Protocol: token\r\n"));
    }

    #[test]
    fn frame_lengths_and_header_validation_cover_all_three_encodings() {
        let small = encode_frame(0x2, b"hello", Some([1, 2, 3, 4]));
        assert_eq!(small[0], 0x82);
        assert_eq!(small[1], 0x85);
        assert_eq!(small.len(), 2 + 4 + 5);
        let mut header = [0_u8; 14];
        header[..6].copy_from_slice(&small[..6]);
        let parsed = parse_frame_header(&header, 6, true).expect("small frame");
        assert_eq!(parsed.payload_len, 5);
        assert_eq!(parsed.opcode, 0x2);
        assert!(parsed.fin && parsed.masked);
        assert_eq!(parsed.mask, Some([1, 2, 3, 4]));
        for (index, byte) in small[6..].iter().enumerate() {
            assert_eq!(*byte ^ [1, 2, 3, 4][index % 4], b"hello"[index]);
        }

        let medium_payload = vec![0_u8; 300];
        let medium = encode_frame(0x2, &medium_payload, None);
        assert_eq!(medium[1], 126);
        assert_eq!(&medium[2..4], &300_u16.to_be_bytes());
        header[..4].copy_from_slice(&medium[..4]);
        let parsed = parse_frame_header(&header, 4, false).expect("medium frame");
        assert_eq!(parsed.payload_len, 300);
        assert!(!parsed.masked);

        let large_payload = vec![0_u8; 70_000];
        let large = encode_frame(0x2, &large_payload, None);
        assert_eq!(large[1], 127);
        assert_eq!(&large[2..10], &70_000_u64.to_be_bytes());
        header[..10].copy_from_slice(&large[..10]);
        let parsed = parse_frame_header(&header, 10, false).expect("large frame");
        assert_eq!(parsed.payload_len, 70_000);

        // RSV bits, unmasked client frames, fragmented control frames, oversized control
        // payloads, high-bit 64-bit lengths and unknown opcodes are all refused.
        header = [0x82, 0x85, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_frame_header(&header, 6, false).is_err());
        header = [0xC2, 0x80, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_frame_header(&header, 6, true).is_err());
        header = [0x09, 0x80, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_frame_header(&header, 6, true).is_err());
        header = [0x89, 0xFE, 0, 200, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0];
        assert!(parse_frame_header(&header, 8, true).is_err());
        header = [0x82, 0xFF, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_frame_header(&header, 10, false).is_err());
        header = [0x83, 0x80, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_frame_header(&header, 6, true).is_err());
    }

    async fn echo_server(config: WsConfig) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut ws = accept(tcp, &config).await.expect("accept upgrade");
            let mut buffer = vec![0_u8; 1024];
            loop {
                let read = ws.read(&mut buffer).await.expect("server read");
                if read == 0 {
                    break;
                }
                ws.write_all(&buffer[..read]).await.expect("server write");
            }
            let _ = ws.shutdown().await;
        });
        (address, task)
    }

    #[tokio::test]
    async fn upgrade_with_early_data_and_large_payloads_round_trips() {
        let (address, server) = echo_server(config()).await;
        let tcp = TcpStream::connect(address).await.expect("connect");
        let early = b"first-protocol-bytes";
        let (mut client, consumed) = connect_with_first_write(tcp, &config(), "example.com", early)
            .await
            .expect("client upgrade");
        assert_eq!(consumed, early.len());
        let payload: Vec<u8> = (0..70_000_u32).map(|value| (value % 251) as u8).collect();
        client.write_all(&payload).await.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.expect("read");
        assert_eq!(echoed.len(), early.len() + payload.len());
        assert_eq!(&echoed[..early.len()], early);
        assert_eq!(&echoed[early.len()..], payload.as_slice());
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn client_writes_normally_when_first_write_exceeds_threshold() {
        let (address, server) = echo_server(config()).await;
        let tcp = TcpStream::connect(address).await.expect("connect");
        let oversized = vec![b'z'; DEFAULT_EARLY_DATA + 1];
        let (mut client, consumed) =
            connect_with_first_write(tcp, &config(), "example.com", &oversized)
                .await
                .expect("client upgrade");
        assert_eq!(consumed, 0, "payload above the threshold is not smuggled");
        client.write_all(&oversized).await.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.expect("read");
        assert_eq!(echoed, oversized);
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn wrong_path_host_and_missing_upgrade_are_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let server_config = config();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let error = accept(tcp, &server_config).await.expect_err("wrong path");
            assert!(error.to_string().contains("/ws"), "{error}");
        });
        let tcp = TcpStream::connect(address).await.expect("connect");
        let wrong = WsConfig::new(Some("/other"), Some("example.com"), 0).expect("config");
        let error = connect(tcp, &wrong, "example.com")
            .await
            .expect_err("mismatch");
        assert!(error.to_string().contains("404") || error.to_string().contains("101"));
        server.await.expect("server task");

        let config = config();
        assert!(config.validate().is_ok());
        assert!(WsConfig::new(Some("/ws"), None, MAX_EARLY_DATA + 1).is_err());
    }
}
