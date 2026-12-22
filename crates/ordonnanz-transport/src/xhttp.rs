//! XHTTP stream-one framing (T-05) with the default padding placement.
//!
//! Under REALITY the reference dialer resolves `mode=auto` to `stream-one`: one HTTP request
//! whose request body is the upload stream and whose response body is the download stream.
//! The default `x_padding_bytes` range is 100–1000 and non-obfuscated padding is carried as
//! `Referer: <scheme>://<authority><path>?x_padding=XXXX…`; a stream-one request carries
//! `Content-Type: application/grpc` and a chunked body, and the server answers with an SSE
//! content type plus a chunked body (`Cache-Control: no-store`, `X-Accel-Buffering: no`,
//! `X-Padding`). The browser headers use fixed versions; the reference dialer varies the
//! Chrome version with CPU-seeded randomness, which does not affect framing acceptance.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;

/// Default padding range for XHTTP.
pub const DEFAULT_PADDING_FROM: u32 = 100;
/// Default padding range upper bound.
pub const DEFAULT_PADDING_TO: u32 = 1000;
/// Default uplink HTTP method.
pub const DEFAULT_UPLINK_METHOD: &str = "POST";
/// Padding query key used by the non-obfuscated placement.
pub const PADDING_KEY: &str = "x_padding";
/// Default browser-shaped User-Agent header.
pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// An XHTTP operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhttpMode {
    /// Resolve from transport security: stream-one under REALITY, packet-up otherwise.
    Auto,
    /// One bidirectional HTTP request.
    StreamOne,
    /// Separate down stream and up stream.
    StreamUp,
    /// Separate GET stream and POST packets.
    PacketUp,
}

impl XhttpMode {
    /// Parse a configuration value.
    ///
    /// # Errors
    ///
    /// Returns [`XhttpError::InvalidMode`] for an unknown mode name.
    pub fn parse(name: &str) -> Result<Self, XhttpError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "stream-one" => Ok(Self::StreamOne),
            "stream-up" => Ok(Self::StreamUp),
            "packet-up" => Ok(Self::PacketUp),
            other => Err(XhttpError::InvalidMode(other.to_string())),
        }
    }

    /// The configuration name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::StreamOne => "stream-one",
            Self::StreamUp => "stream-up",
            Self::PacketUp => "packet-up",
        }
    }
}

/// Where session and sequence metadata are carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Placement {
    /// Appended to the URL path.
    #[default]
    Path,
    /// Query parameter.
    Query,
    /// HTTP header.
    Header,
    /// Cookie.
    Cookie,
}

/// Inclusive padding length range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingRange {
    /// Shortest accepted padding.
    pub from: u32,
    /// Longest accepted padding.
    pub to: u32,
}

impl Default for PaddingRange {
    fn default() -> Self {
        Self {
            from: DEFAULT_PADDING_FROM,
            to: DEFAULT_PADDING_TO,
        }
    }
}

impl PaddingRange {
    /// Parse `FROM-TO` or a single number.
    ///
    /// # Errors
    ///
    /// Returns [`XhttpError::InvalidPaddingRange`] for a malformed or empty range.
    pub fn parse(text: &str) -> Result<Self, XhttpError> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(Self::default());
        }
        let (from, to) = match text.split_once('-') {
            Some((from, to)) => (from.trim(), to.trim()),
            None => (text, text),
        };
        let parse = |value: &str| -> Result<u32, XhttpError> {
            value
                .parse::<u32>()
                .map_err(|_| XhttpError::InvalidPaddingRange(text.to_string()))
        };
        let from = parse(from)?;
        let to = parse(to)?;
        // Xray's GetNormalizedXPaddingBytes falls back to 100..=1000 whenever To is zero.
        if to == 0 {
            return Ok(Self::default());
        }
        if from > to {
            return Err(XhttpError::InvalidPaddingRange(text.to_string()));
        }
        Ok(Self { from, to })
    }

    /// Deterministically pick a length in `from..=to` from an entropy value.
    pub fn choose(self, entropy: u32) -> u32 {
        if self.to <= self.from {
            self.from
        } else {
            self.from + entropy % (self.to - self.from + 1)
        }
    }

    /// Whether a padding length is accepted.
    pub fn accepts(self, length: u32) -> bool {
        length >= self.from && length <= self.to
    }
}

/// XHTTP transport settings needed by the stream-one helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpConfig {
    /// URL path without the query.
    pub path: String,
    /// Raw query string, when the configured path carried one.
    pub query: String,
    /// Requested mode.
    pub mode: XhttpMode,
    /// Padding length range.
    pub padding: PaddingRange,
    /// Method used for the uplink request.
    pub uplink_method: String,
    /// Session id placement.
    pub session_placement: Placement,
    /// Sequence placement.
    pub seq_placement: Placement,
}

impl Default for XhttpConfig {
    fn default() -> Self {
        Self {
            path: "/".to_string(),
            query: String::new(),
            mode: XhttpMode::Auto,
            padding: PaddingRange::default(),
            uplink_method: DEFAULT_UPLINK_METHOD.to_string(),
            session_placement: Placement::Path,
            seq_placement: Placement::Path,
        }
    }
}

impl XhttpConfig {
    /// Build settings from the canonical transport fields.
    ///
    /// # Errors
    ///
    /// Returns [`XhttpError`] for an unknown mode, bad padding range or non-rooted path.
    pub fn from_settings(
        path: Option<&str>,
        mode: Option<&str>,
        x_padding_bytes: Option<&str>,
    ) -> Result<Self, XhttpError> {
        let raw_path = path.unwrap_or("/");
        let (path_part, query) = match raw_path.split_once('?') {
            Some((path, query)) => (path.to_string(), query.to_string()),
            None => (raw_path.to_string(), String::new()),
        };
        if path_part.contains("://") || path_part.contains(char::is_whitespace) {
            return Err(XhttpError::InvalidPath(raw_path.to_string()));
        }
        let mode = XhttpMode::parse(mode.unwrap_or("auto"))?;
        let padding = PaddingRange::parse(x_padding_bytes.unwrap_or(""))?;
        Ok(Self {
            path: path_part,
            query,
            mode,
            padding,
            ..Self::default()
        })
    }

    /// The normalized request path: always starts with `/`, and ends with `/` when session or
    /// sequence metadata is placed in the path.
    pub fn normalized_path(&self) -> String {
        let mut path = if self.path.starts_with('/') {
            self.path.clone()
        } else {
            format!("/{}", self.path)
        };
        if (matches!(self.session_placement, Placement::Path)
            || matches!(self.seq_placement, Placement::Path))
            && !path.ends_with('/')
        {
            path.push('/');
        }
        path
    }

    /// Resolve the mode the dialer uses.
    pub fn effective_mode(&self, reality: bool, has_download_settings: bool) -> XhttpMode {
        match self.mode {
            XhttpMode::Auto => {
                if reality {
                    if has_download_settings {
                        XhttpMode::StreamUp
                    } else {
                        XhttpMode::StreamOne
                    }
                } else {
                    XhttpMode::PacketUp
                }
            }
            other => other,
        }
    }
}

/// Build the HTTP/1.1 request head for a stream-one connection.
///
/// The caller sends the returned head, then chunk-encodes the upload bytes (the first bytes
/// are the VLESS request header), and finishes with [`encode_last_chunk`].
///
/// # Errors
///
/// Returns [`XhttpError::InvalidPaddingLength`] when `padding_len` is outside the configured
/// range.
pub fn stream_one_request_head(
    config: &XhttpConfig,
    scheme: &str,
    authority: &str,
    padding_len: u32,
) -> Result<Vec<u8>, XhttpError> {
    if !config.padding.accepts(padding_len) {
        return Err(XhttpError::InvalidPaddingLength(padding_len));
    }
    let path = config.normalized_path();
    let target = if config.query.is_empty() {
        path.clone()
    } else {
        format!("{path}?{}", config.query)
    };
    let padding = "X".repeat(padding_len as usize);
    let separator = if config.query.is_empty() { '?' } else { '&' };
    let referer = format!("{scheme}://{authority}{target}{separator}{PADDING_KEY}={padding}");
    let method = config.uplink_method.to_ascii_uppercase();
    let head = format!(
        "{method} {target} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {DEFAULT_USER_AGENT}\r\nSec-CH-UA: \"Not_A Brand\";v=\"99\", \"Chromium\";v=\"131\", \"Google Chrome\";v=\"131\"\r\nSec-CH-UA-Mobile: ?0\r\nSec-CH-UA-Platform: \"Windows\"\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.9\r\nDNT: 1\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: empty\r\nSec-Fetch-Site: same-origin\r\nPriority: u=1, i\r\nCache-Control: no-cache\r\nPragma: no-cache\r\nReferer: {referer}\r\nContent-Type: application/grpc\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    Ok(head.into_bytes())
}

/// The response head the reference server sends for a stream-one connection.
///
/// The server sets `Access-Control-Allow-Origin` (the request origin or `*`), a random
/// `X-Padding: XXX…` header, `X-Accel-Buffering: no`, `Cache-Control: no-store` and the SSE
/// content type so proxies do not buffer the body.
///
/// # Errors
///
/// Returns [`XhttpError::InvalidPaddingLength`] when `padding_len` is zero or larger than
/// 65 536 bytes.
pub fn stream_one_response_head(
    origin: Option<&str>,
    padding_len: u32,
) -> Result<Vec<u8>, XhttpError> {
    if padding_len == 0 || padding_len > 65_536 {
        return Err(XhttpError::InvalidPaddingLength(padding_len));
    }
    let allow_origin = origin.filter(|origin| !origin.is_empty()).unwrap_or("*");
    if allow_origin.contains(['\r', '\n']) {
        return Err(XhttpError::MalformedResponse);
    }
    let padding = "X".repeat(padding_len as usize);
    let head = format!(
        "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: {allow_origin}\r\nX-Padding: {padding}\r\nX-Accel-Buffering: no\r\nCache-Control: no-store\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    Ok(head.into_bytes())
}

/// An XHTTP stream-one byte stream carried over HTTP/2 (the version Xray chooses under
/// REALITY). It is the HTTP/2 counterpart of [`XhttpStream`]: the request body is the
/// upload stream and the response body is the download stream.
pub struct H2XhttpStream {
    send: h2::SendStream<Bytes>,
    response: Option<Pin<Box<h2::client::ResponseFuture>>>,
    recv: Option<h2::RecvStream>,
    read_buffer: Vec<u8>,
    read_position: usize,
    read_eof: bool,
    write_pending: Vec<u8>,
    write_offset: usize,
    upload_closed: bool,
    _driver: Arc<H2Driver>,
}

struct H2Driver(JoinHandle<()>);

impl Drop for H2Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// One authenticated transport shared by independent HTTP/2 request streams.
#[derive(Clone)]
pub struct H2Session {
    sender: h2::client::SendRequest<Bytes>,
    driver: Arc<H2Driver>,
}

impl H2XhttpStream {
    fn poll_send_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_pending.len() {
            let remaining = self.write_pending.len() - self.write_offset;
            let capacity = self.send.capacity();
            if capacity == 0 {
                match self.send.poll_capacity(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Ok(_))) => continue,
                    Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(h2_stream_io(error))),
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "HTTP/2 XHTTP stream closed while sending",
                        )));
                    }
                }
            }
            let end = self.write_offset + capacity.min(remaining);
            let chunk = Bytes::copy_from_slice(&self.write_pending[self.write_offset..end]);
            self.send.send_data(chunk, false).map_err(h2_stream_io)?;
            self.write_offset = end;
        }
        self.write_pending.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for H2XhttpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.recv.is_none() {
            let Some(response) = this.response.as_mut() else {
                return Poll::Ready(Err(io::Error::other("HTTP/2 response is unavailable")));
            };
            match response.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(h2_stream_io(error))),
                Poll::Ready(Ok(response)) => {
                    if response.status() != http::StatusCode::OK {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("HTTP status {}", response.status().as_u16()),
                        )));
                    }
                    this.recv = Some(response.into_body());
                    this.response = None;
                }
            }
        }
        loop {
            if this.read_position < this.read_buffer.len() {
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                let take = (this.read_buffer.len() - this.read_position).min(buf.remaining());
                buf.put_slice(&this.read_buffer[this.read_position..this.read_position + take]);
                this.read_position += take;
                if this.read_position == this.read_buffer.len() {
                    this.read_buffer.clear();
                    this.read_position = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let Some(recv) = this.recv.as_mut() else {
                return Poll::Ready(Err(io::Error::other("HTTP/2 response is unavailable")));
            };
            match recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    let length = chunk.len();
                    if length == 0 {
                        continue;
                    }
                    recv.flow_control()
                        .release_capacity(length)
                        .map_err(h2_stream_io)?;
                    this.read_buffer.extend_from_slice(&chunk);
                }
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(h2_stream_io(error))),
                Poll::Ready(None) => {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for H2XhttpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.upload_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 XHTTP upload stream is closed",
            )));
        }
        match this.poll_send_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_CHUNK_PLAINTEXT);
        this.write_pending = buf[..take].to_vec();
        this.write_offset = 0;
        this.send.reserve_capacity(take);
        if let Poll::Ready(Err(error)) = this.poll_send_pending(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_send_pending(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.upload_closed {
            match this.poll_send_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            this.send
                .send_data(Bytes::new(), true)
                .map_err(h2_stream_io)?;
            this.upload_closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

const MAX_CHUNK_PLAINTEXT: usize = 16 * 1024;

fn h2_stream_io(error: h2::Error) -> io::Error {
    if let Some(io_error) = error.get_io() {
        return io::Error::new(io_error.kind(), error.to_string());
    }
    io::Error::other(error)
}

/// Open a stream-one XHTTP request over HTTP/2 on an established transport.
///
/// The request head is sent before this returns and the response status is checked; the
/// returned stream carries the upload (request body) and download (response body) bytes.
///
/// # Errors
///
/// Returns [`XhttpError`] for an invalid padding length, authority or path, an HTTP/2
/// handshake/request failure, or a non-200 response.
pub async fn open_h2_stream_one<S>(
    stream: S,
    config: &XhttpConfig,
    scheme: &str,
    authority: &str,
    padding_len: u32,
) -> Result<H2XhttpStream, XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    H2Session::connect(stream)
        .await?
        .open(config, scheme, authority, padding_len)
        .await
}

impl H2Session {
    /// Start an HTTP/2 driver on a stream supplied by the connector.
    ///
    /// # Errors
    /// Returns an error when the HTTP/2 handshake fails.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        stream: S,
    ) -> Result<Self, XhttpError> {
        let mut builder = h2::client::Builder::new();
        builder.initial_connection_window_size(4 * 1024 * 1024);
        let (sender, connection) = builder
            .handshake::<S, Bytes>(stream)
            .await
            .map_err(|error| XhttpError::H2(error.to_string()))?;
        let driver = Arc::new(H2Driver(tokio::spawn(async move {
            let _ = connection.await;
        })));
        Ok(Self { sender, driver })
    }

    /// Avoid queueing more work behind a closed or busy transport.
    pub fn available(&self) -> bool {
        // The pool owns one reference. Each checked-out session reserves a
        // slot until the stream takes over that reference or opening fails.
        let limit = self.sender.current_max_send_streams().min(8);
        !self.driver.0.is_finished() && Arc::strong_count(&self.driver) <= limit
    }

    /// Begin an independent upload/download pair. Dropping it leaves sibling streams intact.
    ///
    /// # Errors
    /// Returns an error for invalid request settings or a closed connection.
    pub async fn open(
        &self,
        config: &XhttpConfig,
        scheme: &str,
        authority: &str,
        padding_len: u32,
    ) -> Result<H2XhttpStream, XhttpError> {
        if !config.padding.accepts(padding_len) {
            return Err(XhttpError::InvalidPaddingLength(padding_len));
        }
        let path = config.normalized_path();
        let target = if config.query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{}", config.query)
        };
        let padding = "X".repeat(padding_len as usize);
        let separator = if config.query.is_empty() { '?' } else { '&' };
        let referer = format!("{scheme}://{authority}{target}{separator}{PADDING_KEY}={padding}");
        let uri = http::Uri::builder()
            .scheme(scheme)
            .authority(authority)
            .path_and_query(target.as_str())
            .build()
            .map_err(|_| XhttpError::InvalidPath(target.clone()))?;
        let mut sender = self
            .sender
            .clone()
            .ready()
            .await
            .map_err(|error| XhttpError::H2(error.to_string()))?;
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(http::header::USER_AGENT, DEFAULT_USER_AGENT)
            .header(http::header::ACCEPT, "*/*")
            .header(http::header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
            .header(
                "sec-ch-ua",
                r#""Not_A Brand";v="99", "Chromium";v="131", "Google Chrome";v="131""#,
            )
            .header("sec-ch-ua-mobile", "?0")
            .header("sec-ch-ua-platform", r#""Windows""#)
            .header("dnt", "1")
            .header("sec-fetch-mode", "cors")
            .header("sec-fetch-dest", "empty")
            .header("sec-fetch-site", "same-origin")
            .header("priority", "u=1, i")
            .header(http::header::CACHE_CONTROL, "no-cache")
            .header(http::header::PRAGMA, "no-cache")
            .header(http::header::REFERER, referer)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .body(())
            .map_err(|error| XhttpError::H2(error.to_string()))?;
        let (response_future, send) = sender
            .send_request(request, false)
            .map_err(|error| XhttpError::H2(error.to_string()))?;
        Ok(H2XhttpStream {
            send,
            response: Some(Box::pin(response_future)),
            recv: None,
            read_buffer: Vec::new(),
            read_position: 0,
            read_eof: false,
            write_pending: Vec::new(),
            write_offset: 0,
            upload_closed: false,
            _driver: self.driver.clone(),
        })
    }
}

/// A parsed HTTP/1.x response status line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpResponseHead {
    /// Three-digit status code.
    pub status: u16,
    /// Byte offset just past the header terminator.
    pub header_end: usize,
}

/// Parse the status line and find the end of the headers.
///
/// # Errors
///
/// Returns [`XhttpError::MalformedResponse`] when the response is not HTTP/1.x or lacks the
/// header terminator.
pub fn parse_response_head(bytes: &[u8]) -> Result<HttpResponseHead, XhttpError> {
    let header_end = find_subslice(bytes, b"\r\n\r\n")
        .map(|index| index + 4)
        .ok_or(XhttpError::MalformedResponse)?;
    let head = &bytes[..header_end];
    let first_line_end = find_subslice(head, b"\r\n").ok_or(XhttpError::MalformedResponse)?;
    let status_line =
        std::str::from_utf8(&head[..first_line_end]).map_err(|_| XhttpError::MalformedResponse)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(XhttpError::MalformedResponse)?;
    if !version.starts_with("HTTP/1.") {
        return Err(XhttpError::MalformedResponse);
    }
    let status = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or(XhttpError::MalformedResponse)?;
    Ok(HttpResponseHead { status, header_end })
}

/// One incoming HTTP request as the server sees it, for validation.
#[derive(Debug, Clone, Copy)]
pub struct IncomingRequest<'a> {
    /// Request method.
    pub method: &'a str,
    /// Request target (path and optional query).
    pub target: &'a str,
    /// Request headers as name/value pairs.
    pub headers: &'a [(&'a str, &'a str)],
}

/// What validation extracted from a stream-one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedStreamOne {
    /// Padding length that passed the configured range.
    pub padding_len: u32,
}

/// Validate a stream-one request: method, exact normalized path and padding length.
///
/// # Errors
///
/// Returns [`XhttpError::UnexpectedMethod`], [`XhttpError::PathMismatch`],
/// [`XhttpError::MissingPadding`] or [`XhttpError::InvalidPaddingLength`].
pub fn validate_stream_one_request(
    config: &XhttpConfig,
    request: &IncomingRequest<'_>,
) -> Result<ValidatedStreamOne, XhttpError> {
    let method = request.method.to_ascii_uppercase();
    let uplink = config.uplink_method.to_ascii_uppercase();
    if method != uplink && method != "GET" {
        return Err(XhttpError::UnexpectedMethod(request.method.to_string()));
    }
    let (path, query) = match request.target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (request.target, None),
    };
    if path != config.normalized_path() {
        return Err(XhttpError::PathMismatch);
    }
    let referer = request
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("referer"))
        .map(|(_, value)| *value)
        .filter(|value| !value.is_empty());
    let padding = match referer {
        // Xray reads the padding from the Referer whenever one is present and does not fall
        // back to the request query in that case.
        Some(referer) => query_parameter(referer, PADDING_KEY).ok_or(XhttpError::MissingPadding)?,
        None => query
            .and_then(|query| query_parameter(query, PADDING_KEY))
            .ok_or(XhttpError::MissingPadding)?,
    };
    let length = u32::try_from(padding.len()).unwrap_or(u32::MAX);
    if !config.padding.accepts(length) || padding.is_empty() {
        return Err(XhttpError::InvalidPaddingLength(length));
    }
    Ok(ValidatedStreamOne {
        padding_len: length,
    })
}

fn query_parameter<'a>(value: &'a str, key: &str) -> Option<&'a str> {
    let query = match value.split_once('?') {
        Some((_, query)) => query,
        None => value,
    };
    for pair in query.split('&') {
        if let Some((name, parameter)) = pair.split_once('=') {
            if name == key {
                return Some(parameter);
            }
        }
    }
    None
}

/// Encode one HTTP chunk. Empty data produces no bytes (use [`encode_last_chunk`] to finish).
pub fn encode_chunk(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut encoded = format!("{:x}\r\n", data.len()).into_bytes();
    encoded.extend_from_slice(data);
    encoded.extend_from_slice(b"\r\n");
    encoded
}

/// The final zero-length HTTP chunk with no trailers.
pub fn encode_last_chunk() -> &'static [u8] {
    b"0\r\n\r\n"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodeState {
    Size,
    Data { remaining: usize },
    DataTerminator,
    Trailer,
    Done,
}

/// Incremental HTTP/1.1 chunked transfer decoder.
#[derive(Debug)]
pub struct ChunkedDecoder {
    buffer: Vec<u8>,
    state: DecodeState,
}

impl Default for ChunkedDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkedDecoder {
    /// A fresh decoder.
    pub fn new() -> Self {
        Self {
            buffer: Vec::new(),
            state: DecodeState::Size,
        }
    }

    /// Add received bytes and return the decoded payload bytes available so far.
    ///
    /// # Errors
    ///
    /// Returns [`XhttpError::MalformedChunk`] for a bad size line, missing data terminator or
    /// invalid trailer termination.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, XhttpError> {
        self.buffer.extend_from_slice(bytes);
        let mut output = Vec::new();
        loop {
            match self.state {
                DecodeState::Size => {
                    let Some(line_end) = find_subslice(&self.buffer, b"\r\n") else {
                        break;
                    };
                    let line = std::str::from_utf8(&self.buffer[..line_end]).map_err(|_| {
                        XhttpError::MalformedChunk("size line is not ASCII".to_string())
                    })?;
                    let size_text = line.split(';').next().unwrap_or("").trim();
                    let size = usize::from_str_radix(size_text, 16).map_err(|_| {
                        XhttpError::MalformedChunk(format!("bad chunk size `{size_text}`"))
                    })?;
                    self.buffer.drain(..line_end + 2);
                    if size == 0 {
                        self.state = DecodeState::Trailer;
                    } else {
                        self.state = DecodeState::Data { remaining: size };
                    }
                }
                DecodeState::Data { remaining } => {
                    if self.buffer.is_empty() {
                        break;
                    }
                    let take = remaining.min(self.buffer.len());
                    output.extend_from_slice(&self.buffer[..take]);
                    self.buffer.drain(..take);
                    let remaining = remaining - take;
                    self.state = if remaining == 0 {
                        DecodeState::DataTerminator
                    } else {
                        DecodeState::Data { remaining }
                    };
                }
                DecodeState::DataTerminator => {
                    if self.buffer.len() < 2 {
                        break;
                    }
                    if &self.buffer[..2] != b"\r\n" {
                        return Err(XhttpError::MalformedChunk(
                            "chunk data is not followed by CRLF".to_string(),
                        ));
                    }
                    self.buffer.drain(..2);
                    self.state = DecodeState::Size;
                }
                DecodeState::Trailer => {
                    if self.buffer.starts_with(b"\r\n") {
                        self.buffer.drain(..2);
                        self.state = DecodeState::Done;
                    } else if let Some(end) = find_subslice(&self.buffer, b"\r\n\r\n") {
                        self.buffer.drain(..end + 4);
                        self.state = DecodeState::Done;
                    } else {
                        break;
                    }
                }
                DecodeState::Done => break,
            }
        }
        Ok(output)
    }

    /// Whether the terminating chunk and trailers have been consumed.
    pub fn is_finished(&self) -> bool {
        self.state == DecodeState::Done
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Why an XHTTP frame or setting was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XhttpError {
    /// The mode name is not one of auto, stream-one, stream-up or packet-up.
    #[error("invalid XHTTP mode `{0}`")]
    InvalidMode(String),
    /// Padding bytes were not `FROM-TO` numbers.
    #[error("invalid x_padding_bytes range `{0}`")]
    InvalidPaddingRange(String),
    /// The path contained a scheme or whitespace.
    #[error("invalid XHTTP path `{0}`")]
    InvalidPath(String),
    /// A padding length is outside the configured range.
    #[error("padding length {0} is outside the configured range")]
    InvalidPaddingLength(u32),
    /// The response is not an HTTP/1.x status line plus headers.
    #[error("malformed HTTP response")]
    MalformedResponse,
    /// The request method is not the uplink method (or GET).
    #[error("unexpected HTTP method `{0}`")]
    UnexpectedMethod(String),
    /// The request path does not match the configured stream-one path.
    #[error("request path does not match the configured XHTTP path")]
    PathMismatch,
    /// The request has no x_padding query (in Referer or target).
    #[error("XHTTP request has no x_padding")]
    MissingPadding,
    /// A chunked body is malformed or truncated.
    #[error("malformed chunked body: {0}")]
    MalformedChunk(String),
    /// The HTTP/2 XHTTP transport failed.
    #[error("HTTP/2 XHTTP error: {0}")]
    H2(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_resolves_to_stream_one_under_reality_and_packet_up_otherwise() {
        let config = XhttpConfig::default();
        assert_eq!(config.effective_mode(true, false), XhttpMode::StreamOne);
        assert_eq!(config.effective_mode(true, true), XhttpMode::StreamUp);
        assert_eq!(config.effective_mode(false, false), XhttpMode::PacketUp);
        let explicit = XhttpConfig::from_settings(Some("/x"), Some("stream-one"), Some("10-20"))
            .expect("settings");
        assert_eq!(explicit.effective_mode(false, false), XhttpMode::StreamOne);
        assert_eq!(explicit.normalized_path(), "/x/");
        assert_eq!(
            XhttpConfig::from_settings(None, Some("bogus"), None),
            Err(XhttpError::InvalidMode("bogus".to_string()))
        );
        assert!(matches!(
            XhttpConfig::from_settings(Some("/"), None, Some("20-10")),
            Err(XhttpError::InvalidPaddingRange(_))
        ));
        // Xray treats a zero upper bound as "use the default 100..1000 range".
        assert_eq!(
            XhttpConfig::from_settings(Some("/"), None, Some("0"))
                .expect("zero range")
                .padding,
            PaddingRange::default()
        );
        let explicit_zero_from =
            XhttpConfig::from_settings(Some("/"), None, Some("0-10")).expect("zero lower bound");
        assert_eq!(explicit_zero_from.padding, PaddingRange { from: 0, to: 10 });
        assert!(matches!(
            XhttpConfig::from_settings(Some("http://x"), None, None),
            Err(XhttpError::InvalidPath(_))
        ));
    }

    #[test]
    fn padding_range_parses_and_validates() {
        let range = PaddingRange::parse("100-1000").expect("range");
        assert_eq!(
            range,
            PaddingRange {
                from: 100,
                to: 1000
            }
        );
        assert_eq!(range.choose(0), 100);
        assert_eq!(range.choose(900), 1000);
        assert_eq!(range.choose(901), 100);
        assert!(range.accepts(100));
        assert!(range.accepts(1000));
        assert!(!range.accepts(99));
        assert!(!range.accepts(1001));
        assert_eq!(
            PaddingRange::parse("500").expect("single"),
            PaddingRange { from: 500, to: 500 }
        );
        assert_eq!(
            PaddingRange::parse("").expect("empty"),
            PaddingRange::default()
        );
    }

    #[test]
    fn chunked_round_trip_and_edge_cases() {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&encode_chunk(b"hello "));
        encoded.extend_from_slice(&encode_chunk(b"world"));
        encoded.extend_from_slice(encode_last_chunk());
        let mut decoder = ChunkedDecoder::new();
        assert_eq!(decoder.push(&encoded).expect("decodes"), b"hello world");
        assert!(decoder.is_finished());

        // Byte-by-byte delivery, including chunk extensions and a trailer.
        let stream = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trail: yes\r\n\r\n";
        let mut decoder = ChunkedDecoder::new();
        let mut decoded = Vec::new();
        for byte in stream {
            decoded.extend_from_slice(&decoder.push(std::slice::from_ref(byte)).expect("decodes"));
        }
        assert_eq!(decoded, b"hello world");
        assert!(decoder.is_finished());

        // Truncated body is not finished and returns only complete data.
        let mut decoder = ChunkedDecoder::new();
        assert_eq!(decoder.push(b"5\r\nhel").expect("partial"), b"hel");
        assert!(!decoder.is_finished());

        // Missing data terminator is refused.
        let mut decoder = ChunkedDecoder::new();
        assert!(matches!(
            decoder.push(b"5\r\nhelloXX"),
            Err(XhttpError::MalformedChunk(_))
        ));

        // Bad size line is refused.
        let mut decoder = ChunkedDecoder::new();
        assert!(matches!(
            decoder.push(b"zz\r\n"),
            Err(XhttpError::MalformedChunk(_))
        ));
    }
    #[tokio::test]
    async fn h2_stream_one_round_trips_bidirectional_bodies() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut connection = h2::server::handshake(socket).await.expect("handshake");
            let mut handler = None;
            while let Some(result) = connection.accept().await {
                let (request, mut respond) = result.expect("request");
                handler = Some(tokio::spawn(async move {
                    assert_eq!(request.method(), http::Method::POST);
                    assert_eq!(request.uri().path(), "/");
                    let response = http::Response::builder()
                        .status(200)
                        .body(())
                        .expect("response");
                    let mut send = respond
                        .send_response(response, false)
                        .expect("send response");
                    send.send_data(Bytes::from_static(b"download"), true)
                        .expect("send data");
                    let mut body = request.into_body();
                    let mut received = Vec::new();
                    while let Some(chunk) = body.data().await {
                        let chunk = chunk.expect("chunk");
                        received.extend_from_slice(&chunk);
                        body.flow_control()
                            .release_capacity(chunk.len())
                            .expect("release");
                    }
                    assert_eq!(received, b"upload payload");
                }));
            }
            if let Some(handle) = handler {
                handle.await.expect("handler");
            }
        });
        let config = XhttpConfig::from_settings(Some("/"), Some("stream-one"), Some("100-1000"))
            .expect("config");
        let tcp = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let mut stream = open_h2_stream_one(tcp, &config, "http", &address.to_string(), 120)
            .await
            .expect("open");
        stream
            .write_all(b"upload payload")
            .await
            .expect("write upload");
        stream.shutdown().await.expect("shutdown upload");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read download");
        assert_eq!(response, b"download");
        drop(stream);
        server.await.expect("server");
    }
    #[tokio::test]
    async fn h2_reuse_tracks_peer_capacity_and_closure() {
        use tokio::io::AsyncReadExt;
        let (client, server) = tokio::io::duplex(8192);
        let peer = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .max_concurrent_streams(1)
                .handshake::<_, Bytes>(server)
                .await
                .unwrap();
            let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            send.send_data(Bytes::from_static(b"ok"), false).unwrap();
            while connection.accept().await.is_some() {}
        });
        let config =
            XhttpConfig::from_settings(Some("/"), Some("stream-one"), Some("100-1000")).unwrap();
        let session = H2Session::connect(client).await.unwrap();
        let mut first = session
            .open(&config, "https", "example.org", 120)
            .await
            .unwrap();
        let mut reply = [0; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            first.read_exact(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&reply, b"ok");
        assert!(
            !session.available(),
            "peer has just one open slot, already in use"
        );
        drop(first);
        assert!(session.available());
        peer.abort();
        let _ = peer.await;
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while session.available() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h2_session_keeps_sibling_alive_after_drop() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, server) = tokio::io::duplex(128 * 1024);
        let task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let mut count = 0;
            while let Some(result) = connection.accept().await {
                let (request, mut respond) = result.unwrap();
                count += 1;
                let mut tx = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                tokio::spawn(async move {
                    let mut body = request.into_body();
                    if let Some(Ok(bytes)) = body.data().await {
                        let _ = tx.send_data(bytes, true);
                    }
                });
            }
            count
        });
        let config =
            XhttpConfig::from_settings(Some("/"), Some("stream-one"), Some("100-1000")).unwrap();
        let session = H2Session::connect(client).await.unwrap();
        let mut a = session
            .open(&config, "https", "example.org", 120)
            .await
            .unwrap();
        let mut b = session
            .open(&config, "https", "example.org", 120)
            .await
            .unwrap();
        a.write_all(b"first").await.unwrap();
        a.shutdown().await.unwrap();
        let mut first = Vec::new();
        a.read_to_end(&mut first).await.unwrap();
        assert_eq!(first, b"first");
        drop(a);
        drop(session);
        b.write_all(b"second").await.unwrap();
        b.shutdown().await.unwrap();
        let mut second = Vec::new();
        b.read_to_end(&mut second).await.unwrap();
        assert_eq!(second, b"second");
        drop(b);
        assert_eq!(task.await.unwrap(), 2);
    }
}
