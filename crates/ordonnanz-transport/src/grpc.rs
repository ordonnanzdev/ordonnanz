//! gRPC transport (`T-03`): Xray-compatible service paths, gRPC message framing,
//! `Hunk`/`MultiHunk` protobuf payloads and HTTP/2 streaming over any async stream.
//!
//! A gRPC message is `compressed(1=0) | length(4 BE) | protobuf`. `Tun` carries `Hunk`
//! (`bytes data = 1`) and `TunMulti` carries `MultiHunk` (`repeated bytes data = 1`).
//! Service paths follow Xray's `serviceName` normalization (`/{service}/Tun` and
//! `/{service}/TunMulti`, with custom absolute paths split by `|`). HTTP/2 flow control is
//! honoured by reserving and waiting for send capacity in bounded chunks and releasing
//! receive capacity after buffering, with configurable initial stream window, message size
//! and decoder buffer limits.

use std::io;

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::{HeaderMap, Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinHandle;

/// gRPC content type.
pub const GRPC_CONTENT_TYPE: &str = "application/grpc";
/// Default maximum decoded gRPC message size (4 MiB, matching gRPC defaults).
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;
/// Default decoder buffer limit (two maximum-size messages plus frame overhead).
pub const DEFAULT_MAX_BUFFER_BYTES: usize = 8 * 1024 * 1024;
/// gRPC frame header length (`compressed` flag plus 32-bit length).
pub const FRAME_HEADER_LEN: usize = 5;
/// Protobuf tag for field 1, length-delimited (`(1 << 3) | 2`).
const FIELD_ONE_TAG: u8 = 0x0a;
/// Maximum accepted HTTP/2 initial window (RFC 9113 `SETTINGS_INITIAL_WINDOW_SIZE`).
pub const MAX_WINDOW_SIZE: u32 = 0x7fff_ffff;

/// Why gRPC framing or configuration was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrpcError {
    /// Input ended inside a frame header, payload or protobuf field.
    #[error("truncated gRPC data")]
    Truncated,
    /// A compressed gRPC message flag was set but compression is not negotiated.
    #[error("unsupported compressed gRPC flag {0}")]
    CompressedFlag(u8),
    /// A message exceeds the configured maximum or the 32-bit frame length.
    #[error("gRPC message of {0} bytes exceeds the maximum {1}")]
    MessageTooLarge(usize, usize),
    /// A protobuf field number or wire type is not part of Hunk/MultiHunk.
    #[error("invalid protobuf field {field} with wire type {wire_type}")]
    InvalidField {
        /// Field number encountered.
        field: u32,
        /// Wire type nibble encountered.
        wire_type: u8,
    },
    /// A protobuf varint is malformed or overflows 64 bits.
    #[error("invalid protobuf varint")]
    InvalidVarint,
    /// The decoder's pending buffer would exceed `max_buffer_bytes`.
    #[error("gRPC decoder buffer exceeds the limit of {0} bytes")]
    BufferLimit(usize),
    /// Configuration values are inconsistent or out of range.
    #[error("invalid gRPC configuration: {0}")]
    InvalidConfig(&'static str),
}

fn grpc_io(error: GrpcError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn h2_io(error: h2::Error) -> io::Error {
    io::Error::other(format!("HTTP/2 error: {error}"))
}

/// A `Hunk` protobuf message (`bytes data = 1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hunk {
    /// Payload bytes.
    pub data: Vec<u8>,
}

impl Hunk {
    /// Encode the protobuf body (empty data encodes as an empty message).
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        if !self.data.is_empty() {
            output.push(FIELD_ONE_TAG);
            encode_varint(self.data.len() as u64, &mut output);
            output.extend_from_slice(&self.data);
        }
        output
    }

    /// Decode a `Hunk` protobuf body.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcError`] for truncated fields, malformed varints or unknown fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, GrpcError> {
        let mut data = Vec::new();
        let mut cursor = 0_usize;
        while cursor < bytes.len() {
            let (key, consumed) = decode_varint(&bytes[cursor..])?;
            cursor += consumed;
            let field = key >> 3;
            let wire_type = u8::try_from(key & 0x07).unwrap_or(7);
            if field != 1 || wire_type != 2 {
                return Err(GrpcError::InvalidField {
                    field: u32::try_from(field).unwrap_or(u32::MAX),
                    wire_type,
                });
            }
            let (length, consumed) = decode_varint(&bytes[cursor..])?;
            cursor += consumed;
            let end = cursor.checked_add(length).ok_or(GrpcError::Truncated)?;
            let slice = bytes.get(cursor..end).ok_or(GrpcError::Truncated)?;
            data = slice.to_vec();
            cursor = end;
        }
        Ok(Self { data })
    }
}

/// A `MultiHunk` protobuf message (`repeated bytes data = 1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiHunk {
    /// Chunks carried in the message.
    pub data: Vec<Vec<u8>>,
}

impl MultiHunk {
    /// Encode the protobuf body; every supplied chunk is emitted as field 1.
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        for chunk in &self.data {
            output.push(FIELD_ONE_TAG);
            encode_varint(chunk.len() as u64, &mut output);
            output.extend_from_slice(chunk);
        }
        output
    }

    /// Decode a `MultiHunk` protobuf body.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcError`] for truncated fields, malformed varints or unknown fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, GrpcError> {
        let mut data = Vec::new();
        let mut cursor = 0_usize;
        while cursor < bytes.len() {
            let (key, consumed) = decode_varint(&bytes[cursor..])?;
            cursor += consumed;
            let field = key >> 3;
            let wire_type = u8::try_from(key & 0x07).unwrap_or(7);
            if field != 1 || wire_type != 2 {
                return Err(GrpcError::InvalidField {
                    field: u32::try_from(field).unwrap_or(u32::MAX),
                    wire_type,
                });
            }
            let (length, consumed) = decode_varint(&bytes[cursor..])?;
            cursor += consumed;
            let end = cursor.checked_add(length).ok_or(GrpcError::Truncated)?;
            let slice = bytes.get(cursor..end).ok_or(GrpcError::Truncated)?;
            data.push(slice.to_vec());
            cursor = end;
        }
        Ok(Self { data })
    }
}

fn encode_varint(mut value: u64, output: &mut Vec<u8>) {
    while value >= 0x80 {
        output.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

fn decode_varint(bytes: &[u8]) -> Result<(usize, usize), GrpcError> {
    let mut value = 0_u64;
    for (index, byte) in bytes.iter().enumerate() {
        if index >= 10 {
            return Err(GrpcError::InvalidVarint);
        }
        let shift = index * 7;
        let chunk = u64::from(byte & 0x7f)
            .checked_shl(u32::try_from(shift).map_err(|_| GrpcError::InvalidVarint)?)
            .ok_or(GrpcError::InvalidVarint)?;
        value |= chunk;
        if byte & 0x80 == 0 {
            let value = usize::try_from(value).map_err(|_| GrpcError::InvalidVarint)?;
            return Ok((value, index + 1));
        }
    }
    Err(GrpcError::Truncated)
}

/// Encode one uncompressed gRPC frame (`0 | length(4 BE) | payload`).
///
/// # Errors
///
/// Returns [`GrpcError::MessageTooLarge`] when the payload exceeds `max_message_size` or
/// does not fit the 32-bit frame length.
pub fn encode_frame(payload: &[u8], max_message_size: usize) -> Result<Vec<u8>, GrpcError> {
    let frame_limit = usize::try_from(u32::MAX).unwrap_or(usize::MAX);
    let limit = max_message_size.min(frame_limit);
    if payload.len() > limit {
        return Err(GrpcError::MessageTooLarge(payload.len(), limit));
    }
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.push(0);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Decode one gRPC frame from the start of `bytes`, returning payload and bytes consumed.
///
/// # Errors
///
/// Returns [`GrpcError`] for truncated headers/bodies, compression flags, or messages over
/// `max_message_size`.
pub fn decode_frame(bytes: &[u8], max_message_size: usize) -> Result<(Vec<u8>, usize), GrpcError> {
    if bytes.len() < FRAME_HEADER_LEN {
        return Err(GrpcError::Truncated);
    }
    if bytes[0] != 0 {
        return Err(GrpcError::CompressedFlag(bytes[0]));
    }
    let length = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if length > max_message_size {
        return Err(GrpcError::MessageTooLarge(length, max_message_size));
    }
    let end = FRAME_HEADER_LEN
        .checked_add(length)
        .ok_or(GrpcError::Truncated)?;
    let payload = bytes
        .get(FRAME_HEADER_LEN..end)
        .ok_or(GrpcError::Truncated)?;
    Ok((payload.to_vec(), end))
}

/// Incremental gRPC frame decoder with message and buffer limits.
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    max_message_size: usize,
    max_buffer_bytes: usize,
    buffer: Vec<u8>,
}

impl FrameDecoder {
    /// Create a decoder; the buffer limit must cover a maximum frame.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcError::InvalidConfig`] when the buffer is smaller than
    /// `max_message_size + 5`.
    pub fn new(max_message_size: usize, max_buffer_bytes: usize) -> Result<Self, GrpcError> {
        if max_message_size == 0 {
            return Err(GrpcError::InvalidConfig(
                "max_message_size must be positive",
            ));
        }
        let minimum = max_message_size
            .checked_add(FRAME_HEADER_LEN)
            .ok_or(GrpcError::InvalidConfig("max message size overflows"))?;
        if max_buffer_bytes < minimum {
            return Err(GrpcError::InvalidConfig(
                "max_buffer_bytes must be at least max_message_size + 5",
            ));
        }
        Ok(Self {
            max_message_size,
            max_buffer_bytes,
            buffer: Vec::new(),
        })
    }

    /// Pending undecoded bytes.
    pub fn pending_bytes(&self) -> usize {
        self.buffer.len()
    }

    /// Append received bytes, enforcing the buffer bound.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcError::BufferLimit`] when the pending buffer would exceed its limit.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), GrpcError> {
        let new_length = self
            .buffer
            .len()
            .checked_add(bytes.len())
            .ok_or(GrpcError::BufferLimit(self.max_buffer_bytes))?;
        if new_length > self.max_buffer_bytes {
            return Err(GrpcError::BufferLimit(self.max_buffer_bytes));
        }
        self.buffer.extend_from_slice(bytes);
        Ok(())
    }

    /// Pop one complete message, or return `None` when more bytes are needed.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcError`] for compression flags or an oversized declared length.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, GrpcError> {
        if self.buffer.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }
        if self.buffer[0] != 0 {
            return Err(GrpcError::CompressedFlag(self.buffer[0]));
        }
        let length = u32::from_be_bytes([
            self.buffer[1],
            self.buffer[2],
            self.buffer[3],
            self.buffer[4],
        ]) as usize;
        if length > self.max_message_size {
            return Err(GrpcError::MessageTooLarge(length, self.max_message_size));
        }
        let end = FRAME_HEADER_LEN
            .checked_add(length)
            .ok_or(GrpcError::Truncated)?;
        if self.buffer.len() < end {
            return Ok(None);
        }
        let message = self.buffer[FRAME_HEADER_LEN..end].to_vec();
        self.buffer.drain(..end);
        Ok(Some(message))
    }

    /// Verify no partial frame remains at end of stream.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcError::Truncated`] when bytes remain.
    pub fn finish(&self) -> Result<(), GrpcError> {
        if self.buffer.is_empty() {
            Ok(())
        } else {
            Err(GrpcError::Truncated)
        }
    }
}

fn path_escape_segment(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(text.len());
    for byte in text.as_bytes() {
        let allowed = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b':' | b'=' | b'@'
            );
        if allowed {
            output.push(char::from(*byte));
        } else {
            output.push('%');
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    output
}

/// Normalized gRPC service and stream names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcServicePaths {
    /// Escaped service name (may contain `/` for absolute custom paths).
    pub service: String,
    /// Escaped `Tun` stream path segment.
    pub tun: String,
    /// Escaped `TunMulti` stream path segment.
    pub tun_multi: String,
}

impl Default for GrpcServicePaths {
    fn default() -> Self {
        Self::from_service_name("")
    }
}

impl GrpcServicePaths {
    /// Normalize an Xray `serviceName` value.
    ///
    /// Non-absolute names are path-escaped as one segment and use `Tun`/`TunMulti`.
    /// Absolute names (`/path/stream|streamMulti`) split service path segments and stream
    /// names, escaping each segment with Go `url.PathEscape`-compatible rules.
    pub fn from_service_name(service_name: &str) -> Self {
        if !service_name.starts_with('/') {
            return Self {
                service: path_escape_segment(service_name),
                tun: "Tun".to_string(),
                tun_multi: "TunMulti".to_string(),
            };
        }
        let original_last = service_name.rfind('/').unwrap_or(0);
        let adjusted_last = if original_last < 1 { 1 } else { original_last };
        let raw_service = service_name.get(1..adjusted_last).unwrap_or("");
        let service = raw_service
            .split('/')
            .map(path_escape_segment)
            .collect::<Vec<_>>()
            .join("/");
        let ending = service_name.get(original_last + 1..).unwrap_or("");
        let mut streams = ending.split('|');
        let tun_raw = streams.next().unwrap_or("");
        let multi_raw = streams.next().unwrap_or(tun_raw);
        Self {
            service,
            tun: path_escape_segment(tun_raw),
            tun_multi: path_escape_segment(multi_raw),
        }
    }

    /// Full path for the `Tun` method.
    pub fn tun_path(&self) -> String {
        format!("/{}/{}", self.service, self.tun)
    }

    /// Full path for the `TunMulti` method.
    pub fn tun_multi_path(&self) -> String {
        format!("/{}/{}", self.service, self.tun_multi)
    }

    /// Full path selected by mode.
    pub fn path_for(&self, multi_mode: bool) -> String {
        if multi_mode {
            self.tun_multi_path()
        } else {
            self.tun_path()
        }
    }
}

/// gRPC stream kind selected by the method path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcService {
    /// `Tun` method carrying `Hunk` messages.
    Tun,
    /// `TunMulti` method carrying `MultiHunk` messages.
    TunMulti,
}

/// gRPC transport configuration and flow-control limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcConfig {
    /// Xray `serviceName` value; normalized with [`GrpcServicePaths`].
    pub service_name: Option<String>,
    /// Dial `TunMulti` instead of `Tun`.
    pub multi_mode: bool,
    /// Optional HTTP/2 initial stream receive window.
    pub initial_window_size: Option<u32>,
    /// Maximum gRPC message size accepted or sent.
    pub max_message_size: usize,
    /// Maximum buffered bytes held by the frame decoder.
    pub max_buffer_bytes: usize,
    /// Optional HTTP `user-agent` header sent by the client.
    pub user_agent: Option<String>,
}

impl Default for GrpcConfig {
    fn default() -> Self {
        Self {
            service_name: None,
            multi_mode: false,
            initial_window_size: None,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            max_buffer_bytes: DEFAULT_MAX_BUFFER_BYTES,
            user_agent: None,
        }
    }
}

impl GrpcConfig {
    /// Normalized service paths for this configuration.
    pub fn paths(&self) -> GrpcServicePaths {
        GrpcServicePaths::from_service_name(self.service_name.as_deref().unwrap_or(""))
    }

    /// Full request path for this configuration (respects `multi_mode`).
    pub fn request_path(&self) -> String {
        self.paths().path_for(self.multi_mode)
    }

    /// Validate configuration limits.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcError::InvalidConfig`] for zero window/message limits, an oversized
    /// message/buffer relation or a window above the HTTP/2 maximum.
    pub fn validate(&self) -> Result<(), GrpcError> {
        if self.max_message_size == 0 {
            return Err(GrpcError::InvalidConfig(
                "max_message_size must be positive",
            ));
        }
        if self.max_message_size > usize::try_from(u32::MAX).unwrap_or(usize::MAX) {
            return Err(GrpcError::InvalidConfig(
                "max_message_size must fit the 32-bit gRPC frame length",
            ));
        }
        let minimum_buffer = self
            .max_message_size
            .checked_add(FRAME_HEADER_LEN)
            .ok_or(GrpcError::InvalidConfig("max_buffer_bytes overflows"))?;
        if self.max_buffer_bytes < minimum_buffer {
            return Err(GrpcError::InvalidConfig(
                "max_buffer_bytes must be at least max_message_size + 5",
            ));
        }
        if let Some(window) = self.initial_window_size {
            if window == 0 || window > MAX_WINDOW_SIZE {
                return Err(GrpcError::InvalidConfig(
                    "initial_window_size must be in 1..=2^31-1",
                ));
            }
        }
        Ok(())
    }
}

fn check_grpc_status(headers: &HeaderMap) -> io::Result<()> {
    if let Some(value) = headers.get("grpc-status") {
        let text = value.to_str().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid grpc-status header")
        })?;
        if text != "0" {
            return Err(io::Error::other(format!("gRPC status {text}")));
        }
    }
    Ok(())
}

fn apply_client_window(builder: &mut h2::client::Builder, config: &GrpcConfig) {
    if let Some(window) = config.initial_window_size {
        builder.initial_window_size(window);
        builder.initial_connection_window_size(window.max(65_535));
    }
}

fn apply_server_window(builder: &mut h2::server::Builder, config: &GrpcConfig) {
    if let Some(window) = config.initial_window_size {
        builder.initial_window_size(window);
        builder.initial_connection_window_size(window.max(65_535));
    }
}

/// An active gRPC HTTP/2 bidirectional stream.
pub struct GrpcStream {
    send: SendStream<Bytes>,
    recv: RecvStream,
    decoder: FrameDecoder,
    service: GrpcService,
    max_message_size: usize,
    connection_task: JoinHandle<()>,
    send_closed: bool,
}

impl std::fmt::Debug for GrpcStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GrpcStream")
            .field("service", &self.service)
            .field("max_message_size", &self.max_message_size)
            .field("pending_bytes", &self.decoder.pending_bytes())
            .finish()
    }
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        if !self.send_closed {
            self.connection_task.abort();
        }
    }
}

impl GrpcStream {
    /// The service selected by the request path.
    pub fn service(&self) -> GrpcService {
        self.service
    }

    /// Maximum accepted message size.
    pub fn max_message_size(&self) -> usize {
        self.max_message_size
    }

    /// Pending undecoded bytes in the frame buffer.
    pub fn pending_bytes(&self) -> usize {
        self.decoder.pending_bytes()
    }

    async fn send_frame(&mut self, frame: Vec<u8>) -> io::Result<()> {
        let mut offset = 0_usize;
        self.send.reserve_capacity(frame.len());
        while offset < frame.len() {
            let capacity = self.send.capacity();
            if capacity == 0 {
                match std::future::poll_fn(|cx| self.send.poll_capacity(cx)).await {
                    Some(Ok(_)) => continue,
                    Some(Err(error)) => return Err(h2_io(error)),
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "gRPC stream closed while waiting for flow-control capacity",
                        ));
                    }
                }
            }
            let end = (offset + capacity).min(frame.len());
            self.send
                .send_data(Bytes::copy_from_slice(&frame[offset..end]), false)
                .map_err(h2_io)?;
            offset = end;
        }
        Ok(())
    }

    /// Send one gRPC message payload (5-byte header is added here).
    ///
    /// # Errors
    ///
    /// Returns an error when the frame exceeds limits or the HTTP/2 stream fails.
    pub async fn send_message(&mut self, payload: &[u8]) -> io::Result<()> {
        let frame = encode_frame(payload, self.max_message_size).map_err(grpc_io)?;
        self.send_frame(frame).await
    }

    /// Receive one gRPC message payload, releasing HTTP/2 flow-control capacity.
    ///
    /// Returns `Ok(None)` on a clean end of stream with no partial frame.
    ///
    /// # Errors
    ///
    /// Returns an error for HTTP/2 failures, non-zero `grpc-status`, malformed frames or
    /// partial trailing frames.
    pub async fn recv_message(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(message) = self.decoder.next_message().map_err(grpc_io)? {
                return Ok(Some(message));
            }
            match self.recv.data().await {
                Some(Ok(chunk)) => {
                    let length = chunk.len();
                    if length > 0 {
                        self.decoder.push(&chunk).map_err(grpc_io)?;
                        self.recv
                            .flow_control()
                            .release_capacity(length)
                            .map_err(h2_io)?;
                    }
                }
                Some(Err(error)) => return Err(h2_io(error)),
                None => {
                    if let Some(trailers) = self.recv.trailers().await.map_err(h2_io)? {
                        check_grpc_status(&trailers)?;
                    }
                    self.decoder.finish().map_err(grpc_io)?;
                    return Ok(None);
                }
            }
        }
    }

    /// Send one `Hunk` protobuf message carrying `data`.
    ///
    /// # Errors
    ///
    /// Returns transport or framing errors.
    pub async fn send_hunk(&mut self, data: &[u8]) -> io::Result<()> {
        let message = Hunk {
            data: data.to_vec(),
        }
        .encode();
        self.send_message(&message).await
    }

    /// Receive one `Hunk` message.
    ///
    /// # Errors
    ///
    /// Returns transport or protobuf decoding errors.
    pub async fn recv_hunk(&mut self) -> io::Result<Option<Hunk>> {
        match self.recv_message().await? {
            Some(message) => Ok(Some(Hunk::decode(&message).map_err(grpc_io)?)),
            None => Ok(None),
        }
    }

    /// Send one `MultiHunk` protobuf message carrying the supplied chunks.
    ///
    /// # Errors
    ///
    /// Returns transport or framing errors.
    pub async fn send_multi_hunk(&mut self, chunks: &[&[u8]]) -> io::Result<()> {
        let message = MultiHunk {
            data: chunks.iter().map(|chunk| chunk.to_vec()).collect(),
        }
        .encode();
        self.send_message(&message).await
    }

    /// Receive one `MultiHunk` message.
    ///
    /// # Errors
    ///
    /// Returns transport or protobuf decoding errors.
    pub async fn recv_multi_hunk(&mut self) -> io::Result<Option<MultiHunk>> {
        match self.recv_message().await? {
            Some(message) => Ok(Some(MultiHunk::decode(&message).map_err(grpc_io)?)),
            None => Ok(None),
        }
    }

    /// Close the send half of the stream (END_STREAM with an empty data frame).
    ///
    /// # Errors
    ///
    /// Returns the HTTP/2 error when the stream is already closed.
    pub async fn close_send(&mut self) -> io::Result<()> {
        self.send.send_data(Bytes::new(), true).map_err(h2_io)?;
        self.send_closed = true;
        Ok(())
    }
}

/// Dial a gRPC stream over an established async transport (TCP or TLS with ALPN `h2`).
///
/// The HTTP/2 connection task is spawned on the current Tokio runtime.
///
/// # Errors
///
/// Returns an error for invalid configuration/authority, HTTP/2 handshake failures, a
/// non-200 response, a wrong content type or a non-zero `grpc-status` header.
pub async fn connect<S>(stream: S, config: &GrpcConfig, authority: &str) -> io::Result<GrpcStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    config.validate().map_err(grpc_io)?;
    let paths = config.paths();
    let path = paths.path_for(config.multi_mode);
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path.as_str())
        .build()
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid gRPC authority/path: {error}"),
            )
        })?;
    let mut builder = h2::client::Builder::new();
    apply_client_window(&mut builder, config);
    let (mut sender, connection) = builder.handshake::<S, Bytes>(stream).await.map_err(h2_io)?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut request_builder = Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, GRPC_CONTENT_TYPE)
        .header("te", "trailers");
    if let Some(user_agent) = &config.user_agent {
        request_builder = request_builder.header(http::header::USER_AGENT, user_agent);
    }
    let request = match request_builder.body(()) {
        Ok(request) => request,
        Err(error) => {
            connection_task.abort();
            return Err(io::Error::new(io::ErrorKind::InvalidInput, error));
        }
    };
    let (response_future, send) = match sender.send_request(request, false) {
        Ok(pair) => pair,
        Err(error) => {
            connection_task.abort();
            return Err(h2_io(error));
        }
    };
    let response = match response_future.await {
        Ok(response) => response,
        Err(error) => {
            connection_task.abort();
            return Err(h2_io(error));
        }
    };
    if response.status() != StatusCode::OK {
        connection_task.abort();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("gRPC server answered HTTP {}", response.status()),
        ));
    }
    let content_type = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !content_type
        .to_ascii_lowercase()
        .starts_with(GRPC_CONTENT_TYPE)
    {
        connection_task.abort();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("gRPC response has unexpected content type `{content_type}`"),
        ));
    }
    if let Err(error) = check_grpc_status(response.headers()) {
        connection_task.abort();
        return Err(error);
    }
    let decoder =
        FrameDecoder::new(config.max_message_size, config.max_buffer_bytes).map_err(grpc_io)?;
    Ok(GrpcStream {
        send,
        recv: response.into_body(),
        decoder,
        service: if config.multi_mode {
            GrpcService::TunMulti
        } else {
            GrpcService::Tun
        },
        max_message_size: config.max_message_size,
        connection_task,
        send_closed: false,
    })
}

/// Accept one gRPC stream on an established async transport (TCP or TLS with ALPN `h2`).
///
/// Both `Tun` and `TunMulti` method paths are accepted, matching Xray's server that
/// registers both streams under the service name.
///
/// # Errors
///
/// Returns an error for invalid configuration, HTTP/2 handshake failures, or a request
/// with the wrong method, path or content type.
pub async fn accept<S>(stream: S, config: &GrpcConfig) -> io::Result<GrpcStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    config.validate().map_err(grpc_io)?;
    let paths = config.paths();
    let mut builder = h2::server::Builder::new();
    apply_server_window(&mut builder, config);
    let mut connection = builder.handshake::<S, Bytes>(stream).await.map_err(h2_io)?;
    let Some(result) = connection.accept().await else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "HTTP/2 peer closed before opening a gRPC stream",
        ));
    };
    let (request, mut respond) = result.map_err(h2_io)?;
    let method_ok = request.method() == http::Method::POST;
    let request_path = request.uri().path().to_string();
    let matches_tun = request_path == paths.tun_path();
    let matches_multi = request_path == paths.tun_multi_path();
    let service = if !method_ok {
        None
    } else if matches_tun && matches_multi {
        Some(if config.multi_mode {
            GrpcService::TunMulti
        } else {
            GrpcService::Tun
        })
    } else if matches_multi {
        Some(GrpcService::TunMulti)
    } else if matches_tun {
        Some(GrpcService::Tun)
    } else {
        None
    };
    let content_type = request
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let content_type_ok = content_type
        .to_ascii_lowercase()
        .starts_with(GRPC_CONTENT_TYPE);
    let Some(service) = service.filter(|_| content_type_ok) else {
        let status = if service_is_missing(method_ok, &request_path, &paths) {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        };
        if let Ok(response) = Response::builder().status(status).body(()) {
            let _ = respond.send_response(response, true);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid gRPC request: path `{request_path}`, content type `{content_type}`"),
        ));
    };
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, GRPC_CONTENT_TYPE)
        .body(())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let send = respond.send_response(response, false).map_err(h2_io)?;
    let decoder =
        FrameDecoder::new(config.max_message_size, config.max_buffer_bytes).map_err(grpc_io)?;
    let connection_task = tokio::spawn(async move {
        while let Some(result) = connection.accept().await {
            if let Ok((_request, mut respond)) = result {
                if let Ok(response) = Response::builder().status(StatusCode::NOT_FOUND).body(()) {
                    let _ = respond.send_response(response, true);
                }
            }
        }
    });
    Ok(GrpcStream {
        send,
        recv: request.into_body(),
        decoder,
        service,
        max_message_size: config.max_message_size,
        connection_task,
        send_closed: false,
    })
}

fn service_is_missing(method_ok: bool, request_path: &str, paths: &GrpcServicePaths) -> bool {
    !method_ok || (request_path != paths.tun_path() && request_path != paths.tun_multi_path())
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::net::{TcpListener, TcpStream};

    const FIXTURE: &str = include_str!("../../../tests/fixtures/transports/grpc.json");

    fn hex_decode(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("utf8");
                u8::from_str_radix(pair, 16).expect("hex")
            })
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn chunks_from(value: &serde_json::Value) -> Vec<Vec<u8>> {
        value
            .as_array()
            .expect("chunks")
            .iter()
            .map(|chunk| hex_decode(chunk.as_str().expect("chunk hex")))
            .collect()
    }

    #[test]
    fn service_paths_match_reference_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        for case in fixture["service_paths"].as_array().expect("cases") {
            let input = case["input"].as_str().expect("input");
            let paths = GrpcServicePaths::from_service_name(input);
            assert_eq!(
                paths.service,
                case["service"].as_str().expect("service"),
                "{input}"
            );
            assert_eq!(paths.tun, case["tun"].as_str().expect("tun"), "{input}");
            assert_eq!(
                paths.tun_multi,
                case["tun_multi"].as_str().expect("tun_multi"),
                "{input}"
            );
            assert_eq!(
                paths.tun_path(),
                case["tun_path"].as_str().expect("tun_path"),
                "{input}"
            );
            assert_eq!(
                paths.tun_multi_path(),
                case["tun_multi_path"].as_str().expect("tun_multi_path"),
                "{input}"
            );
            assert_eq!(paths.path_for(false), paths.tun_path());
            assert_eq!(paths.path_for(true), paths.tun_multi_path());
        }
        let config = GrpcConfig {
            service_name: Some("hello".to_string()),
            multi_mode: false,
            ..GrpcConfig::default()
        };
        assert_eq!(config.request_path(), "/hello/Tun");
        let multi = GrpcConfig {
            multi_mode: true,
            ..config
        };
        assert_eq!(multi.request_path(), "/hello/TunMulti");
        let defaults = fixture["defaults"].as_object().expect("defaults");
        assert_eq!(
            DEFAULT_MAX_MESSAGE_SIZE as u64,
            defaults["max_message_size"].as_u64().expect("max")
        );
        assert_eq!(
            DEFAULT_MAX_BUFFER_BYTES as u64,
            defaults["max_buffer_bytes"].as_u64().expect("buffer")
        );
        assert_eq!(
            GRPC_CONTENT_TYPE,
            defaults["content_type"].as_str().expect("type")
        );
        assert_eq!(GrpcServicePaths::default().tun_path(), "//Tun");
        assert_eq!(GrpcServicePaths::default().tun_multi_path(), "//TunMulti");
    }

    #[test]
    fn protobuf_and_grpc_frames_match_fixture_and_reject_malformed() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let frames = &fixture["frames"];
        let hunk_hello = frames["hunk_hello"].as_object().expect("c");
        let data = hex_decode(hunk_hello["data_hex"].as_str().expect("data"));
        let hunk = Hunk { data: data.clone() };
        let expected_proto = hunk_hello["proto_hex"].as_str().expect("proto");
        assert_eq!(hex(&hunk.encode()), expected_proto);
        assert_eq!(
            Hunk::decode(&hex_decode(expected_proto)).expect("decode"),
            hunk
        );
        let expected_frame = hunk_hello["frame_hex"].as_str().expect("frame");
        let encoded_frame = encode_frame(&hunk.encode(), DEFAULT_MAX_MESSAGE_SIZE).expect("frame");
        assert_eq!(hex(&encoded_frame), expected_frame);
        let (payload, consumed) =
            decode_frame(&hex_decode(expected_frame), DEFAULT_MAX_MESSAGE_SIZE)
                .expect("decode frame");
        assert_eq!(payload, hunk.encode());
        assert_eq!(consumed, hex_decode(expected_frame).len());

        let hunk_empty = frames["hunk_empty"].as_object().expect("empty");
        assert_eq!(
            hex(&Hunk::default().encode()),
            hunk_empty["proto_hex"].as_str().expect("empty proto")
        );
        assert_eq!(Hunk::decode(&[]).expect("empty decode"), Hunk::default());
        assert_eq!(
            hex(&encode_frame(&[], DEFAULT_MAX_MESSAGE_SIZE).expect("empty frame")),
            hunk_empty["frame_hex"].as_str().expect("empty frame")
        );
        let (empty_payload, empty_consumed) =
            decode_frame(&[0, 0, 0, 0, 0], DEFAULT_MAX_MESSAGE_SIZE).expect("empty payload");
        assert!(empty_payload.is_empty());
        assert_eq!(empty_consumed, 5);

        let multi = frames["multi"].as_object().expect("multi");
        let chunks = chunks_from(&multi["chunks_hex"]);
        let message = MultiHunk { data: chunks };
        let expected_multi_proto = multi["proto_hex"].as_str().expect("multi proto");
        assert_eq!(hex(&message.encode()), expected_multi_proto);
        assert_eq!(
            MultiHunk::decode(&hex_decode(expected_multi_proto)).expect("decode multi"),
            message
        );
        assert_eq!(
            hex(&encode_frame(&message.encode(), DEFAULT_MAX_MESSAGE_SIZE).expect("frame multi")),
            multi["frame_hex"].as_str().expect("multi frame")
        );
        let multi_empty = frames["multi_with_empty"].as_object().expect("multi empty");
        let with_empty = MultiHunk {
            data: chunks_from(&multi_empty["chunks_hex"]),
        };
        assert_eq!(
            hex(&with_empty.encode()),
            multi_empty["proto_hex"].as_str().expect("proto")
        );
        assert_eq!(
            MultiHunk::decode(&hex_decode(
                multi_empty["proto_hex"].as_str().expect("proto")
            ))
            .expect("decode empty chunk"),
            with_empty
        );
        assert_eq!(
            hex(&encode_frame(&with_empty.encode(), DEFAULT_MAX_MESSAGE_SIZE).expect("frame")),
            multi_empty["frame_hex"].as_str().expect("frame")
        );

        assert_eq!(Hunk::decode(&[FIELD_ONE_TAG]), Err(GrpcError::Truncated));
        assert_eq!(
            Hunk::decode(&[0x12, 0x00]),
            Err(GrpcError::InvalidField {
                field: 2,
                wire_type: 2
            })
        );
        assert_eq!(
            Hunk::decode(&[0x08, 0x01]),
            Err(GrpcError::InvalidField {
                field: 1,
                wire_type: 0
            })
        );
        assert_eq!(
            MultiHunk::decode(&[FIELD_ONE_TAG, 0x02, b'a']),
            Err(GrpcError::Truncated)
        );
        assert_eq!(
            Hunk::decode(&[FIELD_ONE_TAG, 0x80, 0x80]),
            Err(GrpcError::Truncated)
        );
        let mut overlong_varint = vec![FIELD_ONE_TAG];
        overlong_varint.extend_from_slice(&[0xFF; 11]);
        assert_eq!(
            Hunk::decode(&overlong_varint),
            Err(GrpcError::InvalidVarint)
        );
        assert_eq!(
            encode_frame(&[0; 8], 4),
            Err(GrpcError::MessageTooLarge(8, 4))
        );
        assert_eq!(decode_frame(&[0, 0], 4), Err(GrpcError::Truncated));
        assert_eq!(
            decode_frame(&[1, 0, 0, 0, 1, 0], 4),
            Err(GrpcError::CompressedFlag(1))
        );
        assert_eq!(
            decode_frame(&[0, 0, 0, 0, 9], 8),
            Err(GrpcError::MessageTooLarge(9, 8))
        );
        assert_eq!(
            decode_frame(&[0, 0, 0, 0, 4, 1, 2], 8),
            Err(GrpcError::Truncated)
        );
    }

    #[test]
    fn frame_decoder_streams_split_messages_and_enforces_limits() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let first = hex_decode(
            fixture["frames"]["hunk_hello"]["frame_hex"]
                .as_str()
                .expect("first"),
        );
        let second = hex_decode(
            fixture["frames"]["multi"]["frame_hex"]
                .as_str()
                .expect("second"),
        );
        let mut decoder = FrameDecoder::new(1024, 2048).expect("decoder");
        let mut messages = Vec::new();
        for byte in first.iter().chain(second.iter()) {
            decoder.push(std::slice::from_ref(byte)).expect("push");
            if let Some(message) = decoder.next_message().expect("next") {
                messages.push(message);
            }
        }
        assert_eq!(messages.len(), 2);
        assert_eq!(
            messages[0],
            hex_decode(
                fixture["frames"]["hunk_hello"]["proto_hex"]
                    .as_str()
                    .expect("proto")
            )
        );
        assert_eq!(
            messages[1],
            hex_decode(
                fixture["frames"]["multi"]["proto_hex"]
                    .as_str()
                    .expect("proto")
            )
        );
        assert_eq!(decoder.pending_bytes(), 0);
        decoder.finish().expect("clean finish");
        decoder.push(&first[..3]).expect("partial");
        assert_eq!(decoder.finish(), Err(GrpcError::Truncated));
        assert_eq!(decoder.pending_bytes(), 3);
        assert_eq!(decoder.push(&[0; 2046]), Err(GrpcError::BufferLimit(2048)));
        let mut compressed = FrameDecoder::new(1024, 2048).expect("decoder");
        compressed.push(&[1, 0, 0, 0, 0]).expect("push compressed");
        assert_eq!(compressed.next_message(), Err(GrpcError::CompressedFlag(1)));
        let mut oversized = FrameDecoder::new(4, 16).expect("decoder");
        oversized.push(&[0, 0, 0, 0, 5]).expect("push oversized");
        assert_eq!(
            oversized.next_message(),
            Err(GrpcError::MessageTooLarge(5, 4))
        );
        assert_eq!(
            FrameDecoder::new(0, 16).err(),
            Some(GrpcError::InvalidConfig(
                "max_message_size must be positive"
            ))
        );
        assert_eq!(
            FrameDecoder::new(16, 10).err(),
            Some(GrpcError::InvalidConfig(
                "max_buffer_bytes must be at least max_message_size + 5"
            ))
        );
        let mut config = GrpcConfig::default();
        config.validate().expect("default valid");
        config.max_message_size = 0;
        assert!(config.validate().is_err());
        config.max_message_size = 16;
        config.max_buffer_bytes = 20;
        assert!(config.validate().is_err());
        config.max_buffer_bytes = 21;
        config.validate().expect("minimum buffer");
        config.initial_window_size = Some(0);
        assert!(config.validate().is_err());
        config.initial_window_size = Some(MAX_WINDOW_SIZE);
        config.validate().expect("max window");
        config.initial_window_size = Some(MAX_WINDOW_SIZE + 1);
        assert!(config.validate().is_err());
    }

    fn loopback_config(multi_mode: bool) -> GrpcConfig {
        GrpcConfig {
            service_name: Some("hello".to_string()),
            multi_mode,
            initial_window_size: Some(16_384),
            max_message_size: 2 * 1024 * 1024,
            max_buffer_bytes: 4 * 1024 * 1024,
            user_agent: Some("ordonnanz-test/1.0".to_string()),
        }
    }

    #[tokio::test]
    async fn h2_loopback_tun_stream_flows_large_payload_and_tail() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let server_config = loopback_config(false);
        let client_config = loopback_config(false);
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept tcp");
            let mut stream = accept(socket, &server_config).await.expect("accept grpc");
            assert_eq!(stream.service(), GrpcService::Tun);
            assert_eq!(stream.max_message_size(), 2 * 1024 * 1024);
            let large = stream
                .recv_hunk()
                .await
                .expect("recv large")
                .expect("large hunk");
            assert_eq!(large.data.len(), 200_000);
            assert_eq!(large.data[0], 0);
            assert_eq!(large.data[199_999], (199_999 % 251) as u8);
            stream.send_hunk(&large.data).await.expect("echo large");
            let tail = stream
                .recv_hunk()
                .await
                .expect("recv tail")
                .expect("tail hunk");
            assert_eq!(tail.data, b"tail");
            stream.send_hunk(b"tail").await.expect("echo tail");
            let closed = stream.recv_hunk().await;
            assert!(
                matches!(closed, Ok(None) | Err(_)),
                "peer drop closes stream"
            );
        });

        let socket = TcpStream::connect(address).await.expect("connect tcp");
        let mut client = connect(socket, &client_config, &address.to_string())
            .await
            .expect("connect grpc");
        assert_eq!(client.service(), GrpcService::Tun);
        assert_eq!(client.pending_bytes(), 0);
        let large: Vec<u8> = (0..200_000).map(|index| (index % 251) as u8).collect();
        client.send_hunk(&large).await.expect("send large");
        let echoed = client
            .recv_hunk()
            .await
            .expect("recv echo")
            .expect("echo hunk");
        assert_eq!(echoed.data, large);
        client.send_hunk(b"tail").await.expect("send tail");
        let echoed_tail = client
            .recv_hunk()
            .await
            .expect("recv echo tail")
            .expect("echo tail hunk");
        assert_eq!(echoed_tail.data, b"tail");
        let debug = format!("{client:?}");
        assert!(debug.contains("GrpcStream"));
        client.close_send().await.expect("close send");
        drop(client);
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn h2_loopback_tun_multi_stream_carries_chunks() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let server_config = loopback_config(false);
        let client_config = loopback_config(true);
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept tcp");
            let mut stream = accept(socket, &server_config).await.expect("accept grpc");
            assert_eq!(stream.service(), GrpcService::TunMulti);
            let hunk = stream
                .recv_multi_hunk()
                .await
                .expect("recv multi")
                .expect("multi message");
            assert_eq!(
                hunk.data,
                vec![b"abc".to_vec(), Vec::new(), b"def".to_vec()]
            );
            stream
                .send_multi_hunk(&[b"response", b"chunks"])
                .await
                .expect("send multi");
            let closed = stream.recv_multi_hunk().await;
            assert!(
                matches!(closed, Ok(None) | Err(_)),
                "peer drop closes stream"
            );
        });
        let socket = TcpStream::connect(address).await.expect("connect tcp");
        let mut client = connect(socket, &client_config, &address.to_string())
            .await
            .expect("connect grpc");
        assert_eq!(client.service(), GrpcService::TunMulti);
        client
            .send_multi_hunk(&[b"abc", b"", b"def"])
            .await
            .expect("send multi");
        let response = client
            .recv_multi_hunk()
            .await
            .expect("recv multi")
            .expect("multi response");
        assert_eq!(
            response.data,
            vec![b"response".to_vec(), b"chunks".to_vec()]
        );
        drop(client);
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn accept_rejects_wrong_path_and_connect_reports_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let server_config = loopback_config(false);
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept tcp");
            let result = accept(socket, &server_config).await;
            assert!(result.is_err());
        });
        let wrong_config = GrpcConfig {
            service_name: Some("other".to_string()),
            ..loopback_config(false)
        };
        let socket = TcpStream::connect(address).await.expect("connect tcp");
        let result = connect(socket, &wrong_config, &address.to_string()).await;
        assert!(result.is_err());
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn connect_rejects_invalid_authority() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let socket = TcpStream::connect(address).await.expect("connect");
        let result = connect(socket, &GrpcConfig::default(), "bad authority").await;
        assert!(result.is_err());
    }
}
