//! AnyTLS protocol codec (`P-15`): authentication blob, session frames, padding scheme,
//! settings maps and session stream multiplexing state.
//!
//! Authentication is `sha256(password)(32) | padding0_len(2 BE) | padding0`. The session
//! layer is a sequence of frames `command(1) | stream_id(4 BE) | data_len(2 BE) | data`.
//! Commands 0..=10 cover padding, stream open/data/close, settings, alert, padding-scheme
//! updates, SYNACK, heartbeat and server settings. Padding is a per-write packet-size script
//! (`stop=N` plus `index=min-max,c,...`) that uses `cmdWaste` frames to shape TLS plaintext
//! write sizes; `c` stops once the payload is exhausted. The client's first session write is
//! packet 1, so packet 0 is only the authentication padding.

use std::collections::{BTreeMap, BTreeSet};

use ordonnanz_core::crypto::{HashAlgorithm, hash};
use subtle::ConstantTimeEq;

/// Protocol version used by this build.
pub const PROTOCOL_VERSION: u8 = 2;
/// Authentication hash length.
pub const AUTH_HASH_LEN: usize = 32;
/// Authentication header length (`sha256 + padding length`).
pub const AUTH_HEADER_LEN: usize = AUTH_HASH_LEN + 2;
/// Frame header length (`cmd + stream id + data length`).
pub const FRAME_HEADER_LEN: usize = 7;
/// Maximum frame data length (u16).
pub const MAX_FRAME_DATA: usize = u16::MAX as usize;
/// Default maximum concurrent streams in one session.
pub const DEFAULT_MAX_STREAMS: usize = 1024;
/// Default AnyTLS padding scheme from the reference implementation.
pub const DEFAULT_PADDING_SCHEME: &str = "stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

/// AnyTLS frame command byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Command {
    /// Padding frame (`cmdWaste`).
    Waste = 0,
    /// Open a stream (`cmdSYN`).
    Syn = 1,
    /// Stream data (`cmdPSH`).
    Psh = 2,
    /// Close a stream (`cmdFIN`).
    Fin = 3,
    /// Client settings (`cmdSettings`).
    Settings = 4,
    /// Server alert text (`cmdAlert`).
    Alert = 5,
    /// Server padding-scheme update (`cmdUpdatePaddingScheme`).
    UpdatePaddingScheme = 6,
    /// Server reports a stream opened (`cmdSYNACK`), version 2.
    SynAck = 7,
    /// Keepalive request, version 2.
    HeartRequest = 8,
    /// Keepalive response, version 2.
    HeartResponse = 9,
    /// Server settings, version 2.
    ServerSettings = 10,
}

impl Command {
    /// Parse a command byte.
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError::UnknownCommand`] for bytes above 10.
    pub fn parse(byte: u8) -> Result<Self, AnyTlsError> {
        match byte {
            0 => Ok(Self::Waste),
            1 => Ok(Self::Syn),
            2 => Ok(Self::Psh),
            3 => Ok(Self::Fin),
            4 => Ok(Self::Settings),
            5 => Ok(Self::Alert),
            6 => Ok(Self::UpdatePaddingScheme),
            7 => Ok(Self::SynAck),
            8 => Ok(Self::HeartRequest),
            9 => Ok(Self::HeartResponse),
            10 => Ok(Self::ServerSettings),
            other => Err(AnyTlsError::UnknownCommand(other)),
        }
    }

    fn allows_data(self) -> bool {
        matches!(
            self,
            Self::Waste
                | Self::Psh
                | Self::Settings
                | Self::Alert
                | Self::UpdatePaddingScheme
                | Self::SynAck
                | Self::ServerSettings
        )
    }
}

/// One AnyTLS session frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Frame command.
    pub command: Command,
    /// Stream id (zero for session control frames).
    pub stream_id: u32,
    /// Frame data.
    pub data: Vec<u8>,
}

impl Frame {
    /// Build a frame with empty data.
    pub fn control(command: Command, stream_id: u32) -> Self {
        Self {
            command,
            stream_id,
            data: Vec::new(),
        }
    }

    /// Build a frame with data after validating command/data rules.
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError::DataNotAllowed`] when the command must not carry data, or
    /// [`AnyTlsError::FrameTooLong`] when data exceeds the u16 length.
    pub fn with_data(
        command: Command,
        stream_id: u32,
        data: impl Into<Vec<u8>>,
    ) -> Result<Self, AnyTlsError> {
        let data = data.into();
        if data.len() > MAX_FRAME_DATA {
            return Err(AnyTlsError::FrameTooLong(data.len()));
        }
        if !data.is_empty() && !command.allows_data() {
            return Err(AnyTlsError::DataNotAllowed(command));
        }
        Ok(Self {
            command,
            stream_id,
            data,
        })
    }

    /// Serialize the frame.
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError::FrameTooLong`] or [`AnyTlsError::DataNotAllowed`].
    pub fn encode(&self) -> Result<Vec<u8>, AnyTlsError> {
        if self.data.len() > MAX_FRAME_DATA {
            return Err(AnyTlsError::FrameTooLong(self.data.len()));
        }
        if !self.data.is_empty() && !self.command.allows_data() {
            return Err(AnyTlsError::DataNotAllowed(self.command));
        }
        let mut output = Vec::with_capacity(FRAME_HEADER_LEN + self.data.len());
        output.push(self.command as u8);
        output.extend_from_slice(&self.stream_id.to_be_bytes());
        output.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        output.extend_from_slice(&self.data);
        Ok(output)
    }

    /// Decode one frame from the start of `bytes`, returning it and bytes consumed.
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError`] for truncation, unknown command, data on a disallowed command
    /// or trailing bytes within the declared frame.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), AnyTlsError> {
        if bytes.len() < FRAME_HEADER_LEN {
            return Err(AnyTlsError::Truncated);
        }
        let command = Command::parse(bytes[0])?;
        let stream_id = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let length = usize::from(u16::from_be_bytes([bytes[5], bytes[6]]));
        if !command.allows_data() && length != 0 {
            return Err(AnyTlsError::DataNotAllowed(command));
        }
        let end = FRAME_HEADER_LEN + length;
        if bytes.len() < end {
            return Err(AnyTlsError::Truncated);
        }
        Ok((
            Self {
                command,
                stream_id,
                data: bytes[FRAME_HEADER_LEN..end].to_vec(),
            },
            end,
        ))
    }
}

/// Compute `sha256(password)` for AnyTLS authentication.
pub fn auth_hash(password: &str) -> [u8; AUTH_HASH_LEN] {
    let digest = hash(HashAlgorithm::Sha256, password.as_bytes());
    let mut output = [0_u8; AUTH_HASH_LEN];
    output.copy_from_slice(&digest);
    output
}

/// Build the client authentication blob with the given padding bytes.
///
/// # Errors
///
/// Returns [`AnyTlsError::PaddingTooLong`] when padding exceeds `u16::MAX`.
pub fn encode_auth_request(password: &str, padding: &[u8]) -> Result<Vec<u8>, AnyTlsError> {
    if padding.len() > usize::from(u16::MAX) {
        return Err(AnyTlsError::PaddingTooLong(padding.len()));
    }
    let mut output = Vec::with_capacity(AUTH_HEADER_LEN + padding.len());
    output.extend_from_slice(&auth_hash(password));
    output.extend_from_slice(&(padding.len() as u16).to_be_bytes());
    output.extend_from_slice(padding);
    Ok(output)
}

/// Build the authentication blob using scheme packet 0 to pick padding length.
pub fn encode_auth_request_for_scheme(
    password: &str,
    scheme: &PaddingScheme,
    mut entropy: impl FnMut() -> u32,
) -> Result<Vec<u8>, AnyTlsError> {
    let padding_len = scheme.auth_padding_len(&mut entropy);
    encode_auth_request(password, &vec![0_u8; padding_len])
}

/// Parsed client authentication blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    /// Consumed bytes (`34 + padding length`).
    pub consumed: usize,
    /// Padding length.
    pub padding_len: usize,
}

/// Verify one authentication blob, reading the declared padding to its end.
///
/// # Errors
///
/// Returns [`AnyTlsError::Truncated`] for a short blob, [`AnyTlsError::AuthFailed`] for a
/// digest mismatch, or [`AnyTlsError::PaddingTooLong`] when the padding length overflows the
/// available buffer.
pub fn verify_auth_request(password: &str, bytes: &[u8]) -> Result<AuthRequest, AnyTlsError> {
    if bytes.len() < AUTH_HEADER_LEN {
        return Err(AnyTlsError::Truncated);
    }
    let expected = auth_hash(password);
    if !bool::from(expected.as_slice().ct_eq(&bytes[..AUTH_HASH_LEN])) {
        return Err(AnyTlsError::AuthFailed);
    }
    let padding_len = usize::from(u16::from_be_bytes([bytes[32], bytes[33]]));
    let consumed = AUTH_HEADER_LEN + padding_len;
    if bytes.len() < consumed {
        return Err(AnyTlsError::Truncated);
    }
    Ok(AuthRequest {
        consumed,
        padding_len,
    })
}

/// One parsed padding-scheme item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordSize {
    /// Chosen record payload size (inclusive of padding; one TLS write size).
    Range {
        /// Minimum inclusive data size.
        min: u16,
        /// Maximum exclusive data size (equal to `min` for a fixed size).
        max: u16,
    },
    /// Stop processing remaining sizes when no payload remains (`c`).
    CheckMark,
}

/// Parsed AnyTLS padding scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaddingScheme {
    raw: String,
    stop: u32,
    entries: BTreeMap<u32, Vec<RecordSize>>,
    md5: String,
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::parse(DEFAULT_PADDING_SCHEME).unwrap_or_else(|_| Self {
            raw: DEFAULT_PADDING_SCHEME.to_string(),
            stop: 0,
            entries: BTreeMap::new(),
            md5: md5_hex(DEFAULT_PADDING_SCHEME.as_bytes()),
        })
    }
}

impl PaddingScheme {
    /// Parse a padding scheme (`stop=N` plus `index=min-max,c,...` lines).
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError::InvalidPaddingScheme`] when `stop` is missing or not an
    /// integer; unknown keys and malformed ranges are ignored like the reference parser.
    pub fn parse(raw: &str) -> Result<Self, AnyTlsError> {
        let mut stop = None;
        let mut entries = BTreeMap::new();
        for line in raw.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if key == "stop" {
                let parsed = value.trim().parse::<u32>().map_err(|_| {
                    AnyTlsError::InvalidPaddingScheme(format!("invalid stop `{value}`"))
                })?;
                stop = Some(parsed);
                continue;
            }
            let Ok(index) = key.trim().parse::<u32>() else {
                continue;
            };
            let mut sizes = Vec::new();
            for item in value.split(',') {
                if item == "c" {
                    sizes.push(RecordSize::CheckMark);
                    continue;
                }
                let Some((min_text, max_text)) = item.split_once('-') else {
                    continue;
                };
                let Ok(min_raw) = min_text.trim().parse::<i64>() else {
                    continue;
                };
                let Ok(max_raw) = max_text.trim().parse::<i64>() else {
                    continue;
                };
                let (min, max) = (min_raw.min(max_raw), min_raw.max(max_raw));
                if min <= 0 || max <= 0 {
                    continue;
                }
                let Ok(min) = u16::try_from(min) else {
                    continue;
                };
                let Ok(max) = u16::try_from(max) else {
                    continue;
                };
                sizes.push(RecordSize::Range { min, max });
            }
            entries.insert(index, sizes);
        }
        let stop =
            stop.ok_or_else(|| AnyTlsError::InvalidPaddingScheme("missing stop".to_string()))?;
        Ok(Self {
            raw: raw.to_string(),
            stop,
            entries,
            md5: md5_hex(raw.as_bytes()),
        })
    }

    /// The raw scheme text.
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Lowercase hex MD5 of the raw scheme bytes.
    pub fn md5(&self) -> &str {
        &self.md5
    }

    /// Write index at which padding stops.
    pub fn stop(&self) -> u32 {
        self.stop
    }

    /// Generate the packet-size plan for write index `pkt` using caller-supplied entropy.
    pub fn generate_record_payload_sizes(
        &self,
        pkt: u32,
        mut entropy: impl FnMut() -> u32,
    ) -> Vec<RecordSize> {
        let Some(entry) = self.entries.get(&pkt) else {
            return Vec::new();
        };
        entry
            .iter()
            .map(|item| match *item {
                RecordSize::CheckMark => RecordSize::CheckMark,
                RecordSize::Range { min, max } => {
                    if min == max {
                        RecordSize::Range { min, max }
                    } else {
                        let span = u32::from(max) - u32::from(min);
                        let pick =
                            u16::try_from(u32::from(min) + entropy() % span.max(1)).unwrap_or(min);
                        RecordSize::Range {
                            min: pick,
                            max: pick,
                        }
                    }
                }
            })
            .collect()
    }

    /// The authentication padding length for packet 0 (`0` when absent).
    pub fn auth_padding_len(&self, mut entropy: impl FnMut() -> u32) -> usize {
        self.generate_record_payload_sizes(0, &mut entropy)
            .into_iter()
            .find_map(|item| match item {
                RecordSize::Range { min, .. } => Some(usize::from(min)),
                RecordSize::CheckMark => None,
            })
            .unwrap_or(0)
    }

    /// Split one logical frame write into padded TLS write chunks.
    ///
    /// The algorithm mirrors the reference `writeConn`: sizes before `stop` slice payload
    /// bytes; `c` stops when no payload remains; a packet with remaining payload is padded
    /// with a `cmdWaste` frame so its write is `target` bytes, while an already-empty
    /// payload produces a pure `cmdWaste` frame of `target` data bytes. Writes at or after
    /// `stop` (or with no entry) are emitted without padding.
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError::PaddingTooLong`] if a generated waste frame would exceed the
    /// u16 data limit.
    pub fn split_write(
        &self,
        pkt: u32,
        payload: &[u8],
        mut entropy: impl FnMut() -> u32,
    ) -> Result<Vec<Vec<u8>>, AnyTlsError> {
        if pkt >= self.stop {
            return Ok(vec![payload.to_vec()]);
        }
        let plan = self.generate_record_payload_sizes(pkt, &mut entropy);
        if plan.is_empty() {
            return Ok(vec![payload.to_vec()]);
        }
        let mut remaining = payload;
        let mut writes = Vec::new();
        for item in plan {
            match item {
                RecordSize::CheckMark => {
                    if remaining.is_empty() {
                        break;
                    }
                }
                RecordSize::Range { min, .. } => {
                    let target = usize::from(min);
                    if remaining.len() > target {
                        writes.push(remaining[..target].to_vec());
                        remaining = &remaining[target..];
                    } else if !remaining.is_empty() {
                        let waste_data = target
                            .saturating_sub(remaining.len())
                            .saturating_sub(FRAME_HEADER_LEN);
                        let mut chunk = remaining.to_vec();
                        if waste_data > 0 {
                            let waste =
                                Frame::with_data(Command::Waste, 0, vec![0_u8; waste_data])?;
                            chunk.extend_from_slice(&waste.encode()?);
                        }
                        writes.push(chunk);
                        remaining = &[];
                    } else {
                        let waste = Frame::with_data(Command::Waste, 0, vec![0_u8; target])?;
                        writes.push(waste.encode()?);
                    }
                }
            }
        }
        if !remaining.is_empty() {
            writes.push(remaining.to_vec());
        }
        Ok(writes)
    }
}

/// Settings map exchanged by `cmdSettings` and `cmdServerSettings`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// Protocol version (`v`).
    pub version: u8,
    /// Client name (`client`), clients only.
    pub client: Option<String>,
    /// Padding scheme MD5 (`padding-md5`), clients only.
    pub padding_md5: Option<String>,
}

impl Settings {
    /// Parse `key=value` lines into settings.
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError::InvalidSettings`] when the version line is missing or not an
    /// integer, or the data is not UTF-8.
    pub fn parse(data: &[u8]) -> Result<Self, AnyTlsError> {
        let text = std::str::from_utf8(data)
            .map_err(|_| AnyTlsError::InvalidSettings("settings are not UTF-8".to_string()))?;
        let mut map = BTreeMap::new();
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=') {
                map.insert(key.to_string(), value.to_string());
            }
        }
        let version = map
            .get("v")
            .ok_or_else(|| AnyTlsError::InvalidSettings("missing v".to_string()))?
            .parse::<u8>()
            .map_err(|_| AnyTlsError::InvalidSettings("v is not an integer".to_string()))?;
        Ok(Self {
            version,
            client: map.get("client").cloned(),
            padding_md5: map.get("padding-md5").cloned(),
        })
    }

    /// Encode client settings deterministically (`v`, `client`, `padding-md5`).
    pub fn encode_client(&self) -> Vec<u8> {
        let mut lines = vec![format!("v={}", self.version)];
        if let Some(client) = &self.client {
            lines.push(format!("client={client}"));
        }
        if let Some(md5) = &self.padding_md5 {
            lines.push(format!("padding-md5={md5}"));
        }
        lines.join("\n").into_bytes()
    }

    /// Encode server settings (`v=...`).
    pub fn encode_server(&self) -> Vec<u8> {
        format!("v={}", self.version).into_bytes()
    }
}

/// Session role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Client opening streams.
    Client,
    /// Server accepting streams.
    Server,
}

/// One event emitted by [`SessionState::handle_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Server should send this response frame.
    SendFrame(Frame),
    /// A stream was opened by the peer.
    OpenStream(u32),
    /// Stream data arrived.
    Data {
        /// Stream id.
        stream_id: u32,
        /// Payload bytes.
        data: Vec<u8>,
    },
    /// Stream closed.
    CloseStream(u32),
    /// Stream handshake acknowledged successfully.
    StreamAcknowledged(u32),
    /// Stream was rejected with an error message.
    StreamRejected {
        /// Stream id.
        stream_id: u32,
        /// Error text.
        message: String,
    },
    /// Peer alert text; session must close.
    Alert(String),
    /// Padding scheme was updated by the peer.
    PaddingUpdated,
    /// Peer settings were accepted.
    Settings(Settings),
}

/// Multiplexed AnyTLS session state for one side.
#[derive(Debug)]
pub struct SessionState {
    role: Role,
    max_streams: usize,
    received_client_settings: bool,
    peer_version: u8,
    next_stream_id: u32,
    streams: BTreeSet<u32>,
    padding_scheme: PaddingScheme,
    send_padding: bool,
    padding_counter: u32,
    closed: bool,
}

impl SessionState {
    /// Create a client session with a padding scheme.
    pub fn client(padding_scheme: PaddingScheme, max_streams: usize) -> Self {
        Self {
            role: Role::Client,
            max_streams: max_streams.max(1),
            received_client_settings: false,
            peer_version: 1,
            next_stream_id: 0,
            streams: BTreeSet::new(),
            padding_scheme,
            send_padding: true,
            padding_counter: 0,
            closed: false,
        }
    }

    /// Create a server session with a padding scheme.
    pub fn server(padding_scheme: PaddingScheme, max_streams: usize) -> Self {
        Self {
            role: Role::Server,
            max_streams: max_streams.max(1),
            received_client_settings: false,
            peer_version: 1,
            next_stream_id: 0,
            streams: BTreeSet::new(),
            padding_scheme,
            send_padding: false,
            padding_counter: 0,
            closed: false,
        }
    }

    /// Session role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Whether the session is closed.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Negotiated peer version (defaults to 1 until v2 settings are seen).
    pub fn peer_version(&self) -> u8 {
        self.peer_version
    }

    /// Current padding scheme.
    pub fn padding_scheme(&self) -> &PaddingScheme {
        &self.padding_scheme
    }

    /// Open streams count.
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }

    /// Build the initial client settings frame (required before any SYN).
    pub fn client_settings(&mut self, client_name: &str) -> Frame {
        let settings = Settings {
            version: PROTOCOL_VERSION,
            client: Some(client_name.to_string()),
            padding_md5: Some(self.padding_scheme.md5().to_string()),
        };
        Frame {
            command: Command::Settings,
            stream_id: 0,
            data: settings.encode_client(),
        }
    }

    /// Open a new stream and return its SYN frame plus stream id.
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError::WrongRole`], [`AnyTlsError::Closed`] or
    /// [`AnyTlsError::StreamLimit`].
    pub fn open_stream(&mut self) -> Result<(u32, Frame), AnyTlsError> {
        if self.role != Role::Client {
            return Err(AnyTlsError::WrongRole);
        }
        if self.closed {
            return Err(AnyTlsError::Closed);
        }
        if self.streams.len() >= self.max_streams {
            return Err(AnyTlsError::StreamLimit(self.max_streams));
        }
        self.next_stream_id = self.next_stream_id.wrapping_add(1);
        let id = self.next_stream_id;
        self.streams.insert(id);
        Ok((id, Frame::control(Command::Syn, id)))
    }

    /// Build a PSH frame splitting data into frame-sized chunks.
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError::Closed`] or a frame validation error.
    pub fn data_frames(&self, stream_id: u32, data: &[u8]) -> Result<Vec<Frame>, AnyTlsError> {
        if self.closed {
            return Err(AnyTlsError::Closed);
        }
        let mut frames = Vec::new();
        for chunk in data.chunks(MAX_FRAME_DATA) {
            frames.push(Frame::with_data(Command::Psh, stream_id, chunk.to_vec())?);
        }
        Ok(frames)
    }

    /// Close a stream locally and return its FIN frame.
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError::Closed`].
    pub fn close_stream(&mut self, stream_id: u32) -> Result<Frame, AnyTlsError> {
        if self.closed {
            return Err(AnyTlsError::Closed);
        }
        self.streams.remove(&stream_id);
        Ok(Frame::control(Command::Fin, stream_id))
    }

    /// Apply the next client padding write plan if padding is still active.
    ///
    /// Packet indices match the reference: the first session write is packet 1, and padding
    /// stops once the counter reaches the scheme's `stop`.
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError`] if the scheme generated an invalid frame.
    pub fn pad_client_write(
        &mut self,
        payload: &[u8],
        mut entropy: impl FnMut() -> u32,
    ) -> Result<Vec<Vec<u8>>, AnyTlsError> {
        if !self.send_padding {
            return Ok(vec![payload.to_vec()]);
        }
        self.padding_counter = self.padding_counter.saturating_add(1);
        let pkt = self.padding_counter;
        if pkt >= self.padding_scheme.stop() {
            self.send_padding = false;
            return Ok(vec![payload.to_vec()]);
        }
        self.padding_scheme.split_write(pkt, payload, &mut entropy)
    }

    /// Apply one decoded frame to the session state.
    ///
    /// # Errors
    ///
    /// Returns [`AnyTlsError`] for malformed settings/padding frames or a session already
    /// closed. Protocol rejections such as SYN-before-Settings or stream-limit overflow are
    /// emitted as [`SessionEvent::SendFrame`] alerts and close the session instead of
    /// panicking.
    pub fn handle_frame(&mut self, frame: Frame) -> Result<Vec<SessionEvent>, AnyTlsError> {
        if self.closed {
            return Err(AnyTlsError::Closed);
        }
        let mut events = Vec::new();
        match frame.command {
            Command::Waste => {}
            Command::Settings => {
                if self.role != Role::Server {
                    return Err(AnyTlsError::WrongRole);
                }
                let settings = Settings::parse(&frame.data)?;
                self.received_client_settings = true;
                if settings.version >= PROTOCOL_VERSION {
                    self.peer_version = settings.version;
                    let scheme_md5 = self.padding_scheme.md5().to_string();
                    if settings.padding_md5.as_deref() != Some(scheme_md5.as_str()) {
                        let update = Frame::with_data(
                            Command::UpdatePaddingScheme,
                            0,
                            self.padding_scheme.raw().as_bytes().to_vec(),
                        )?;
                        events.push(SessionEvent::SendFrame(update));
                    }
                    let response = Frame::with_data(
                        Command::ServerSettings,
                        0,
                        Settings {
                            version: PROTOCOL_VERSION,
                            ..Settings::default()
                        }
                        .encode_server(),
                    )?;
                    events.push(SessionEvent::SendFrame(response));
                } else {
                    self.peer_version = 1;
                }
                events.push(SessionEvent::Settings(settings));
            }
            Command::ServerSettings => {
                if self.role != Role::Client {
                    return Err(AnyTlsError::WrongRole);
                }
                let settings = Settings::parse(&frame.data)?;
                self.peer_version = if settings.version >= 2 {
                    settings.version
                } else {
                    1
                };
                events.push(SessionEvent::Settings(settings));
            }
            Command::Syn => {
                if self.role != Role::Server {
                    return Err(AnyTlsError::WrongRole);
                }
                if !self.received_client_settings {
                    let alert = Frame::with_data(
                        Command::Alert,
                        0,
                        b"client did not send its settings".to_vec(),
                    )?;
                    events.push(SessionEvent::SendFrame(alert));
                    self.closed = true;
                    return Ok(events);
                }
                if self.streams.contains(&frame.stream_id) {
                    return Err(AnyTlsError::DuplicateStream(frame.stream_id));
                }
                if self.streams.len() >= self.max_streams {
                    let alert = Frame::with_data(
                        Command::Alert,
                        0,
                        format!("stream limit {} exceeded", self.max_streams).into_bytes(),
                    )?;
                    events.push(SessionEvent::SendFrame(alert));
                    self.closed = true;
                    return Ok(events);
                }
                self.streams.insert(frame.stream_id);
                events.push(SessionEvent::OpenStream(frame.stream_id));
            }
            Command::SynAck => {
                if self.role != Role::Client {
                    return Err(AnyTlsError::WrongRole);
                }
                if frame.data.is_empty() {
                    events.push(SessionEvent::StreamAcknowledged(frame.stream_id));
                } else {
                    self.streams.remove(&frame.stream_id);
                    events.push(SessionEvent::StreamRejected {
                        stream_id: frame.stream_id,
                        message: String::from_utf8_lossy(&frame.data).into_owned(),
                    });
                }
            }
            Command::Psh => {
                if self.streams.contains(&frame.stream_id) && !frame.data.is_empty() {
                    events.push(SessionEvent::Data {
                        stream_id: frame.stream_id,
                        data: frame.data,
                    });
                }
            }
            Command::Fin => {
                if self.streams.remove(&frame.stream_id) {
                    events.push(SessionEvent::CloseStream(frame.stream_id));
                }
            }
            Command::Alert => {
                let message = String::from_utf8_lossy(&frame.data).into_owned();
                self.closed = true;
                events.push(SessionEvent::Alert(message));
            }
            Command::UpdatePaddingScheme => {
                if self.role != Role::Client {
                    return Err(AnyTlsError::WrongRole);
                }
                let text = std::str::from_utf8(&frame.data).map_err(|_| {
                    AnyTlsError::InvalidSettings("padding scheme is not UTF-8".to_string())
                })?;
                let scheme = PaddingScheme::parse(text)?;
                self.padding_scheme = scheme;
                events.push(SessionEvent::PaddingUpdated);
            }
            Command::HeartRequest => {
                events.push(SessionEvent::SendFrame(Frame::control(
                    Command::HeartResponse,
                    frame.stream_id,
                )));
            }
            Command::HeartResponse => {}
        }
        Ok(events)
    }
}

/// Why an AnyTLS operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnyTlsError {
    /// Buffer ended before its declared size.
    #[error("AnyTLS frame is truncated")]
    Truncated,
    /// Command byte is not 0..=10.
    #[error("unknown AnyTLS command {0}")]
    UnknownCommand(u8),
    /// Command does not accept data.
    #[error("AnyTLS command {0:?} must not carry data")]
    DataNotAllowed(Command),
    /// Data exceeded the u16 frame limit.
    #[error("AnyTLS frame data of {0} bytes exceeds 65535")]
    FrameTooLong(usize),
    /// Padding exceeded the u16 length field.
    #[error("AnyTLS padding of {0} bytes exceeds 65535")]
    PaddingTooLong(usize),
    /// Authentication digest did not match.
    #[error("AnyTLS authentication failed")]
    AuthFailed,
    /// Padding scheme text is malformed.
    #[error("invalid AnyTLS padding scheme: {0}")]
    InvalidPaddingScheme(String),
    /// Settings map is malformed.
    #[error("invalid AnyTLS settings: {0}")]
    InvalidSettings(String),
    /// Operation used the wrong session role.
    #[error("AnyTLS command is not valid for this session role")]
    WrongRole,
    /// Session already closed.
    #[error("AnyTLS session is closed")]
    Closed,
    /// Concurrent stream limit reached.
    #[error("AnyTLS stream limit of {0} reached")]
    StreamLimit(usize),
    /// Stream id is already open.
    #[error("AnyTLS stream {0} is already open")]
    DuplicateStream(u32),
}

// RFC 1321 MD5 for the padding-scheme fingerprint (textbook 64-round transform).
fn md5_hex(data: &[u8]) -> String {
    md5_digest(data)
        .into_iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(crate) fn md5_digest(data: &[u8]) -> [u8; 16] {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const CONSTANTS: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());
    let mut state = [
        0x6745_2301_u32,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    for block in message.chunks_exact(64) {
        let mut words = [0_u32; 16];
        for (index, chunk) in block.chunks_exact(4).enumerate() {
            words[index] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
        for index in 0..64 {
            let (function, word_index) = match index {
                0..=15 => ((b & c) | ((!b) & d), index),
                16..=31 => ((d & b) | ((!d) & c), (5 * index + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * index + 5) % 16),
                _ => (c ^ (b | !d), (7 * index) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(function)
                .wrapping_add(CONSTANTS[index])
                .wrapping_add(words[word_index]);
            b = b.wrapping_add(sum.rotate_left(SHIFTS[index]));
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }
    let mut output = [0; 16];
    for (bytes, word) in output.chunks_exact_mut(4).zip(state) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    output
}

/// Build a frame from raw command byte, stream id and data (used by tests and fixtures).
///
/// # Errors
///
/// Returns [`AnyTlsError`] for an unknown command or invalid data rule.
pub fn frame_from_parts(command: u8, stream_id: u32, data: &[u8]) -> Result<Frame, AnyTlsError> {
    Frame::with_data(Command::parse(command)?, stream_id, data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/anytls/protocol.json");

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

    #[test]
    fn md5_and_auth_fixtures_match_reference_layout() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(DEFAULT_PADDING_SCHEME.as_bytes()),
            fixture["default_scheme_md5"].as_str().expect("md5")
        );
        let scheme = PaddingScheme::default();
        assert_eq!(
            scheme.raw(),
            fixture["default_scheme"].as_str().expect("scheme")
        );
        assert_eq!(
            scheme.md5(),
            fixture["default_scheme_md5"].as_str().expect("md5")
        );
        assert_eq!(scheme.stop(), 8);

        let password = fixture["password"].as_str().expect("password");
        let auth = encode_auth_request(password, &[0_u8; 30]).expect("auth");
        assert_eq!(
            hex(&auth),
            fixture["auth_blob"].as_str().expect("auth blob")
        );
        let scheme_auth = encode_auth_request_for_scheme(password, &scheme, || 0).expect("scheme");
        assert_eq!(scheme_auth, auth);
        let verified = verify_auth_request(password, &auth).expect("verify");
        assert_eq!(verified.consumed, auth.len());
        assert_eq!(verified.padding_len, 30);
        assert_eq!(
            verify_auth_request("wrong-password", &auth),
            Err(AnyTlsError::AuthFailed)
        );
        assert_eq!(
            verify_auth_request(password, &auth[..33]),
            Err(AnyTlsError::Truncated)
        );
        assert_eq!(
            verify_auth_request(password, &auth[..auth.len() - 1]),
            Err(AnyTlsError::Truncated)
        );
        assert_eq!(
            encode_auth_request(password, &vec![0; usize::from(u16::MAX) + 1]),
            Err(AnyTlsError::PaddingTooLong(usize::from(u16::MAX) + 1))
        );
    }

    #[test]
    fn frames_match_pinned_fixture_and_reject_malformed_inputs() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let frames = &fixture["frames"];
        let cases = [
            ("settings", 4_u8, 0_u32),
            ("syn", 1, 1),
            ("psh_hello", 2, 1),
            ("fin", 3, 1),
            ("alert_stop", 5, 0),
            ("synack", 7, 1),
            ("heart_request", 8, 1),
            ("heart_response", 9, 1),
            ("server_settings", 10, 0),
        ];
        for (key, command, sid) in cases {
            let expected_hex = frames[key].as_str().expect("frame hex");
            let bytes = hex_decode(expected_hex);
            let decoded = Frame::decode(&bytes).expect("decode");
            assert_eq!(decoded.1, bytes.len());
            assert_eq!(decoded.0.command as u8, command);
            assert_eq!(decoded.0.stream_id, sid);
            assert_eq!(hex(&decoded.0.encode().expect("encode")), expected_hex);
        }
        let settings = Frame::decode(&hex_decode(
            frames["settings"].as_str().expect("settings hex"),
        ))
        .expect("settings decode");
        assert_eq!(
            Settings::parse(&settings.0.data).expect("settings parse"),
            Settings {
                version: 2,
                client: Some("anytls/0.0.1".to_string()),
                padding_md5: Some("75cff2ad89aadf5e257059ee571ebe11".to_string()),
            }
        );
        let waste = Frame::decode(&hex_decode(frames["waste"].as_str().expect("waste")))
            .expect("waste decode");
        assert_eq!(waste.0.command, Command::Waste);
        assert_eq!(waste.0.data, vec![0, 0, 0]);
        let update = Frame::decode(&hex_decode(
            frames["update_padding"].as_str().expect("update"),
        ))
        .expect("update decode");
        assert_eq!(update.0.command, Command::UpdatePaddingScheme);
        assert_eq!(update.0.data, b"stop=1\n0=1-1");
        let alert = Frame::decode(&hex_decode(frames["alert_stop"].as_str().expect("alert")))
            .expect("alert decode");
        assert_eq!(alert.0.command, Command::Alert);
        assert_eq!(alert.0.data, b"stop");
        assert_eq!(
            Frame::decode(&hex_decode(frames["syn"].as_str().expect("syn"))),
            Ok((Frame::control(Command::Syn, 1), 7))
        );

        assert_eq!(Frame::decode(&[1, 2, 3]), Err(AnyTlsError::Truncated));
        assert_eq!(
            Frame::decode(&[99, 0, 0, 0, 0, 0, 0]),
            Err(AnyTlsError::UnknownCommand(99))
        );
        assert_eq!(
            Frame::decode(&[1, 0, 0, 0, 1, 0, 1, 9]),
            Err(AnyTlsError::DataNotAllowed(Command::Syn))
        );
        assert_eq!(
            Frame::decode(&[2, 0, 0, 0, 1, 0, 5, 1, 2]),
            Err(AnyTlsError::Truncated)
        );
        assert_eq!(
            Frame::with_data(Command::Fin, 1, vec![1]),
            Err(AnyTlsError::DataNotAllowed(Command::Fin))
        );
        assert_eq!(
            Frame::with_data(Command::Psh, 1, vec![0; MAX_FRAME_DATA + 1]),
            Err(AnyTlsError::FrameTooLong(MAX_FRAME_DATA + 1))
        );
        assert_eq!(
            frame_from_parts(1, 1, &[]),
            Ok(Frame::control(Command::Syn, 1))
        );
        assert_eq!(
            frame_from_parts(200, 0, &[]),
            Err(AnyTlsError::UnknownCommand(200))
        );
        assert_eq!(
            Settings::parse(b"client=x").unwrap_err(),
            AnyTlsError::InvalidSettings("missing v".to_string())
        );
        assert_eq!(
            Settings::parse(b"v=two").unwrap_err(),
            AnyTlsError::InvalidSettings("v is not an integer".to_string())
        );
        assert!(Settings::parse(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn padding_scheme_splits_writes_and_honors_check_marks() {
        let scheme = PaddingScheme::default();
        assert_eq!(
            scheme.generate_record_payload_sizes(0, || 7),
            vec![RecordSize::Range { min: 30, max: 30 }]
        );
        assert_eq!(scheme.auth_padding_len(|| 0), 30);
        let plan2 = scheme.generate_record_payload_sizes(2, || 0);
        assert_eq!(
            plan2,
            vec![
                RecordSize::Range { min: 400, max: 400 },
                RecordSize::CheckMark,
                RecordSize::Range { min: 500, max: 500 },
                RecordSize::CheckMark,
                RecordSize::Range { min: 500, max: 500 },
                RecordSize::CheckMark,
                RecordSize::Range { min: 500, max: 500 },
                RecordSize::CheckMark,
                RecordSize::Range { min: 500, max: 500 },
            ]
        );
        let short = vec![0xAA; 20];
        let writes = scheme.split_write(2, &short, || 0).expect("split");
        assert_eq!(writes.len(), 1, "check mark stops after payload exhausted");
        assert_eq!(writes[0].len(), 400);
        assert_eq!(&writes[0][..20], &short[..]);
        assert_eq!(writes[0][20], Command::Waste as u8);
        assert_eq!(
            &writes[0][21..25],
            &[0_u8, 0, 0, 0],
            "waste stream id is zero"
        );
        assert_eq!(
            u16::from_be_bytes([writes[0][25], writes[0][26]]),
            (400 - 20 - FRAME_HEADER_LEN) as u16
        );
        let long = vec![0xBB; 1500];
        let writes = scheme.split_write(2, &long, || 0).expect("long split");
        assert_eq!(writes.len(), 4, "400 + 500 + 500 + padded 100");
        assert_eq!(writes[0].len(), 400);
        assert_eq!(writes[1].len(), 500);
        assert_eq!(writes[2].len(), 500);
        assert_eq!(writes[3].len(), 500);
        assert_eq!(&writes[3][..100], &vec![0xBB; 100][..]);
        assert_eq!(writes[3][100], Command::Waste as u8);
        assert_eq!(writes.iter().map(Vec::len).sum::<usize>(), 1900);
        // A write index beyond stop is sent unpadded.
        let plain = scheme.split_write(8, b"raw", || 0).expect("plain");
        assert_eq!(plain, vec![b"raw".to_vec()]);
        // An empty payload still produces a full waste frame for a padded packet.
        let empty = scheme.split_write(1, &[], || 0).expect("empty");
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].len(), 100 + FRAME_HEADER_LEN);
        // Entropy picks within [min, max).
        let ranged = PaddingScheme::parse("stop=2\n1=100-200").expect("scheme");
        assert_eq!(
            ranged.generate_record_payload_sizes(1, || 150),
            vec![RecordSize::Range { min: 150, max: 150 }]
        );
        assert_eq!(
            ranged.generate_record_payload_sizes(1, || 100),
            vec![RecordSize::Range { min: 100, max: 100 }]
        );
        assert!(PaddingScheme::parse("0=1-2").is_err());
        assert!(PaddingScheme::parse("stop=x").is_err());
        let sparse = PaddingScheme::parse("stop=2\nunknown=1-2\n1=bad,5-5").expect("sparse");
        assert_eq!(
            sparse.generate_record_payload_sizes(1, || 0),
            vec![RecordSize::Range { min: 5, max: 5 }]
        );
    }

    #[test]
    fn session_multiplexing_enforces_settings_streams_and_keepalive() {
        let mut client = SessionState::client(PaddingScheme::default(), 2);
        let mut server = SessionState::server(PaddingScheme::default(), 4);
        let settings = client.client_settings("anytls/0.0.1");
        assert_eq!(settings.command, Command::Settings);
        let events = server.handle_frame(settings).expect("settings");
        assert!(
            events
                .iter()
                .any(|event| matches!(event, SessionEvent::Settings(_)))
        );
        assert!(
            !events.iter().any(|event| matches!(
                event,
                SessionEvent::SendFrame(frame) if frame.command == Command::UpdatePaddingScheme
            )),
            "matching padding md5 needs no update"
        );
        let server_settings = events
            .iter()
            .find_map(|event| match event {
                SessionEvent::SendFrame(frame) if frame.command == Command::ServerSettings => {
                    Some(frame.clone())
                }
                _ => None,
            })
            .expect("server settings reply");
        assert!(
            client
                .handle_frame(server_settings)
                .expect("client server settings")
                .iter()
                .any(|event| matches!(event, SessionEvent::Settings(_)))
        );
        assert_eq!(client.peer_version(), 2);
        assert_eq!(server.peer_version(), 2);

        let (sid, syn) = client.open_stream().expect("open stream");
        assert_eq!(sid, 1);
        assert_eq!(syn.command, Command::Syn);
        let opened = server.handle_frame(syn).expect("server syn");
        assert!(opened.contains(&SessionEvent::OpenStream(1)));
        let data = client.data_frames(sid, b"hello").expect("data frames");
        assert_eq!(data.len(), 1);
        let events = server.handle_frame(data[0].clone()).expect("psh");
        assert_eq!(
            events,
            vec![SessionEvent::Data {
                stream_id: 1,
                data: b"hello".to_vec()
            }]
        );
        // PSH on an unknown stream is ignored like the reference session loop.
        let unknown = Frame::with_data(Command::Psh, 99, b"lost".to_vec()).expect("frame");
        assert!(
            server
                .handle_frame(unknown)
                .expect("unknown psh")
                .is_empty()
        );
        let ack = Frame::control(Command::SynAck, sid);
        assert!(
            client
                .handle_frame(ack)
                .expect("synack")
                .contains(&SessionEvent::StreamAcknowledged(1))
        );
        let rejected = Frame::with_data(Command::SynAck, 1, b"refused".to_vec()).expect("frame");
        assert_eq!(
            client.handle_frame(rejected).expect("rejected"),
            vec![SessionEvent::StreamRejected {
                stream_id: 1,
                message: "refused".to_string()
            }]
        );
        assert_eq!(client.open_streams(), 0);
        let (_, syn2) = client.open_stream().expect("second stream");
        let (_, syn3) = client.open_stream().expect("third stream");
        assert_eq!(client.open_stream(), Err(AnyTlsError::StreamLimit(2)));
        let fin = client.close_stream(2).expect("fin");
        assert!(
            server
                .handle_frame(syn2)
                .expect("syn2")
                .contains(&SessionEvent::OpenStream(2))
        );
        assert!(
            server
                .handle_frame(syn3)
                .expect("syn3")
                .contains(&SessionEvent::OpenStream(3))
        );
        assert_eq!(
            server.handle_frame(fin).expect("fin"),
            vec![SessionEvent::CloseStream(2)]
        );
        let heart = Frame::control(Command::HeartRequest, 1);
        let reply = server.handle_frame(heart).expect("heart");
        assert_eq!(
            reply,
            vec![SessionEvent::SendFrame(Frame::control(
                Command::HeartResponse,
                1
            ))]
        );
        let update = Frame::with_data(Command::UpdatePaddingScheme, 0, b"stop=2\n0=5-5".to_vec())
            .expect("update");
        assert_eq!(
            client.handle_frame(update).expect("update"),
            vec![SessionEvent::PaddingUpdated]
        );
        assert_eq!(client.padding_scheme().stop(), 2);
        assert_eq!(client.padding_scheme().md5(), md5_hex(b"stop=2\n0=5-5"));

        // Server must reject SYN before settings and must alert on stream limit.
        let mut fresh_server = SessionState::server(PaddingScheme::default(), 1);
        let early_syn = Frame::control(Command::Syn, 1);
        let events = fresh_server.handle_frame(early_syn).expect("early syn");
        assert!(fresh_server.is_closed());
        assert!(events.iter().any(
            |event| matches!(event, SessionEvent::SendFrame(frame) if frame.command == Command::Alert)
        ));
        let mut limited = SessionState::server(PaddingScheme::default(), 1);
        let settings = Frame::with_data(
            Command::Settings,
            0,
            Settings {
                version: 2,
                client: Some("test".to_string()),
                padding_md5: Some("md5".to_string()),
            }
            .encode_client(),
        )
        .expect("settings");
        let events = limited.handle_frame(settings).expect("settings");
        assert!(events.iter().any(|event| matches!(
            event,
            SessionEvent::SendFrame(frame) if frame.command == Command::UpdatePaddingScheme
        )));
        limited
            .handle_frame(Frame::control(Command::Syn, 1))
            .expect("first syn");
        let events = limited
            .handle_frame(Frame::control(Command::Syn, 2))
            .expect("second syn");
        assert!(limited.is_closed());
        assert!(events.iter().any(
            |event| matches!(event, SessionEvent::SendFrame(frame) if frame.command == Command::Alert)
        ));
        assert_eq!(limited.open_streams(), 1);
        assert_eq!(
            limited.handle_frame(Frame::control(Command::Waste, 0)),
            Err(AnyTlsError::Closed)
        );

        // Duplicate SYN and wrong-role commands are protocol errors.
        let mut dup = SessionState::server(PaddingScheme::default(), 4);
        dup.handle_frame(
            Frame::with_data(
                Command::Settings,
                0,
                Settings {
                    version: 2,
                    ..Settings::default()
                }
                .encode_client(),
            )
            .expect("settings frame"),
        )
        .expect("settings");
        dup.handle_frame(Frame::control(Command::Syn, 1))
            .expect("syn");
        assert_eq!(
            dup.handle_frame(Frame::control(Command::Syn, 1)),
            Err(AnyTlsError::DuplicateStream(1))
        );
        assert_eq!(
            client.handle_frame(Frame::control(Command::Syn, 55)),
            Err(AnyTlsError::WrongRole)
        );
    }

    #[test]
    fn client_padding_counter_starts_at_packet_one_and_stops_at_stop() {
        let scheme = PaddingScheme::parse("stop=2\n1=100-100").expect("scheme");
        let mut client = SessionState::client(scheme, 4);
        let first = client.pad_client_write(&[0xAB; 20], || 0).expect("pkt 1");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].len(), 100);
        let second = client.pad_client_write(b"next", || 0).expect("pkt 2");
        assert_eq!(second, vec![b"next".to_vec()]);
        let third = client.pad_client_write(b"later", || 0).expect("pkt 3");
        assert_eq!(third, vec![b"later".to_vec()]);
    }
}
