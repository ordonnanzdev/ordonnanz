//! VLESS muxing (`P-08`): Mux.Cool frames, session limits and XUDP datagrams.
//!
//! A Mux.Cool frame is `metadata_len(2 BE) | metadata | [payload_len(2 BE) | payload]`.
//! Metadata is `session_id(2 BE) | status(1) | option(1)` plus, for `New`, `network(1) |
//! port(2 BE) | address` where address is the VLESS/SOCKS address layout without a port
//! (type byte + address). `OptionData` adds the two-byte payload length and payload.
//! XUDP reuses the same outer frame with `New`/`Keep` statuses and an eight-byte BLAKE3
//! global ID after a `New` UDP target; `Keep` may carry a replacement destination.
//!
//! Invariants: lengths are bounded before allocation (`metadata <= 512`,
//! `payload <= 65535`), frames are parsed strictly to their declared end, and a session
//! table enforces a configurable concurrent-session limit.

use std::collections::BTreeMap;

use ordonnanz_core::Target;

use crate::address::{self, AddressError};

/// Largest accepted metadata block.
pub const MAX_METADATA_LEN: usize = 512;
/// Largest accepted payload block.
pub const MAX_PAYLOAD_LEN: usize = 65_535;
/// Default maximum concurrent sessions in one mux stream.
pub const DEFAULT_MAX_SESSIONS: usize = 256;

/// Mux.Cool session status byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionStatus {
    /// Open a new proxied session.
    New = 1,
    /// Continue an existing session (payload may follow).
    Keep = 2,
    /// Close an existing session.
    End = 3,
    /// Session-less keepalive.
    KeepAlive = 4,
}

impl SessionStatus {
    fn parse(value: u8) -> Result<Self, MuxError> {
        match value {
            1 => Ok(Self::New),
            2 => Ok(Self::Keep),
            3 => Ok(Self::End),
            4 => Ok(Self::KeepAlive),
            other => Err(MuxError::InvalidStatus(other)),
        }
    }
}

/// Mux option bit flags.
pub const OPTION_DATA: u8 = 0x01;
/// Mux option bit flags.
pub const OPTION_ERROR: u8 = 0x02;
const KNOWN_OPTIONS: u8 = OPTION_DATA | OPTION_ERROR;

/// Target network carried by a New frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MuxNetwork {
    /// TCP stream.
    Tcp = 1,
    /// UDP datagram stream.
    Udp = 2,
}

impl MuxNetwork {
    fn parse(value: u8) -> Result<Self, MuxError> {
        match value {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            other => Err(MuxError::InvalidNetwork(other)),
        }
    }
}

/// One Mux.Cool frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxFrame {
    /// Two-byte session identifier.
    pub session_id: u16,
    /// Session lifecycle status.
    pub status: SessionStatus,
    /// Option bits (`OPTION_DATA`, `OPTION_ERROR`).
    pub option: u8,
    /// Optional destination; required for `New`, absent otherwise.
    pub target: Option<(MuxNetwork, Target)>,
    /// Payload bytes; present only when `OPTION_DATA` is set.
    pub payload: Vec<u8>,
}

impl MuxFrame {
    /// Encode the frame into the Mux.Cool wire layout.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError`] for invalid status/option combinations, missing/extra targets,
    /// oversized metadata/payload or an unencodable address.
    pub fn encode(&self) -> Result<Vec<u8>, MuxError> {
        if self.option & !KNOWN_OPTIONS != 0 {
            return Err(MuxError::InvalidOption(self.option));
        }
        let mut metadata = Vec::with_capacity(32);
        metadata.extend_from_slice(&self.session_id.to_be_bytes());
        metadata.push(self.status as u8);
        metadata.push(self.option);
        match (self.status, &self.target) {
            (SessionStatus::New, Some((network, target))) => {
                metadata.push(*network as u8);
                metadata.extend_from_slice(&address::encode_port_then_address(target)?);
            }
            (SessionStatus::New, None) => return Err(MuxError::MissingTarget),
            (_, Some(_)) => return Err(MuxError::UnexpectedTarget),
            (_, None) => {}
        }
        if metadata.len() > MAX_METADATA_LEN {
            return Err(MuxError::MetadataTooLong(metadata.len()));
        }
        let has_data = self.option & OPTION_DATA != 0;
        if !has_data && !self.payload.is_empty() {
            return Err(MuxError::PayloadWithoutDataOption);
        }
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(MuxError::PayloadTooLong(self.payload.len()));
        }
        let mut output = Vec::with_capacity(2 + metadata.len() + 2 + self.payload.len());
        output.extend_from_slice(&(metadata.len() as u16).to_be_bytes());
        output.extend_from_slice(&metadata);
        if has_data {
            output.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
            output.extend_from_slice(&self.payload);
        }
        Ok(output)
    }

    /// Decode one frame from the start of `bytes`, returning it with bytes consumed.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError`] for truncation, oversized lengths, unknown status/network/option,
    /// malformed metadata or trailing bytes inside a frame.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), MuxError> {
        if bytes.len() < 2 {
            return Err(MuxError::Truncated);
        }
        let metadata_len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
        if metadata_len > MAX_METADATA_LEN {
            return Err(MuxError::MetadataTooLong(metadata_len));
        }
        if metadata_len < 4 {
            return Err(MuxError::Truncated);
        }
        if bytes.len() < 2 + metadata_len {
            return Err(MuxError::Truncated);
        }
        let metadata = &bytes[2..2 + metadata_len];
        let session_id = u16::from_be_bytes([metadata[0], metadata[1]]);
        let status = SessionStatus::parse(metadata[2])?;
        let option = metadata[3];
        if option & !KNOWN_OPTIONS != 0 {
            return Err(MuxError::InvalidOption(option));
        }
        let (target, consumed_meta) = match status {
            SessionStatus::New => {
                if metadata.len() < 5 {
                    return Err(MuxError::Truncated);
                }
                let network = MuxNetwork::parse(metadata[4])?;
                let (target, consumed) = address::decode_port_then_address(&metadata[5..])?;
                (Some((network, target)), 5 + consumed)
            }
            _ => (None, 4),
        };
        if consumed_meta != metadata.len() {
            return Err(MuxError::TrailingMetadata);
        }
        let mut offset = 2 + metadata_len;
        let payload = if option & OPTION_DATA != 0 {
            if bytes.len() < offset + 2 {
                return Err(MuxError::Truncated);
            }
            let payload_len = usize::from(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]));
            if payload_len > MAX_PAYLOAD_LEN {
                return Err(MuxError::PayloadTooLong(payload_len));
            }
            offset += 2;
            if bytes.len() < offset + payload_len {
                return Err(MuxError::Truncated);
            }
            let payload = bytes[offset..offset + payload_len].to_vec();
            offset += payload_len;
            payload
        } else {
            Vec::new()
        };
        Ok((
            Self {
                session_id,
                status,
                option,
                target,
                payload,
            },
            offset,
        ))
    }
}

/// Decoded session-table action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxAction {
    /// Open a new session to the target (optionally with initial data).
    Open {
        /// Session id.
        session_id: u16,
        /// Network and destination.
        network: MuxNetwork,
        /// Destination target.
        target: Target,
        /// Initial payload (empty when the New frame carried no data).
        payload: Vec<u8>,
    },
    /// Data/keep for an existing session.
    Keep {
        /// Session id.
        session_id: u16,
        /// Payload bytes (may be empty).
        payload: Vec<u8>,
        /// Whether the ending session reported the error option.
        error: bool,
    },
    /// Session closed by the peer.
    End {
        /// Session id.
        session_id: u16,
        /// Whether the error option was set.
        error: bool,
    },
    /// Connection-level keepalive.
    KeepAlive,
}

/// Tracks open Mux.Cool sessions and enforces concurrency limits.
#[derive(Debug)]
pub struct MuxSessionTable {
    max_sessions: usize,
    sessions: BTreeMap<u16, (MuxNetwork, Target)>,
}

impl Default for MuxSessionTable {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SESSIONS)
    }
}

impl MuxSessionTable {
    /// Create a table with a maximum number of concurrently open sessions.
    pub fn new(max_sessions: usize) -> Self {
        Self {
            max_sessions: max_sessions.max(1),
            sessions: BTreeMap::new(),
        }
    }

    /// Number of currently open sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Whether no sessions are open.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Apply one decoded frame to the session table.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError::SessionLimit`] when a `New` frame would exceed the limit,
    /// [`MuxError::DuplicateSession`] for a second `New` on an open id,
    /// [`MuxError::UnknownSession`] for `Keep`/`End` on an unknown id,
    /// [`MuxError::InvalidFrame`] for `KeepAlive` with data/options or `New` without target.
    pub fn handle(&mut self, frame: &MuxFrame) -> Result<MuxAction, MuxError> {
        if frame.option & OPTION_DATA != 0 && frame.payload.len() > MAX_PAYLOAD_LEN {
            return Err(MuxError::PayloadTooLong(frame.payload.len()));
        }
        match frame.status {
            SessionStatus::New => {
                let Some((network, target)) = frame.target.clone() else {
                    return Err(MuxError::MissingTarget);
                };
                if self.sessions.contains_key(&frame.session_id) {
                    return Err(MuxError::DuplicateSession(frame.session_id));
                }
                if self.sessions.len() >= self.max_sessions {
                    return Err(MuxError::SessionLimit(self.max_sessions));
                }
                self.sessions
                    .insert(frame.session_id, (network, target.clone()));
                Ok(MuxAction::Open {
                    session_id: frame.session_id,
                    network,
                    target,
                    payload: frame.payload.clone(),
                })
            }
            SessionStatus::Keep => {
                if !self.sessions.contains_key(&frame.session_id) {
                    return Err(MuxError::UnknownSession(frame.session_id));
                }
                Ok(MuxAction::Keep {
                    session_id: frame.session_id,
                    payload: frame.payload.clone(),
                    error: frame.option & OPTION_ERROR != 0,
                })
            }
            SessionStatus::End => {
                if self.sessions.remove(&frame.session_id).is_none() {
                    return Err(MuxError::UnknownSession(frame.session_id));
                }
                Ok(MuxAction::End {
                    session_id: frame.session_id,
                    error: frame.option & OPTION_ERROR != 0,
                })
            }
            SessionStatus::KeepAlive => {
                if frame.option != 0 || !frame.payload.is_empty() || frame.target.is_some() {
                    return Err(MuxError::InvalidFrame(
                        "keepalive carries no target or data".to_string(),
                    ));
                }
                Ok(MuxAction::KeepAlive)
            }
        }
    }
}

/// One XUDP packet carried inside a VLESS Mux stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XudpPacket {
    /// Two-byte session id (zero for a fresh global-id session).
    pub session_id: u16,
    /// Destination; required on `New` and optional on `Keep` to replace it.
    pub destination: Option<Target>,
    /// Eight-byte BLAKE3 global id, emitted on `New`.
    pub global_id: Option<[u8; 8]>,
    /// Datagram payload.
    pub payload: Vec<u8>,
}

impl XudpPacket {
    /// Encode an XUDP packet using the Mux.Cool outer frame layout.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError`] when a `New` packet lacks a UDP destination/global id, metadata or
    /// payload limits are exceeded, or the address cannot be encoded.
    pub fn encode(&self, is_new: bool) -> Result<Vec<u8>, MuxError> {
        let mut metadata = Vec::with_capacity(32);
        metadata.extend_from_slice(&self.session_id.to_be_bytes());
        metadata.push(if is_new {
            SessionStatus::New as u8
        } else {
            SessionStatus::Keep as u8
        });
        metadata.push(OPTION_DATA);
        match (&self.destination, is_new) {
            (Some(target), true) => {
                metadata.push(MuxNetwork::Udp as u8);
                metadata.extend_from_slice(&address::encode_port_then_address(target)?);
                let global_id = self.global_id.ok_or(MuxError::MissingGlobalId)?;
                metadata.extend_from_slice(&global_id);
            }
            (Some(target), false) => {
                metadata.push(MuxNetwork::Udp as u8);
                metadata.extend_from_slice(&address::encode_port_then_address(target)?);
            }
            (None, true) => return Err(MuxError::MissingTarget),
            (None, false) => {}
        }
        if metadata.len() > MAX_METADATA_LEN {
            return Err(MuxError::MetadataTooLong(metadata.len()));
        }
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(MuxError::PayloadTooLong(self.payload.len()));
        }
        let mut output = Vec::with_capacity(2 + metadata.len() + 2 + self.payload.len());
        output.extend_from_slice(&(metadata.len() as u16).to_be_bytes());
        output.extend_from_slice(&metadata);
        output.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        output.extend_from_slice(&self.payload);
        Ok(output)
    }

    /// Decode one XUDP packet, returning the packet and `is_new`.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError`] for malformed metadata, non-UDP targets, missing global ids or
    /// truncated/oversized payloads.
    pub fn decode(bytes: &[u8]) -> Result<(Self, bool, usize), MuxError> {
        if bytes.len() < 2 {
            return Err(MuxError::Truncated);
        }
        let metadata_len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
        if metadata_len > MAX_METADATA_LEN {
            return Err(MuxError::MetadataTooLong(metadata_len));
        }
        if metadata_len < 4 || bytes.len() < 2 + metadata_len {
            return Err(MuxError::Truncated);
        }
        let metadata = &bytes[2..2 + metadata_len];
        let session_id = u16::from_be_bytes([metadata[0], metadata[1]]);
        let status = SessionStatus::parse(metadata[2])?;
        let is_new = match status {
            SessionStatus::New => true,
            SessionStatus::Keep => false,
            other => {
                return Err(MuxError::InvalidFrame(format!(
                    "XUDP status {other:?} is not valid"
                )));
            }
        };
        let option = metadata[3];
        if option & OPTION_DATA == 0 {
            return Err(MuxError::InvalidFrame(
                "XUDP packet must carry data".to_string(),
            ));
        }
        let mut cursor = 4;
        let destination = if cursor < metadata.len() {
            let network = MuxNetwork::parse(metadata[cursor])?;
            if network != MuxNetwork::Udp {
                return Err(MuxError::InvalidNetwork(network as u8));
            }
            cursor += 1;
            let (target, consumed) = address::decode_port_then_address(&metadata[cursor..])?;
            cursor += consumed;
            Some(target)
        } else {
            None
        };
        let global_id = if is_new {
            Some(
                metadata
                    .get(cursor..cursor + 8)
                    .and_then(|slice| slice.try_into().ok())
                    .map(|bytes: [u8; 8]| bytes)
                    .ok_or(MuxError::MissingGlobalId)?,
            )
        } else {
            None
        };
        if is_new {
            cursor += 8;
        }
        if cursor != metadata.len() {
            return Err(MuxError::TrailingMetadata);
        }
        let mut offset = 2 + metadata_len;
        if bytes.len() < offset + 2 {
            return Err(MuxError::Truncated);
        }
        let payload_len = usize::from(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]));
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(MuxError::PayloadTooLong(payload_len));
        }
        offset += 2;
        if bytes.len() < offset + payload_len {
            return Err(MuxError::Truncated);
        }
        let payload = bytes[offset..offset + payload_len].to_vec();
        offset += payload_len;
        Ok((
            Self {
                session_id,
                destination,
                global_id,
                payload,
            },
            is_new,
            offset,
        ))
    }
}

/// Compute the eight-byte XUDP global id from a 32-byte base key and source string using
/// keyed BLAKE3.
pub fn xudp_global_id(base_key: &[u8; 32], source: &str) -> [u8; 8] {
    let mut hasher = blake3::Hasher::new_keyed(base_key);
    hasher.update(source.as_bytes());
    let mut output = [0_u8; 8];
    output.copy_from_slice(&hasher.finalize().as_bytes()[..8]);
    output
}

/// Why a mux frame or session operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MuxError {
    /// A buffer ended before its declared lengths.
    #[error("mux frame is truncated")]
    Truncated,
    /// Metadata exceeded the 512-byte cap.
    #[error("mux metadata of {0} bytes exceeds 512")]
    MetadataTooLong(usize),
    /// Payload exceeded the u16 cap.
    #[error("mux payload of {0} bytes exceeds 65535")]
    PayloadTooLong(usize),
    /// Session status byte is unknown.
    #[error("unknown mux session status {0}")]
    InvalidStatus(u8),
    /// Target network byte is unknown.
    #[error("unknown mux target network {0}")]
    InvalidNetwork(u8),
    /// Option byte has unsupported bits.
    #[error("unknown mux option bits 0x{0:02x}")]
    InvalidOption(u8),
    /// Metadata carried bytes after the parsed structure.
    #[error("mux metadata has trailing bytes")]
    TrailingMetadata,
    /// New frame lacks a target.
    #[error("mux New frame is missing a target")]
    MissingTarget,
    /// Non-New frame carried a target.
    #[error("mux non-New frame must not carry a target")]
    UnexpectedTarget,
    /// Data option was not set but payload bytes were supplied.
    #[error("mux payload requires OPTION_DATA")]
    PayloadWithoutDataOption,
    /// XUDP New packet lacks a global id.
    #[error("XUDP New packet is missing the global id")]
    MissingGlobalId,
    /// Frame combination is invalid.
    #[error("invalid mux frame: {0}")]
    InvalidFrame(String),
    /// Session limit reached.
    #[error("mux concurrent session limit of {0} reached")]
    SessionLimit(usize),
    /// Session id already open.
    #[error("mux session {0} is already open")]
    DuplicateSession(u16),
    /// Operation names an unknown session.
    #[error("mux session {0} is not open")]
    UnknownSession(u16),
    /// Address inside metadata is malformed.
    #[error("mux address is invalid: {0}")]
    Address(#[from] AddressError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_core::Host;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/mux/mux-cool.json");

    fn hex_decode(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("utf8");
                u8::from_str_radix(pair, 16).expect("hex")
            })
            .collect()
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn frames_match_pinned_reference_layout() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let new_tcp = MuxFrame {
            session_id: 1,
            status: SessionStatus::New,
            option: 0,
            target: Some((
                MuxNetwork::Tcp,
                Target::new(Host::Domain("example.com".to_string()), 443),
            )),
            payload: Vec::new(),
        };
        let encoded = new_tcp.encode().expect("encode");
        assert_eq!(
            hex_encode(&encoded),
            fixture["new_tcp"].as_str().expect("new_tcp")
        );
        assert_eq!(MuxFrame::decode(&encoded).expect("decode").0, new_tcp);

        let keep_data = MuxFrame {
            session_id: 1,
            status: SessionStatus::Keep,
            option: OPTION_DATA,
            target: None,
            payload: b"hello".to_vec(),
        };
        let encoded = keep_data.encode().expect("encode");
        assert_eq!(
            hex_encode(&encoded),
            fixture["keep_data"].as_str().expect("keep_data")
        );
        assert_eq!(
            MuxFrame::decode(&encoded).expect("decode"),
            (keep_data, encoded.len())
        );

        let end_error = MuxFrame {
            session_id: 1,
            status: SessionStatus::End,
            option: OPTION_ERROR,
            target: None,
            payload: Vec::new(),
        };
        assert_eq!(
            hex_encode(&end_error.encode().expect("encode")),
            fixture["end_error"].as_str().expect("end_error")
        );
        let keepalive = MuxFrame {
            session_id: 0,
            status: SessionStatus::KeepAlive,
            option: 0,
            target: None,
            payload: Vec::new(),
        };
        assert_eq!(
            hex_encode(&keepalive.encode().expect("encode")),
            fixture["keepalive"].as_str().expect("keepalive")
        );

        let xudp_new = XudpPacket {
            session_id: 0,
            destination: Some(Target::new(
                Host::Ipv4("203.0.113.9".parse().expect("ip")),
                443,
            )),
            global_id: Some(
                hex_decode(fixture["xudp_global_id"].as_str().expect("global id"))
                    .try_into()
                    .expect("eight bytes"),
            ),
            payload: b"hello".to_vec(),
        };
        let encoded = xudp_new.encode(true).expect("encode");
        assert_eq!(
            hex_encode(&encoded),
            fixture["xudp_new"].as_str().expect("xudp new")
        );
        let (decoded, is_new, consumed) = XudpPacket::decode(&encoded).expect("decode");
        assert!(is_new);
        assert_eq!(decoded, xudp_new);
        assert_eq!(consumed, encoded.len());

        let xudp_keep = XudpPacket {
            session_id: 7,
            destination: None,
            global_id: None,
            payload: b"later".to_vec(),
        };
        let encoded = xudp_keep.encode(false).expect("encode");
        assert_eq!(
            hex_encode(&encoded),
            fixture["xudp_keep"].as_str().expect("xudp keep")
        );
        let (decoded, is_new, _) = XudpPacket::decode(&encoded).expect("decode");
        assert!(!is_new);
        assert_eq!(decoded, xudp_keep);
    }

    #[test]
    fn session_table_enforces_limits_and_lifecycle() {
        let target = Target::new(Host::Ipv4("203.0.113.9".parse().expect("ip")), 443);
        let new_frame = |id| MuxFrame {
            session_id: id,
            status: SessionStatus::New,
            option: 0,
            target: Some((MuxNetwork::Tcp, target.clone())),
            payload: Vec::new(),
        };
        let keep = |id| MuxFrame {
            session_id: id,
            status: SessionStatus::Keep,
            option: OPTION_DATA,
            target: None,
            payload: b"x".to_vec(),
        };
        let end = |id| MuxFrame {
            session_id: id,
            status: SessionStatus::End,
            option: 0,
            target: None,
            payload: Vec::new(),
        };
        let mut table = MuxSessionTable::new(2);
        assert!(matches!(
            table.handle(&new_frame(1)),
            Ok(MuxAction::Open { .. })
        ));
        assert!(matches!(
            table.handle(&new_frame(2)),
            Ok(MuxAction::Open { .. })
        ));
        assert_eq!(table.handle(&new_frame(3)), Err(MuxError::SessionLimit(2)));
        assert_eq!(
            table.handle(&new_frame(1)),
            Err(MuxError::DuplicateSession(1))
        );
        assert!(matches!(table.handle(&keep(1)), Ok(MuxAction::Keep { .. })));
        assert_eq!(table.handle(&keep(9)), Err(MuxError::UnknownSession(9)));
        assert!(matches!(table.handle(&end(1)), Ok(MuxAction::End { .. })));
        assert_eq!(table.len(), 1);
        assert!(matches!(
            table.handle(&new_frame(3)),
            Ok(MuxAction::Open { .. })
        ));
        assert!(matches!(
            table.handle(&MuxFrame {
                session_id: 0,
                status: SessionStatus::KeepAlive,
                option: 0,
                target: None,
                payload: Vec::new(),
            }),
            Ok(MuxAction::KeepAlive)
        ));
        assert_eq!(table.handle(&end(1)), Err(MuxError::UnknownSession(1)));
    }

    #[test]
    fn malformed_frames_and_xudp_inputs_are_rejected() {
        assert_eq!(MuxFrame::decode(&[0, 4, 0]), Err(MuxError::Truncated));
        assert_eq!(
            MuxFrame::decode(&[0x02, 0x01]),
            Err(MuxError::MetadataTooLong(513))
        );
        let mut bad_status = vec![0x00, 0x04, 0x00, 0x01, 0x09, 0x00];
        assert_eq!(
            MuxFrame::decode(&bad_status),
            Err(MuxError::InvalidStatus(9))
        );
        bad_status[4] = 1;
        bad_status[5] = 0x80;
        assert_eq!(
            MuxFrame::decode(&bad_status),
            Err(MuxError::InvalidOption(0x80))
        );
        let new_without_target = [0x00, 0x04, 0x00, 0x01, 0x01, 0x00];
        assert_eq!(
            MuxFrame::decode(&new_without_target),
            Err(MuxError::Truncated)
        );
        let keep_with_target = MuxFrame {
            session_id: 1,
            status: SessionStatus::Keep,
            option: 0,
            target: Some((
                MuxNetwork::Tcp,
                Target::new(Host::Domain("example.com".to_string()), 443),
            )),
            payload: Vec::new(),
        };
        assert_eq!(keep_with_target.encode(), Err(MuxError::UnexpectedTarget));
        let payload_without_data = MuxFrame {
            session_id: 1,
            status: SessionStatus::Keep,
            option: 0,
            target: None,
            payload: b"x".to_vec(),
        };
        assert_eq!(
            payload_without_data.encode(),
            Err(MuxError::PayloadWithoutDataOption)
        );
        let truncated_payload = [0x00, 0x04, 0x00, 0x01, 0x02, 0x01, 0x00, 0x05, b'a'];
        assert_eq!(
            MuxFrame::decode(&truncated_payload),
            Err(MuxError::Truncated)
        );
        let trailing_meta = [0x00, 0x05, 0x00, 0x01, 0x02, 0x00, 0xff, 0x00, 0x00];
        assert_eq!(
            MuxFrame::decode(&trailing_meta),
            Err(MuxError::TrailingMetadata)
        );
        let oversized_payload = MuxFrame {
            session_id: 1,
            status: SessionStatus::Keep,
            option: OPTION_DATA,
            target: None,
            payload: vec![0; MAX_PAYLOAD_LEN + 1],
        };
        assert_eq!(
            oversized_payload.encode(),
            Err(MuxError::PayloadTooLong(MAX_PAYLOAD_LEN + 1))
        );
        let missing_global = XudpPacket {
            session_id: 0,
            destination: Some(Target::new(
                Host::Ipv4("203.0.113.9".parse().expect("ip")),
                443,
            )),
            global_id: None,
            payload: b"x".to_vec(),
        };
        assert_eq!(missing_global.encode(true), Err(MuxError::MissingGlobalId));
        let (id_a, id_b) = (
            xudp_global_id(&[1; 32], "192.0.2.1:1000"),
            xudp_global_id(&[2; 32], "192.0.2.1:1000"),
        );
        assert_ne!(id_a, id_b);
        assert_eq!(id_a, xudp_global_id(&[1; 32], "192.0.2.1:1000"));
    }
}
