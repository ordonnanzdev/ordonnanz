//! mKCP framing and ARQ state machine (`T-07`).
//!
//! A UDP packet is `fnv1a32(4 BE) | length(2 BE) | segments` where the hash covers the length
//! and all serialized segments. Segments start with `conv(2 BE) | cmd(1) | option(1)`:
//! Data (`0x01`) carries `ts(4) | sn(4) | una(4) | len(2) | payload`, ACK (`0x00`) carries
//! `window(4) | receiving_next(4) | ts(4) | count(1) | numbers(count*4)`, and command-only
//! frames (Terminate `0x02`, Ping `0x03`) carry `sending_next(4) | receiving_next(4) |
//! peer_rto(4)`.
//!
//! Invariants: packet and segment lengths are checked before allocation, FNV mismatches and
//! trailing bytes are refused, the sending window retransmits after the RTO and honors both
//! buffer and in-flight limits, and the receiving window delivers only consecutive sequence
//! numbers in order while tolerating duplicates and reordering.

use std::collections::{BTreeMap, BTreeSet};

/// ACK command.
pub const CMD_ACK: u8 = 0;
/// Data command.
pub const CMD_DATA: u8 = 1;
/// Terminate command.
pub const CMD_TERMINATE: u8 = 2;
/// Ping/heartbeat command.
pub const CMD_PING: u8 = 3;
/// Close option bit.
pub const OPTION_CLOSE: u8 = 1;
/// Maximum ACK numbers in one segment.
pub const MAX_ACK_NUMBERS: usize = 128;
/// Bytes in the outer packet header (`fnv32 + length`).
pub const PACKET_HEADER_LEN: usize = 6;
/// Data segment overhead (`conv+cmd+opt+ts+sn+una+len`).
pub const DATA_OVERHEAD: usize = 18;
/// Default maximum payload bytes per data segment.
pub const DEFAULT_MSS: usize = 1024;

/// A data segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSegment {
    /// Conversation id.
    pub conv: u16,
    /// Segment option bits.
    pub option: u8,
    /// Sender timestamp in milliseconds.
    pub timestamp: u32,
    /// Segment sequence number.
    pub number: u32,
    /// Next sequence number the sender will use (cumulative ACK hint).
    pub sending_next: u32,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

/// An acknowledgement segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckSegment {
    /// Conversation id.
    pub conv: u16,
    /// Segment option bits.
    pub option: u8,
    /// Sender receive window size.
    pub receiving_window: u32,
    /// Next expected sequence number.
    pub receiving_next: u32,
    /// Timestamp of the latest acknowledged data segment.
    pub timestamp: u32,
    /// Acknowledged sequence numbers (at most 128).
    pub numbers: Vec<u32>,
}

/// Command-only segment kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdOnlyKind {
    /// Terminate the session.
    Terminate = 2,
    /// Ping/heartbeat.
    Ping = 3,
}

/// A command-only (Terminate or Ping) segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOnlySegment {
    /// Conversation id.
    pub conv: u16,
    /// Command kind.
    pub cmd: CmdOnlyKind,
    /// Segment option bits.
    pub option: u8,
    /// Next send sequence number.
    pub sending_next: u32,
    /// Next receive sequence number.
    pub receiving_next: u32,
    /// Peer's reported retransmission timeout in milliseconds.
    pub peer_rto: u32,
}

/// One mKCP segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// Data frame.
    Data(DataSegment),
    /// Acknowledgement frame.
    Ack(AckSegment),
    /// Terminate frame.
    Terminate(CmdOnlySegment),
    /// Ping/heartbeat frame.
    Ping(CmdOnlySegment),
}

impl Segment {
    /// The conversation id.
    pub fn conv(&self) -> u16 {
        match self {
            Self::Data(segment) => segment.conv,
            Self::Ack(segment) => segment.conv,
            Self::Terminate(segment) | Self::Ping(segment) => segment.conv,
        }
    }

    /// The command byte.
    pub fn command(&self) -> u8 {
        match self {
            Self::Data(_) => CMD_DATA,
            Self::Ack(_) => CMD_ACK,
            Self::Terminate(_) => CMD_TERMINATE,
            Self::Ping(_) => CMD_PING,
        }
    }

    /// Serialize one segment.
    ///
    /// # Errors
    ///
    /// Returns [`MkcpError`] for an oversized payload, invalid ACK count or invalid group.
    pub fn encode(&self) -> Result<Vec<u8>, MkcpError> {
        let mut bytes = Vec::with_capacity(32);
        match self {
            Self::Data(segment) => {
                if segment.payload.len() > usize::from(u16::MAX) {
                    return Err(MkcpError::SegmentTooLong(segment.payload.len()));
                }
                bytes.extend_from_slice(&segment.conv.to_be_bytes());
                bytes.push(CMD_DATA);
                bytes.push(segment.option);
                bytes.extend_from_slice(&segment.timestamp.to_be_bytes());
                bytes.extend_from_slice(&segment.number.to_be_bytes());
                bytes.extend_from_slice(&segment.sending_next.to_be_bytes());
                bytes.extend_from_slice(&(segment.payload.len() as u16).to_be_bytes());
                bytes.extend_from_slice(&segment.payload);
            }
            Self::Ack(segment) => {
                if segment.numbers.len() > MAX_ACK_NUMBERS {
                    return Err(MkcpError::AckTooLong(segment.numbers.len()));
                }
                bytes.extend_from_slice(&segment.conv.to_be_bytes());
                bytes.push(CMD_ACK);
                bytes.push(segment.option);
                bytes.extend_from_slice(&segment.receiving_window.to_be_bytes());
                bytes.extend_from_slice(&segment.receiving_next.to_be_bytes());
                bytes.extend_from_slice(&segment.timestamp.to_be_bytes());
                bytes.push(segment.numbers.len() as u8);
                for number in &segment.numbers {
                    bytes.extend_from_slice(&number.to_be_bytes());
                }
            }
            Self::Terminate(segment) | Self::Ping(segment) => {
                bytes.extend_from_slice(&segment.conv.to_be_bytes());
                bytes.push(segment.cmd as u8);
                bytes.push(segment.option);
                bytes.extend_from_slice(&segment.sending_next.to_be_bytes());
                bytes.extend_from_slice(&segment.receiving_next.to_be_bytes());
                bytes.extend_from_slice(&segment.peer_rto.to_be_bytes());
            }
        }
        Ok(bytes)
    }

    /// Decode one segment from the start of `bytes`, returning it and the bytes consumed.
    ///
    /// # Errors
    ///
    /// Returns [`MkcpError`] for truncated input, unknown command or invalid option/length.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), MkcpError> {
        if bytes.len() < 4 {
            return Err(MkcpError::Truncated);
        }
        let conv = u16::from_be_bytes([bytes[0], bytes[1]]);
        let command = bytes[2];
        let option = bytes[3];
        if option & !OPTION_CLOSE != 0 {
            return Err(MkcpError::InvalidOption(option));
        }
        let body = &bytes[4..];
        match command {
            CMD_DATA => {
                if body.len() < 14 {
                    return Err(MkcpError::Truncated);
                }
                let timestamp = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                let number = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                let sending_next = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
                let length = usize::from(u16::from_be_bytes([body[12], body[13]]));
                let end = 14 + length;
                if body.len() < end {
                    return Err(MkcpError::Truncated);
                }
                Ok((
                    Self::Data(DataSegment {
                        conv,
                        option,
                        timestamp,
                        number,
                        sending_next,
                        payload: body[14..end].to_vec(),
                    }),
                    4 + end,
                ))
            }
            CMD_ACK => {
                if body.len() < 13 {
                    return Err(MkcpError::Truncated);
                }
                let receiving_window = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                let receiving_next = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                let timestamp = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
                let count = usize::from(body[12]);
                if count > MAX_ACK_NUMBERS {
                    return Err(MkcpError::AckTooLong(count));
                }
                let end = 13 + count * 4;
                if body.len() < end {
                    return Err(MkcpError::Truncated);
                }
                let mut numbers = Vec::with_capacity(count);
                for index in 0..count {
                    let start = 13 + index * 4;
                    numbers.push(u32::from_be_bytes([
                        body[start],
                        body[start + 1],
                        body[start + 2],
                        body[start + 3],
                    ]));
                }
                Ok((
                    Self::Ack(AckSegment {
                        conv,
                        option,
                        receiving_window,
                        receiving_next,
                        timestamp,
                        numbers,
                    }),
                    4 + end,
                ))
            }
            CMD_TERMINATE | CMD_PING => {
                if body.len() < 12 {
                    return Err(MkcpError::Truncated);
                }
                let sending_next = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                let receiving_next = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                let peer_rto = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
                let cmd = if command == CMD_TERMINATE {
                    CmdOnlyKind::Terminate
                } else {
                    CmdOnlyKind::Ping
                };
                let segment = CmdOnlySegment {
                    conv,
                    cmd,
                    option,
                    sending_next,
                    receiving_next,
                    peer_rto,
                };
                let segment = if cmd == CmdOnlyKind::Terminate {
                    Self::Terminate(segment)
                } else {
                    Self::Ping(segment)
                };
                Ok((segment, 4 + 12))
            }
            other => Err(MkcpError::UnknownCommand(other)),
        }
    }
}

/// Compute FNV-1a 32-bit over bytes.
pub fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5_u32;
    for byte in bytes {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Encode one or more segments into an mKCP UDP packet.
///
/// # Errors
///
/// Returns [`MkcpError`] when the plaintext exceeds the 16-bit packet length or a segment is
/// invalid.
pub fn encode_packet(segments: &[Segment]) -> Result<Vec<u8>, MkcpError> {
    if segments.is_empty() {
        return Err(MkcpError::EmptyPacket);
    }
    let mut plain = Vec::new();
    for segment in segments {
        plain.extend_from_slice(&segment.encode()?);
    }
    if plain.len() > usize::from(u16::MAX) {
        return Err(MkcpError::PacketTooLong(plain.len()));
    }
    let mut body = Vec::with_capacity(2 + plain.len());
    body.extend_from_slice(&(plain.len() as u16).to_be_bytes());
    body.extend_from_slice(&plain);
    let checksum = fnv1a32(&body);
    let mut packet = Vec::with_capacity(PACKET_HEADER_LEN + plain.len());
    packet.extend_from_slice(&checksum.to_be_bytes());
    packet.extend_from_slice(&body);
    Ok(packet)
}

/// Decode and validate one mKCP UDP packet, returning all segments it carries.
///
/// # Errors
///
/// Returns [`MkcpError`] for a short packet, checksum mismatch, declared length mismatch,
/// truncated/extra segments or an unknown command.
pub fn decode_packet(bytes: &[u8]) -> Result<Vec<Segment>, MkcpError> {
    if bytes.len() < PACKET_HEADER_LEN {
        return Err(MkcpError::Truncated);
    }
    let expected = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if fnv1a32(&bytes[4..]) != expected {
        return Err(MkcpError::BadChecksum);
    }
    let length = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    if bytes.len() - PACKET_HEADER_LEN != length {
        return Err(MkcpError::LengthMismatch {
            declared: length,
            actual: bytes.len() - PACKET_HEADER_LEN,
        });
    }
    if length == 0 {
        return Err(MkcpError::EmptyPacket);
    }
    let mut segments = Vec::new();
    let mut cursor = PACKET_HEADER_LEN;
    while cursor < bytes.len() {
        let (segment, consumed) = Segment::decode(&bytes[cursor..])?;
        if consumed == 0 {
            return Err(MkcpError::Truncated);
        }
        segments.push(segment);
        cursor += consumed;
    }
    Ok(segments)
}

/// ARQ configuration for one mKCP conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MkcpConfig {
    /// Conversation id matched on every segment.
    pub conv: u16,
    /// Maximum payload bytes per data segment.
    pub mss: usize,
    /// Maximum unacknowledged segments buffered locally.
    pub max_window: u32,
    /// Maximum segments put on the wire per flush before acknowledgements arrive.
    pub max_in_flight: u32,
    /// Retransmission timeout in milliseconds.
    pub rto_ms: u32,
}

impl MkcpConfig {
    /// Build a config with the default 1024-byte MSS, 128 segment window, 32 in flight and
    /// 200 ms RTO.
    pub const fn new(conv: u16) -> Self {
        Self {
            conv,
            mss: DEFAULT_MSS,
            max_window: 128,
            max_in_flight: 32,
            rto_ms: 200,
        }
    }
}

struct OutgoingSegment {
    number: u32,
    payload: Vec<u8>,
    timestamp: u32,
    timeout: u32,
    transmit: u32,
}

/// Outcome of feeding one packet into [`MkcpSession`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReceiveOutcome {
    /// Payload bytes delivered in sequence order.
    pub delivered: Vec<u8>,
    /// Whether a Terminate segment was received.
    pub terminated: bool,
    /// Number of segments acknowledged by an ACK segment (for diagnostics/tests).
    pub acknowledged: usize,
}

/// One reliable ARQ session (one side of an mKCP conversation).
pub struct MkcpSession {
    config: MkcpConfig,
    next_send: u32,
    first_unacked: u32,
    remote_window: u32,
    in_flight: u32,
    sending: BTreeMap<u32, OutgoingSegment>,
    receiving_next: u32,
    receiving: BTreeMap<u32, Vec<u8>>,
    ack_numbers: BTreeSet<u32>,
    ack_timestamp: u32,
    terminated: bool,
}

impl MkcpSession {
    /// Create a session with sequence numbers starting at 0.
    pub fn new(config: MkcpConfig) -> Self {
        Self {
            config,
            next_send: 0,
            first_unacked: 0,
            remote_window: config.max_window,
            in_flight: 0,
            sending: BTreeMap::new(),
            receiving_next: 0,
            receiving: BTreeMap::new(),
            ack_numbers: BTreeSet::new(),
            ack_timestamp: 0,
            terminated: false,
        }
    }

    /// Number of segments queued and waiting for acknowledgement.
    pub fn unacknowledged(&self) -> usize {
        self.sending.len()
    }

    /// Whether a Terminate was received or sent.
    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    /// Queue application bytes, splitting into MSS-sized segments.
    ///
    /// # Errors
    ///
    /// Returns [`MkcpError::WindowFull`] when the local unacknowledged buffer would exceed
    /// `max_window`, or [`MkcpError::Closed`] after a Terminate.
    pub fn queue_send(&mut self, data: &[u8]) -> Result<(), MkcpError> {
        if self.terminated {
            return Err(MkcpError::Closed);
        }
        if data.is_empty() {
            return Ok(());
        }
        let mss = self.config.mss.max(1);
        let chunks: Vec<&[u8]> = data.chunks(mss).collect();
        if self.sending.len().saturating_add(chunks.len()) > self.config.max_window as usize {
            return Err(MkcpError::WindowFull(self.config.max_window));
        }
        for chunk in chunks {
            let number = self.next_send;
            self.next_send = self.next_send.wrapping_add(1);
            self.sending.insert(
                number,
                OutgoingSegment {
                    number,
                    payload: chunk.to_vec(),
                    timestamp: 0,
                    timeout: 0,
                    transmit: 0,
                },
            );
        }
        Ok(())
    }

    /// Emit data packets that are new or whose RTO has elapsed.
    ///
    /// Each packet carries one data segment; the number of segments currently in flight is
    /// capped by `max_in_flight` and the peer's advertised receive window.
    pub fn flush(&mut self, now: u32) -> Result<Vec<Vec<u8>>, MkcpError> {
        let cap = self
            .config
            .max_in_flight
            .max(1)
            .min(self.remote_window.max(1));
        let rto = self.config.rto_ms.max(1);
        let mut current_in_flight = self.in_flight;
        let mut wire = 0_u32;
        let mut packets = Vec::new();
        let due: Vec<u32> = self
            .sending
            .values()
            .filter(|segment| segment.transmit == 0 || now >= segment.timeout)
            .map(|segment| segment.number)
            .collect();
        for number in due {
            if wire >= cap {
                break;
            }
            let Some(segment) = self.sending.get_mut(&number) else {
                continue;
            };
            if segment.transmit > 0 && now < segment.timeout {
                continue;
            }
            if segment.transmit == 0 {
                if current_in_flight >= cap {
                    continue;
                }
                current_in_flight += 1;
            }
            segment.timestamp = now;
            segment.timeout = now.wrapping_add(rto);
            segment.transmit = segment.transmit.saturating_add(1);
            let data = DataSegment {
                conv: self.config.conv,
                option: 0,
                timestamp: segment.timestamp,
                number: segment.number,
                sending_next: self.next_send,
                payload: segment.payload.clone(),
            };
            packets.push(encode_packet(&[Segment::Data(data)])?);
            wire += 1;
        }
        self.in_flight = current_in_flight;
        Ok(packets)
    }

    /// Build one ACK packet for all pending received sequence numbers, if any.
    ///
    /// # Errors
    ///
    /// Returns [`MkcpError`] if packet encoding fails (practically impossible).
    pub fn poll_ack(&mut self) -> Result<Option<Vec<u8>>, MkcpError> {
        if self.ack_numbers.is_empty() {
            return Ok(None);
        }
        let numbers: Vec<u32> = self
            .ack_numbers
            .iter()
            .take(MAX_ACK_NUMBERS)
            .copied()
            .collect();
        for number in &numbers {
            self.ack_numbers.remove(number);
        }
        let ack = AckSegment {
            conv: self.config.conv,
            option: 0,
            receiving_window: self.config.max_window,
            receiving_next: self.receiving_next,
            timestamp: self.ack_timestamp,
            numbers,
        };
        Ok(Some(encode_packet(&[Segment::Ack(ack)])?))
    }

    /// Feed one packet into the session, updating ACK and delivery state.
    ///
    /// # Errors
    ///
    /// Returns [`MkcpError`] for malformed packets, conversation mismatch or a peer window
    /// advertisement that exceeds our configured limit.
    pub fn receive_packet(
        &mut self,
        packet: &[u8],
        _now: u32,
    ) -> Result<ReceiveOutcome, MkcpError> {
        let segments = decode_packet(packet)?;
        let mut outcome = ReceiveOutcome::default();
        for segment in segments {
            if segment.conv() != self.config.conv {
                return Err(MkcpError::ConversationMismatch {
                    expected: self.config.conv,
                    got: segment.conv(),
                });
            }
            match segment {
                Segment::Data(data) => self.process_data(&data, &mut outcome),
                Segment::Ack(ack) => {
                    if ack.receiving_window > self.config.max_window {
                        return Err(MkcpError::WindowTooLarge(ack.receiving_window));
                    }
                    self.remote_window = ack.receiving_window;
                    outcome.acknowledged += self.acknowledge_through(ack.receiving_next);
                    for number in ack.numbers {
                        if let Some(segment) = self.sending.remove(&number) {
                            if segment.transmit > 0 {
                                self.in_flight = self.in_flight.saturating_sub(1);
                            }
                            outcome.acknowledged += 1;
                        }
                    }
                    self.refresh_first_unacked();
                }
                Segment::Ping(_) => {}
                Segment::Terminate(_) => {
                    self.terminated = true;
                    outcome.terminated = true;
                }
            }
        }
        Ok(outcome)
    }

    fn process_data(&mut self, data: &DataSegment, outcome: &mut ReceiveOutcome) {
        self.acknowledge_through(data.sending_next);
        if data.number < self.receiving_next {
            self.ack_numbers.insert(data.number);
            self.ack_timestamp = data.timestamp;
            return;
        }
        let offset = data.number - self.receiving_next;
        if offset >= self.config.max_window {
            return;
        }
        self.ack_numbers.insert(data.number);
        self.ack_timestamp = data.timestamp;
        self.receiving
            .entry(data.number)
            .or_insert_with(|| data.payload.clone());
        while let Some(payload) = self.receiving.remove(&self.receiving_next) {
            outcome.delivered.extend_from_slice(&payload);
            self.receiving_next = self.receiving_next.wrapping_add(1);
        }
    }

    fn acknowledge_through(&mut self, una: u32) -> usize {
        let mut number = self.first_unacked;
        let mut removed = 0;
        while number != una && una.wrapping_sub(number) < 0x8000_0000 {
            if let Some(segment) = self.sending.remove(&number) {
                if segment.transmit > 0 {
                    self.in_flight = self.in_flight.saturating_sub(1);
                }
                removed += 1;
            }
            number = number.wrapping_add(1);
        }
        self.first_unacked = una;
        removed
    }

    fn refresh_first_unacked(&mut self) {
        self.first_unacked = self
            .sending
            .keys()
            .next()
            .copied()
            .unwrap_or(self.next_send);
    }

    /// Build a Terminate segment packet for this conversation.
    ///
    /// # Errors
    ///
    /// Returns [`MkcpError`] if packet encoding fails.
    pub fn terminate(&mut self) -> Result<Vec<u8>, MkcpError> {
        self.terminated = true;
        let segment = CmdOnlySegment {
            conv: self.config.conv,
            cmd: CmdOnlyKind::Terminate,
            option: OPTION_CLOSE,
            sending_next: self.next_send,
            receiving_next: self.receiving_next,
            peer_rto: self.config.rto_ms,
        };
        encode_packet(&[Segment::Terminate(segment)])
    }

    /// Build a Ping/heartbeat packet.
    ///
    /// # Errors
    ///
    /// Returns [`MkcpError`] if packet encoding fails.
    pub fn ping(&self) -> Result<Vec<u8>, MkcpError> {
        let segment = CmdOnlySegment {
            conv: self.config.conv,
            cmd: CmdOnlyKind::Ping,
            option: 0,
            sending_next: self.next_send,
            receiving_next: self.receiving_next,
            peer_rto: self.config.rto_ms,
        };
        encode_packet(&[Segment::Ping(segment)])
    }
}

/// Why an mKCP packet or session operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MkcpError {
    /// A buffer ended before its declared length.
    #[error("mKCP frame is truncated")]
    Truncated,
    /// Packet checksum did not match.
    #[error("mKCP packet checksum mismatch")]
    BadChecksum,
    /// Packet length field disagreed with the actual payload length.
    #[error("mKCP packet declares {declared} bytes but carries {actual}")]
    LengthMismatch {
        /// Declared plaintext length.
        declared: usize,
        /// Actual plaintext bytes.
        actual: usize,
    },
    /// Packet carried no segments.
    #[error("mKCP packet carries no segments")]
    EmptyPacket,
    /// Segment or packet exceeded its u16 length limit.
    #[error("mKCP payload of {0} bytes exceeds the segment limit")]
    SegmentTooLong(usize),
    /// Packet plaintext exceeded the u16 length limit.
    #[error("mKCP packet of {0} bytes exceeds 65535")]
    PacketTooLong(usize),
    /// ACK carried more than 128 sequence numbers.
    #[error("mKCP ACK carries {0} numbers, over the 128 limit")]
    AckTooLong(usize),
    /// Command byte is unknown.
    #[error("unknown mKCP command {0}")]
    UnknownCommand(u8),
    /// Option bits are unsupported.
    #[error("unknown mKCP segment option 0x{0:02x}")]
    InvalidOption(u8),
    /// Conversation id does not match the session.
    #[error("mKCP conversation {got} does not match session {expected}")]
    ConversationMismatch {
        /// Session conversation id.
        expected: u16,
        /// Segment conversation id.
        got: u16,
    },
    /// Peer advertised a window larger than configured.
    #[error("mKCP peer window {0} exceeds the configured limit")]
    WindowTooLarge(u32),
    /// Local unacknowledged buffer is full.
    #[error("mKCP send window of {0} is full")]
    WindowFull(u32),
    /// Session already terminated.
    #[error("mKCP session is closed")]
    Closed,
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/mkcp/packets.json");

    fn fixture_bytes(value: &serde_json::Value, key: &str) -> Vec<u8> {
        let hex = value[key].as_str().expect("hex string");
        hex.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("utf8");
                u8::from_str_radix(pair, 16).expect("hex byte")
            })
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn data_segment() -> DataSegment {
        DataSegment {
            conv: 0x1234,
            option: 0,
            timestamp: 1,
            number: 2,
            sending_next: 1,
            payload: b"hello".to_vec(),
        }
    }

    fn ack_segment() -> AckSegment {
        AckSegment {
            conv: 0x1234,
            option: 0,
            receiving_window: 16,
            receiving_next: 3,
            timestamp: 1,
            numbers: vec![2],
        }
    }

    fn ping_segment() -> CmdOnlySegment {
        CmdOnlySegment {
            conv: 0x1234,
            cmd: CmdOnlyKind::Ping,
            option: 0,
            sending_next: 5,
            receiving_next: 3,
            peer_rto: 200,
        }
    }

    #[test]
    fn segments_and_packets_match_the_pinned_layout() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let data = Segment::Data(data_segment());
        let data_bytes = data.encode().expect("encode data");
        assert_eq!(
            hex(&data_bytes),
            fixture["data_segment"].as_str().expect("data")
        );
        assert_eq!(
            decode_packet(&encode_packet(std::slice::from_ref(&data)).expect("packet"))
                .expect("decode"),
            vec![data.clone()]
        );
        assert_eq!(
            hex(&encode_packet(std::slice::from_ref(&data)).expect("packet")),
            fixture["data_packet"].as_str().expect("data packet")
        );
        let ack = Segment::Ack(ack_segment());
        assert_eq!(
            hex(&ack.encode().expect("ack")),
            fixture["ack_segment"].as_str().expect("ack")
        );
        assert_eq!(
            hex(&encode_packet(std::slice::from_ref(&ack)).expect("ack packet")),
            fixture["ack_packet"].as_str().expect("ack packet")
        );
        let ping = Segment::Ping(ping_segment());
        assert_eq!(
            hex(&ping.encode().expect("ping")),
            fixture["ping_segment"].as_str().expect("ping")
        );
        assert_eq!(
            hex(&encode_packet(std::slice::from_ref(&ping)).expect("ping packet")),
            fixture["ping_packet"].as_str().expect("ping packet")
        );

        let multi = encode_packet(&[data.clone(), ping.clone()]).expect("multi packet");
        assert_eq!(
            hex(&multi),
            fixture["multi_segment_packet"].as_str().expect("multi")
        );
        assert_eq!(
            decode_packet(&multi).expect("multi decode"),
            vec![data, ping]
        );
        assert_eq!(
            fnv1a32(b"hello").to_string(),
            u32::from_str_radix(fixture["fnv1a_hello"].as_str().expect("fnv"), 16)
                .expect("u32")
                .to_string()
        );
        assert_eq!(fixture_bytes(&fixture, "data_segment"), data_bytes);
    }

    #[test]
    fn malformed_packets_and_segments_are_refused() {
        let mut packet = encode_packet(&[Segment::Data(data_segment())]).expect("packet");
        let mut bad_checksum = packet.clone();
        bad_checksum[0] ^= 0xff;
        assert_eq!(decode_packet(&bad_checksum), Err(MkcpError::BadChecksum));
        packet[5] = packet[5].wrapping_add(1);
        let hash = fnv1a32(&packet[4..]);
        packet[..4].copy_from_slice(&hash.to_be_bytes());
        assert_eq!(
            decode_packet(&packet),
            Err(MkcpError::LengthMismatch {
                declared: 24,
                actual: 23
            })
        );
        assert_eq!(decode_packet(&[0, 1, 2]), Err(MkcpError::Truncated));
        assert_eq!(
            Segment::decode(&[0x12, 0x34, 0x01, 0x00]),
            Err(MkcpError::Truncated)
        );
        assert_eq!(
            Segment::decode(&[0x12, 0x34, 0x09, 0x00]),
            Err(MkcpError::UnknownCommand(9))
        );
        assert_eq!(
            Segment::decode(&[0x12, 0x34, 0x03, 0x80, 0, 0]),
            Err(MkcpError::InvalidOption(0x80))
        );
        let mut ack_numbers = ack_segment();
        ack_numbers.numbers = vec![0; MAX_ACK_NUMBERS + 1];
        assert_eq!(
            Segment::Ack(ack_numbers).encode(),
            Err(MkcpError::AckTooLong(MAX_ACK_NUMBERS + 1))
        );
        assert_eq!(encode_packet(&[]), Err(MkcpError::EmptyPacket));
    }

    #[test]
    fn arq_retransmits_lost_segments_and_delivers_in_order() {
        let config = MkcpConfig {
            max_in_flight: 4,
            ..MkcpConfig::new(0x2222)
        };
        let mut sender = MkcpSession::new(config);
        let mut receiver = MkcpSession::new(config);
        sender.queue_send(b"a").expect("queue a");
        sender.queue_send(b"b").expect("queue b");
        sender.queue_send(b"c").expect("queue c");
        assert_eq!(sender.unacknowledged(), 3);
        let packets = sender.flush(0).expect("flush");
        assert_eq!(packets.len(), 3);

        // Drop sequence 0; deliver 1 and 2 out of order.
        let out1 = receiver.receive_packet(&packets[1], 1).expect("recv b");
        assert!(out1.delivered.is_empty());
        let out2 = receiver.receive_packet(&packets[2], 1).expect("recv c");
        assert!(out2.delivered.is_empty());
        let ack = receiver.poll_ack().expect("ack").expect("packet");
        let ack_outcome = sender.receive_packet(&ack, 2).expect("ack processed");
        assert_eq!(ack_outcome.acknowledged, 2);
        // No new packet before the RTO expires.
        assert!(sender.flush(100).expect("flush").is_empty());

        // After RTO only the lost segment is retransmitted.
        let retransmit = sender.flush(201).expect("retransmit");
        assert_eq!(retransmit.len(), 1);
        let delivered = receiver
            .receive_packet(&retransmit[0], 202)
            .expect("recv a");
        assert_eq!(delivered.delivered, b"abc");
        let final_ack = receiver.poll_ack().expect("ack").expect("packet");
        let final_outcome = sender.receive_packet(&final_ack, 203).expect("ack");
        assert_eq!(final_outcome.acknowledged, 1);
        assert_eq!(sender.unacknowledged(), 0);
        assert!(receiver.poll_ack().expect("ack").is_none());

        // Duplicate data is re-acknowledged without being delivered twice.
        let duplicate = receiver.receive_packet(&packets[0], 204).expect("dup");
        assert!(duplicate.delivered.is_empty());
        assert!(receiver.poll_ack().expect("ack").is_some());
    }

    #[test]
    fn windows_limits_and_termination_are_enforced() {
        let mut config = MkcpConfig::new(0x3333);
        config.max_window = 2;
        config.max_in_flight = 1;
        let mut session = MkcpSession::new(config);
        session.queue_send(b"aa").expect("first");
        session.queue_send(b"bb").expect("second");
        assert_eq!(session.queue_send(b"cc"), Err(MkcpError::WindowFull(2)));
        assert_eq!(session.flush(0).expect("flush").len(), 1);
        assert!(session.flush(1).expect("flush capped").is_empty());

        let terminate = session.terminate().expect("terminate");
        assert!(session.is_terminated());
        assert_eq!(session.queue_send(b"dd"), Err(MkcpError::Closed));
        let mut peer = MkcpSession::new(config);
        let outcome = peer.receive_packet(&terminate, 2).expect("terminate recv");
        assert!(outcome.terminated);
        assert!(peer.is_terminated());
        let wrong_conv = encode_packet(&[Segment::Ping(CmdOnlySegment {
            conv: 0x4444,
            cmd: CmdOnlyKind::Ping,
            option: 0,
            sending_next: 0,
            receiving_next: 0,
            peer_rto: 200,
        })])
        .expect("packet");
        assert!(matches!(
            peer.receive_packet(&wrong_conv, 3),
            Err(MkcpError::ConversationMismatch { .. })
        ));
        let oversized_window = encode_packet(&[Segment::Ack(AckSegment {
            conv: 0x3333,
            option: 0,
            receiving_window: 99,
            receiving_next: 0,
            timestamp: 0,
            numbers: Vec::new(),
        })])
        .expect("packet");
        assert_eq!(
            peer.receive_packet(&oversized_window, 4),
            Err(MkcpError::WindowTooLarge(99))
        );
    }
}
