//! Framed IPC protocol between the macOS Network Extension provider and the host/daemon.
//!
//! Invariants: frames start with a one-byte version and message kind, a big-endian sequence
//! number and payload length; payloads are bounded to 4096 bytes (one IP packet); a decoder
//! never reads past the provided slice and rejects unknown versions/kinds.

use serde::{Deserialize, Serialize};

/// Current IPC protocol version.
pub const IPC_VERSION: u8 = 1;
/// Maximum payload bytes (one IPv4/IPv6 packet up to 4096 bytes).
pub const MAX_PAYLOAD: usize = 4096;
/// Header length in bytes: version + kind + sequence (u32 BE) + length (u16 BE).
pub const HEADER_LEN: usize = 8;

/// Extension IPC message kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MessageKind {
    /// Host asks the extension to start a tunnel with a profile reference.
    Start = 1,
    /// Host asks the extension to stop and tear down.
    Stop = 2,
    /// Host requests status; extension replies with status frame.
    Status = 3,
    /// Packet bytes in either direction.
    Packet = 4,
    /// Start acknowledgement; its payload carries the resolved outbound server IP.
    Ack = 5,
    /// Error text (redacted, bounded).
    Error = 6,
}

impl MessageKind {
    fn from_byte(byte: u8) -> Result<Self, IpcError> {
        match byte {
            1 => Ok(Self::Start),
            2 => Ok(Self::Stop),
            3 => Ok(Self::Status),
            4 => Ok(Self::Packet),
            5 => Ok(Self::Ack),
            6 => Ok(Self::Error),
            other => Err(IpcError::UnknownKind(other)),
        }
    }
}

/// Why a frame could not be encoded or decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IpcError {
    /// The frame is shorter than the fixed header.
    #[error("frame is shorter than the {HEADER_LEN}-byte header")]
    TruncatedHeader,
    /// The frame advertised an unsupported protocol version.
    #[error("unsupported IPC version {0}")]
    UnsupportedVersion(u8),
    /// The frame advertised an unknown message kind byte.
    #[error("unknown IPC message kind {0}")]
    UnknownKind(u8),
    /// The frame payload exceeds the protocol maximum.
    #[error("IPC payload of {0} bytes exceeds maximum {MAX_PAYLOAD}")]
    PayloadTooLarge(usize),
    /// The frame ended before its declared payload length.
    #[error("frame payload is truncated: expected {expected} bytes, got {actual}")]
    TruncatedPayload {
        /// Expected total frame length.
        expected: usize,
        /// Actual available frame length.
        actual: usize,
    },
}

/// One decoded IPC frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    /// Protocol version.
    pub version: u8,
    /// Message kind.
    pub kind: MessageKind,
    /// Monotonic sequence number.
    pub sequence: u32,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

/// Encode one frame into a newly allocated byte vector.
///
/// # Errors
///
/// Returns [`IpcError::PayloadTooLarge`] when the payload exceeds [`MAX_PAYLOAD`].
pub fn encode_frame(kind: MessageKind, sequence: u32, payload: &[u8]) -> Result<Vec<u8>, IpcError> {
    if payload.len() > MAX_PAYLOAD {
        return Err(IpcError::PayloadTooLarge(payload.len()));
    }
    let mut output = Vec::with_capacity(HEADER_LEN + payload.len());
    output.push(IPC_VERSION);
    output.push(kind as u8);
    output.extend_from_slice(&sequence.to_be_bytes());
    output.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    output.extend_from_slice(payload);
    Ok(output)
}

/// Decode and validate an 8-byte frame header, returning kind, sequence and payload length.
///
/// # Errors
///
/// Returns an [`IpcError`] for a short header, unsupported version, unknown kind or
/// payload length above [`MAX_PAYLOAD`].
pub fn decode_header(header: &[u8]) -> Result<(MessageKind, u32, usize), IpcError> {
    if header.len() < HEADER_LEN {
        return Err(IpcError::TruncatedHeader);
    }
    let version = header[0];
    if version != IPC_VERSION {
        return Err(IpcError::UnsupportedVersion(version));
    }
    let kind = MessageKind::from_byte(header[1])?;
    let sequence = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
    let length = usize::from(u16::from_be_bytes([header[6], header[7]]));
    if length > MAX_PAYLOAD {
        return Err(IpcError::PayloadTooLarge(length));
    }
    Ok((kind, sequence, length))
}

/// Decode exactly one frame from the front of `bytes`, returning it and bytes consumed.
///
/// # Errors
///
/// Returns an [`IpcError`] for short buffers, unsupported versions, unknown kinds, oversized
/// payloads or truncated payload frames.
pub fn decode_frame(bytes: &[u8]) -> Result<(Frame, usize), IpcError> {
    if bytes.len() < HEADER_LEN {
        return Err(IpcError::TruncatedHeader);
    }
    let version = bytes[0];
    if version != IPC_VERSION {
        return Err(IpcError::UnsupportedVersion(version));
    }
    let kind = MessageKind::from_byte(bytes[1])?;
    let sequence = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
    let length = usize::from(u16::from_be_bytes([bytes[6], bytes[7]]));
    if length > MAX_PAYLOAD {
        return Err(IpcError::PayloadTooLarge(length));
    }
    let total = HEADER_LEN + length;
    if bytes.len() < total {
        return Err(IpcError::TruncatedPayload {
            expected: total,
            actual: bytes.len(),
        });
    }
    Ok((
        Frame {
            version,
            kind,
            sequence,
            payload: bytes[HEADER_LEN..total].to_vec(),
        },
        total,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_with_bounded_lengths() {
        let encoded = encode_frame(MessageKind::Packet, 42, b"packet-bytes").expect("encode");
        let (frame, consumed) = decode_frame(&encoded).expect("decode");
        assert_eq!(consumed, encoded.len());
        assert_eq!(frame.version, IPC_VERSION);
        assert_eq!(frame.kind, MessageKind::Packet);
        assert_eq!(frame.sequence, 42);
        assert_eq!(frame.payload, b"packet-bytes");

        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/desktop/ne-ipc.json"))
                .expect("fixture");
        assert_eq!(fixture["version"], IPC_VERSION);
        assert_eq!(fixture["header_len"], HEADER_LEN);
        assert_eq!(fixture["max_payload"], MAX_PAYLOAD);
        let hex = fixture["packet_frame_hex"].as_str().expect("hex");
        let expected: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("hex byte"))
            .collect();
        assert_eq!(encoded, expected);
    }

    #[cfg(unix)]
    #[test]
    fn a_mock_provider_session_exchanges_start_packets_ack_and_stop_over_a_unix_socket() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;

        let path =
            std::env::temp_dir().join(format!("ordonnanz-ne-ipc-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind");
        let server_path = path.clone();
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let read_frame = |stream: &mut std::os::unix::net::UnixStream| {
                let mut head = [0_u8; HEADER_LEN];
                stream.read_exact(&mut head).expect("header");
                let length = usize::from(u16::from_be_bytes([head[6], head[7]]));
                let mut bytes = head.to_vec();
                bytes.resize(HEADER_LEN + length, 0);
                stream
                    .read_exact(&mut bytes[HEADER_LEN..])
                    .expect("payload");
                decode_frame(&bytes).expect("decode").0
            };
            let start = read_frame(&mut stream);
            assert_eq!(start.kind, MessageKind::Start);
            assert_eq!(start.payload, b"work");
            let ack = encode_frame(MessageKind::Ack, 1, &[]).expect("ack");
            stream.write_all(&ack).expect("write ack");
            let packet = read_frame(&mut stream);
            assert_eq!(packet.kind, MessageKind::Packet);
            assert_eq!(packet.payload.len(), 64);
            let reply = encode_frame(MessageKind::Packet, 3, &packet.payload).expect("reply");
            stream.write_all(&reply).expect("write reply");
            let stop = read_frame(&mut stream);
            assert_eq!(stop.kind, MessageKind::Stop);
            let _ = server_path;
        });
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut client = std::os::unix::net::UnixStream::connect(&path).expect("connect");
        client
            .write_all(&encode_frame(MessageKind::Start, 1, b"work").expect("start"))
            .expect("write start");
        let mut ack_head = [0_u8; HEADER_LEN];
        client.read_exact(&mut ack_head).expect("ack header");
        let ack_len = usize::from(u16::from_be_bytes([ack_head[6], ack_head[7]]));
        let mut ack = ack_head.to_vec();
        ack.resize(HEADER_LEN + ack_len, 0);
        client.read_exact(&mut ack[HEADER_LEN..]).expect("ack body");
        assert_eq!(
            decode_frame(&ack).expect("decode ack").0.kind,
            MessageKind::Ack
        );
        let packet_bytes = encode_frame(MessageKind::Packet, 2, &[0x45; 64]).expect("packet");
        client.write_all(&packet_bytes).expect("write packet");
        let mut reply_head = [0_u8; HEADER_LEN];
        client.read_exact(&mut reply_head).expect("reply header");
        let reply_len = usize::from(u16::from_be_bytes([reply_head[6], reply_head[7]]));
        let mut reply = reply_head.to_vec();
        reply.resize(HEADER_LEN + reply_len, 0);
        client
            .read_exact(&mut reply[HEADER_LEN..])
            .expect("reply body");
        let decoded = decode_frame(&reply).expect("decode reply").0;
        assert_eq!(decoded.kind, MessageKind::Packet);
        assert_eq!(decoded.payload.len(), 64);
        client
            .write_all(&encode_frame(MessageKind::Stop, 4, &[]).expect("stop"))
            .expect("write stop");
        drop(client);
        thread.join().expect("thread");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn malformed_frames_are_rejected_without_panicking() {
        assert_eq!(decode_frame(&[1, 4]), Err(IpcError::TruncatedHeader));
        assert_eq!(
            decode_frame(&[9, 4, 0, 0, 0, 1, 0, 0]),
            Err(IpcError::UnsupportedVersion(9))
        );
        assert_eq!(
            decode_frame(&[1, 99, 0, 0, 0, 1, 0, 0]),
            Err(IpcError::UnknownKind(99))
        );
        assert_eq!(
            decode_frame(&[1, 4, 0, 0, 0, 1, 0x10, 0x01]),
            Err(IpcError::PayloadTooLarge(4097))
        );
        assert_eq!(
            decode_frame(&[1, 4, 0, 0, 0, 1, 0, 4, 1, 2]),
            Err(IpcError::TruncatedPayload {
                expected: 12,
                actual: 10
            })
        );
        assert!(matches!(
            encode_frame(MessageKind::Packet, 1, &vec![0u8; MAX_PAYLOAD + 1]),
            Err(IpcError::PayloadTooLarge(_))
        ));
    }
}
