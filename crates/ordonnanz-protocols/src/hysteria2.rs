//! Hysteria 2 protocol codec (`P-13`): QUIC varints, HTTP/3 authentication headers,
//! TCP request/response framing, UDP datagram framing with fragmentation and
//! defragmentation, and Salamander BLAKE2b-256 packet obfuscation.
//!
//! Invariants: all multi-byte integers are big-endian, QUIC varints are limited to
//! 62 bits, address/message/padding lengths obey the reference DoS bounds, UDP
//! datagrams require a non-empty address and payload, and Salamander reserves the
//! first 8 bytes of every packet as its random salt with a BLAKE2b-256 keystream.

use blake2::Blake2b256;
use blake2::digest::Digest;
use subtle::ConstantTimeEq;

/// TCP request frame type (`0x401`).
pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
/// Largest accepted TCP address length in bytes.
pub const MAX_ADDRESS_LENGTH: usize = 2048;
/// Largest accepted TCP response message length in bytes.
pub const MAX_MESSAGE_LENGTH: usize = 2048;
/// Largest accepted padding length in bytes.
pub const MAX_PADDING_LENGTH: usize = 4096;
/// Default QUIC datagram frame payload budget for Hysteria fragmentation.
pub const MAX_DATAGRAM_FRAME_SIZE: usize = 1200;
/// Reference UDP send/receive buffer size.
pub const MAX_UDP_SIZE: usize = 4096;
/// Maximum reassembled UDP payload (IPv4 UDP payload ceiling).
pub const MAX_UDP_PAYLOAD: usize = 65_507;
/// Maximum QUIC varint value (62 bits).
pub const MAX_VARINT: u64 = (1 << 62) - 1;

/// Authentication HTTP/3 host value.
pub const URL_HOST: &str = "hysteria";
/// Authentication HTTP/3 path value.
pub const URL_PATH: &str = "/auth";
/// Client authentication header name.
pub const HEADER_AUTH: &str = "Hysteria-Auth";
/// Server UDP capability header name.
pub const HEADER_UDP: &str = "Hysteria-UDP";
/// Bandwidth negotiation header name (`Hysteria-CC-RX`).
pub const HEADER_CC_RX: &str = "Hysteria-CC-RX";
/// Obfuscation padding header name.
pub const HEADER_PADDING: &str = "Hysteria-Padding";
/// Successful authentication HTTP/3 status (`233 HyOK`).
pub const STATUS_AUTH_OK: u16 = 233;
/// TCP response status byte for success.
pub const STATUS_OK: u8 = 0;
/// TCP response status byte for failure.
pub const STATUS_ERROR: u8 = 1;

/// Salamander salt length in bytes.
pub const SALAMANDER_SALT_LEN: usize = 8;
/// Salamander BLAKE2b-256 key length.
pub const SALAMANDER_KEY_LEN: usize = 32;
/// Minimum Salamander pre-shared key length.
pub const SALAMANDER_MIN_PSK_LEN: usize = 4;
/// Alphabet used for generated HTTP/3 and TCP padding strings.
pub const PADDING_ALPHABET: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Why a Hysteria 2 frame or operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Hysteria2Error {
    /// Input ended before the declared field or frame completed.
    #[error("truncated Hysteria 2 data")]
    Truncated,
    /// A QUIC varint exceeds the 62-bit limit.
    #[error("QUIC varint value {0} exceeds 62 bits")]
    VarIntTooLarge(u64),
    /// The TCP request frame type was not `0x401`.
    #[error("invalid TCP request frame type {0:#x}")]
    InvalidFrameType(u64),
    /// Address length is zero or above the configured bound.
    #[error("invalid Hysteria 2 address length {0}")]
    InvalidAddressLength(usize),
    /// Message length exceeds the response bound.
    #[error("invalid Hysteria 2 message length {0}")]
    InvalidMessageLength(usize),
    /// Padding length exceeds the protocol bound.
    #[error("invalid Hysteria 2 padding length {0}")]
    InvalidPaddingLength(usize),
    /// A string field was not valid UTF-8.
    #[error("invalid UTF-8 in Hysteria 2 field")]
    InvalidUtf8,
    /// A TCP response status byte was not 0 or 1.
    #[error("invalid Hysteria 2 TCP status {0}")]
    InvalidStatus(u8),
    /// UDP fragment metadata is inconsistent (`count == 0` or `id >= count`).
    #[error("invalid UDP fragment {id} of {count}")]
    InvalidFragment {
        /// Fragment index.
        id: u8,
        /// Fragment count.
        count: u8,
    },
    /// A UDP datagram has no payload bytes.
    #[error("Hysteria 2 UDP datagram payload is empty")]
    EmptyDatagram,
    /// A datagram cannot fit its header in the requested size budget.
    #[error("datagram size budget {max_size} does not fit header of {header_size} bytes")]
    FragmentBudget {
        /// Requested maximum datagram frame size.
        max_size: usize,
        /// Fixed header size of this datagram.
        header_size: usize,
    },
    /// Fragmentation would need more than 255 fragments.
    #[error("UDP payload requires {0} fragments; the protocol limit is 255")]
    TooManyFragments(usize),
    /// Required HTTP/3 header is missing.
    #[error("missing header {0}")]
    MissingHeader(&'static str),
    /// HTTP/3 header value is malformed.
    #[error("invalid header value for {0}")]
    InvalidHeader(&'static str),
    /// Padding range is empty, inverted or exceeds the wire limit.
    #[error("invalid padding range [{min}, {max})")]
    InvalidPaddingRange {
        /// Inclusive minimum length.
        min: usize,
        /// Exclusive maximum length.
        max: usize,
    },
    /// Salamander pre-shared key is shorter than 4 bytes.
    #[error("Salamander PSK is {actual} bytes; the minimum is {minimum}")]
    PskTooShort {
        /// Supplied key length.
        actual: usize,
        /// Minimum accepted length.
        minimum: usize,
    },
    /// A Salamander packet is too short to contain salt and payload.
    #[error("obfuscated Salamander packet of {0} bytes has no payload")]
    ObfuscatedPacketTooShort(usize),
    /// Randomness source failed.
    #[error("failed to obtain random bytes")]
    NoRandom,
}

/// Length of the minimal QUIC varint encoding for `value`.
///
/// # Errors
///
/// Returns [`Hysteria2Error::VarIntTooLarge`] above [`MAX_VARINT`].
pub fn varint_len(value: u64) -> Result<usize, Hysteria2Error> {
    if value > MAX_VARINT {
        return Err(Hysteria2Error::VarIntTooLarge(value));
    }
    Ok(encoded_varint_len(value))
}

fn encoded_varint_len(value: u64) -> usize {
    if value <= 63 {
        1
    } else if value <= 16_383 {
        2
    } else if value <= 1_073_741_823 {
        4
    } else {
        8
    }
}

/// Append the minimal QUIC varint encoding of `value`, returning bytes written.
///
/// # Errors
///
/// Returns [`Hysteria2Error::VarIntTooLarge`] above [`MAX_VARINT`].
pub fn encode_varint(value: u64, output: &mut Vec<u8>) -> Result<usize, Hysteria2Error> {
    if value > MAX_VARINT {
        return Err(Hysteria2Error::VarIntTooLarge(value));
    }
    if value <= 63 {
        output.push(value as u8);
        Ok(1)
    } else if value <= 16_383 {
        output.push(((value >> 8) as u8) | 0x40);
        output.push(value as u8);
        Ok(2)
    } else if value <= 1_073_741_823 {
        output.push(((value >> 24) as u8) | 0x80);
        output.push((value >> 16) as u8);
        output.push((value >> 8) as u8);
        output.push(value as u8);
        Ok(4)
    } else {
        output.push(((value >> 56) as u8) | 0xc0);
        for shift in [48, 40, 32, 24, 16, 8, 0] {
            output.push((value >> shift) as u8);
        }
        Ok(8)
    }
}

/// Decode one QUIC varint from the start of `bytes`, returning `(value, length)`.
///
/// # Errors
///
/// Returns [`Hysteria2Error::Truncated`] when fewer bytes than the prefix width are
/// available, or [`Hysteria2Error::VarIntTooLarge`] for an out-of-range value.
pub fn decode_varint(bytes: &[u8]) -> Result<(u64, usize), Hysteria2Error> {
    let first = *bytes.first().ok_or(Hysteria2Error::Truncated)?;
    let length = 1_usize << (first >> 6);
    if bytes.len() < length {
        return Err(Hysteria2Error::Truncated);
    }
    let value = match length {
        1 => u64::from(first & 0x3f),
        2 => (u64::from(first & 0x3f) << 8) | u64::from(bytes[1]),
        4 => {
            (u64::from(first & 0x3f) << 24)
                | (u64::from(bytes[1]) << 16)
                | (u64::from(bytes[2]) << 8)
                | u64::from(bytes[3])
        }
        _ => {
            let mut value = u64::from(first & 0x3f);
            for byte in &bytes[1..8] {
                value = (value << 8) | u64::from(*byte);
            }
            value
        }
    };
    if value > MAX_VARINT {
        return Err(Hysteria2Error::VarIntTooLarge(value));
    }
    Ok((value, length))
}

/// Parse one `u64` from a QUIC varint at the cursor, advancing it.
fn take_varint(bytes: &[u8], cursor: &mut usize) -> Result<u64, Hysteria2Error> {
    let (value, consumed) = decode_varint(bytes.get(*cursor..).ok_or(Hysteria2Error::Truncated)?)?;
    *cursor = cursor
        .checked_add(consumed)
        .ok_or(Hysteria2Error::Truncated)?;
    Ok(value)
}

fn validate_padding_len(length: usize) -> Result<(), Hysteria2Error> {
    if length > MAX_PADDING_LENGTH {
        return Err(Hysteria2Error::InvalidPaddingLength(length));
    }
    Ok(())
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Client authentication HTTP/3 request model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    /// `Hysteria-Auth` credential string.
    pub auth: String,
    /// `Hysteria-CC-RX` client receive rate; `0` means unknown.
    pub rx: u64,
}

impl AuthRequest {
    /// Encode the request headers in wire order (`Auth`, `CC-RX`, `Padding`).
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error::InvalidPaddingLength`] when padding exceeds 4096 bytes.
    pub fn encode_headers(&self, padding: &str) -> Result<Vec<(String, String)>, Hysteria2Error> {
        validate_padding_len(padding.len())?;
        Ok(vec![
            (HEADER_AUTH.to_string(), self.auth.clone()),
            (HEADER_CC_RX.to_string(), self.rx.to_string()),
            (HEADER_PADDING.to_string(), padding.to_string()),
        ])
    }

    /// Parse authentication headers case-insensitively, ignoring padding content.
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error::MissingHeader`] when `Hysteria-Auth` or
    /// `Hysteria-CC-RX` is absent, or [`Hysteria2Error::InvalidHeader`] when the rate is
    /// not a decimal `u64`.
    pub fn decode_headers(headers: &[(String, String)]) -> Result<Self, Hysteria2Error> {
        let auth = header_value(headers, HEADER_AUTH)
            .ok_or(Hysteria2Error::MissingHeader(HEADER_AUTH))?
            .to_string();
        let rx_text = header_value(headers, HEADER_CC_RX)
            .ok_or(Hysteria2Error::MissingHeader(HEADER_CC_RX))?;
        let rx = rx_text
            .parse::<u64>()
            .map_err(|_| Hysteria2Error::InvalidHeader(HEADER_CC_RX))?;
        Ok(Self { auth, rx })
    }

    /// Constant-time credential comparison used by a server before authenticating.
    pub fn authenticate(&self, expected: &str) -> bool {
        let provided = self.auth.as_bytes();
        let expected = expected.as_bytes();
        provided.len() == expected.len() && bool::from(provided.ct_eq(expected))
    }
}

/// Server receive-rate answer in the authentication response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxRate {
    /// Server has no bandwidth limit (`0`).
    Unlimited,
    /// Server asks the client to run congestion control (`auto`).
    Auto,
    /// Server receive rate in bytes per second.
    Bytes(u64),
}

impl RxRate {
    fn encode(self) -> String {
        match self {
            Self::Unlimited => "0".to_string(),
            Self::Auto => "auto".to_string(),
            Self::Bytes(value) => value.to_string(),
        }
    }

    fn parse(text: &str) -> Result<Self, Hysteria2Error> {
        if text.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        let value = text
            .parse::<u64>()
            .map_err(|_| Hysteria2Error::InvalidHeader(HEADER_CC_RX))?;
        Ok(if value == 0 {
            Self::Unlimited
        } else {
            Self::Bytes(value)
        })
    }
}

/// Server authentication HTTP/3 response model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthResponse {
    /// Whether UDP relay is enabled (`Hysteria-UDP`).
    pub udp_enabled: bool,
    /// Receive-rate answer (`Hysteria-CC-RX`).
    pub rx: RxRate,
}

impl AuthResponse {
    /// Whether the HTTP/3 status code means authentication succeeded (`233 HyOK`).
    pub const fn is_auth_success_status(status: u16) -> bool {
        status == STATUS_AUTH_OK
    }

    /// Encode the response headers in wire order (`UDP`, `CC-RX`, `Padding`).
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error::InvalidPaddingLength`] when padding exceeds 4096 bytes.
    pub fn encode_headers(&self, padding: &str) -> Result<Vec<(String, String)>, Hysteria2Error> {
        validate_padding_len(padding.len())?;
        Ok(vec![
            (HEADER_UDP.to_string(), self.udp_enabled.to_string()),
            (HEADER_CC_RX.to_string(), self.rx.encode()),
            (HEADER_PADDING.to_string(), padding.to_string()),
        ])
    }

    /// Parse response headers case-insensitively using Go `ParseBool`-compatible values.
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error::MissingHeader`] when `Hysteria-UDP` or
    /// `Hysteria-CC-RX` is absent, or [`Hysteria2Error::InvalidHeader`] for malformed
    /// boolean/rate values.
    pub fn decode_headers(headers: &[(String, String)]) -> Result<Self, Hysteria2Error> {
        let udp_text =
            header_value(headers, HEADER_UDP).ok_or(Hysteria2Error::MissingHeader(HEADER_UDP))?;
        let udp_enabled = match udp_text {
            "1" | "t" | "T" | "TRUE" | "true" | "True" => true,
            "0" | "f" | "F" | "FALSE" | "false" | "False" => false,
            _ => return Err(Hysteria2Error::InvalidHeader(HEADER_UDP)),
        };
        let rx_text = header_value(headers, HEADER_CC_RX)
            .ok_or(Hysteria2Error::MissingHeader(HEADER_CC_RX))?;
        Ok(Self {
            udp_enabled,
            rx: RxRate::parse(rx_text)?,
        })
    }
}

/// Inclusive-minimum, exclusive-maximum padding length range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingRange {
    /// Minimum generated length in bytes.
    pub min: usize,
    /// Exclusive maximum generated length in bytes.
    pub max: usize,
}

/// HTTP authentication request padding range `[256, 2048)`.
pub const AUTH_REQUEST_PADDING: PaddingRange = PaddingRange {
    min: 256,
    max: 2048,
};
/// HTTP authentication response padding range `[256, 2048)`.
pub const AUTH_RESPONSE_PADDING: PaddingRange = PaddingRange {
    min: 256,
    max: 2048,
};
/// TCP request padding range `[64, 512)`.
pub const TCP_REQUEST_PADDING: PaddingRange = PaddingRange { min: 64, max: 512 };
/// TCP response padding range `[128, 1024)`.
pub const TCP_RESPONSE_PADDING: PaddingRange = PaddingRange {
    min: 128,
    max: 1024,
};

impl PaddingRange {
    /// Generate an ASCII alphanumeric padding string using caller-supplied entropy.
    ///
    /// The first entropy draw picks the length inside `[min, max)` and each subsequent
    /// draw picks one alphabet byte.
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error::InvalidPaddingRange`] when `max <= min` or `max` exceeds
    /// [`MAX_PADDING_LENGTH`] plus one.
    pub fn generate(&self, mut entropy: impl FnMut() -> u32) -> Result<String, Hysteria2Error> {
        if self.max <= self.min || self.max > MAX_PADDING_LENGTH + 1 {
            return Err(Hysteria2Error::InvalidPaddingRange {
                min: self.min,
                max: self.max,
            });
        }
        let span = self.max - self.min;
        let draw = usize::try_from(entropy()).unwrap_or(0);
        let length = self.min + draw % span;
        let alphabet = PADDING_ALPHABET.as_bytes();
        let mut output = String::with_capacity(length);
        for _ in 0..length {
            let draw = usize::try_from(entropy()).unwrap_or(0);
            let index = draw % alphabet.len();
            if let Some(byte) = alphabet.get(index) {
                output.push(char::from(*byte));
            }
        }
        Ok(output)
    }
}

/// TCP proxy request sent at the start of a bidirectional stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpRequest {
    /// Destination `host:port` string.
    pub address: String,
    /// Random padding bytes after the address.
    pub padding: Vec<u8>,
}

impl TcpRequest {
    /// Encode the full request (`0x401` frame type, address, padding).
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error`] when the address exceeds 2048 bytes or padding exceeds
    /// 4096 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, Hysteria2Error> {
        let address = self.address.as_bytes();
        if address.len() > MAX_ADDRESS_LENGTH {
            return Err(Hysteria2Error::InvalidAddressLength(address.len()));
        }
        validate_padding_len(self.padding.len())?;
        let mut output = Vec::new();
        encode_varint(FRAME_TYPE_TCP_REQUEST, &mut output)?;
        encode_varint(address.len() as u64, &mut output)?;
        output.extend_from_slice(address);
        encode_varint(self.padding.len() as u64, &mut output)?;
        output.extend_from_slice(&self.padding);
        Ok(output)
    }

    /// Decode a TCP request, returning it and the header bytes consumed.
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error`] for a wrong frame type, zero/oversized address,
    /// oversized padding, non-UTF-8 address or truncation.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), Hysteria2Error> {
        let mut cursor = 0_usize;
        let frame_type = take_varint(bytes, &mut cursor)?;
        if frame_type != FRAME_TYPE_TCP_REQUEST {
            return Err(Hysteria2Error::InvalidFrameType(frame_type));
        }
        let address_len = take_varint(bytes, &mut cursor)?;
        let address_len = usize::try_from(address_len)
            .map_err(|_| Hysteria2Error::InvalidAddressLength(usize::MAX))?;
        if address_len == 0 || address_len > MAX_ADDRESS_LENGTH {
            return Err(Hysteria2Error::InvalidAddressLength(address_len));
        }
        let address_end = cursor
            .checked_add(address_len)
            .ok_or(Hysteria2Error::Truncated)?;
        let address_bytes = bytes
            .get(cursor..address_end)
            .ok_or(Hysteria2Error::Truncated)?;
        let address =
            std::str::from_utf8(address_bytes).map_err(|_| Hysteria2Error::InvalidUtf8)?;
        cursor = address_end;
        let padding_len = take_varint(bytes, &mut cursor)?;
        let padding_len = usize::try_from(padding_len)
            .map_err(|_| Hysteria2Error::InvalidPaddingLength(usize::MAX))?;
        validate_padding_len(padding_len)?;
        let end = cursor
            .checked_add(padding_len)
            .ok_or(Hysteria2Error::Truncated)?;
        let padding = bytes.get(cursor..end).ok_or(Hysteria2Error::Truncated)?;
        Ok((
            Self {
                address: address.to_string(),
                padding: padding.to_vec(),
            },
            end,
        ))
    }
}

/// TCP proxy response sent by the server before forwarding stream data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpResponse {
    /// Whether the TCP connection was established.
    pub ok: bool,
    /// Optional status message.
    pub message: String,
    /// Random padding bytes after the message.
    pub padding: Vec<u8>,
}

impl TcpResponse {
    /// Encode the response status, message and padding.
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error`] when the message exceeds 2048 bytes or padding exceeds
    /// 4096 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, Hysteria2Error> {
        let message = self.message.as_bytes();
        if message.len() > MAX_MESSAGE_LENGTH {
            return Err(Hysteria2Error::InvalidMessageLength(message.len()));
        }
        validate_padding_len(self.padding.len())?;
        let mut output = Vec::new();
        output.push(if self.ok { STATUS_OK } else { STATUS_ERROR });
        encode_varint(message.len() as u64, &mut output)?;
        output.extend_from_slice(message);
        encode_varint(self.padding.len() as u64, &mut output)?;
        output.extend_from_slice(&self.padding);
        Ok(output)
    }

    /// Decode a TCP response, returning it and the header bytes consumed.
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error`] for an unknown status byte, oversized message/padding,
    /// non-UTF-8 message or truncation.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), Hysteria2Error> {
        let status = *bytes.first().ok_or(Hysteria2Error::Truncated)?;
        let ok = match status {
            STATUS_OK => true,
            STATUS_ERROR => false,
            other => return Err(Hysteria2Error::InvalidStatus(other)),
        };
        let mut cursor = 1_usize;
        let message_len = take_varint(bytes, &mut cursor)?;
        let message_len = usize::try_from(message_len)
            .map_err(|_| Hysteria2Error::InvalidMessageLength(usize::MAX))?;
        if message_len > MAX_MESSAGE_LENGTH {
            return Err(Hysteria2Error::InvalidMessageLength(message_len));
        }
        let message_end = cursor
            .checked_add(message_len)
            .ok_or(Hysteria2Error::Truncated)?;
        let message_bytes = bytes
            .get(cursor..message_end)
            .ok_or(Hysteria2Error::Truncated)?;
        let message =
            std::str::from_utf8(message_bytes).map_err(|_| Hysteria2Error::InvalidUtf8)?;
        cursor = message_end;
        let padding_len = take_varint(bytes, &mut cursor)?;
        let padding_len = usize::try_from(padding_len)
            .map_err(|_| Hysteria2Error::InvalidPaddingLength(usize::MAX))?;
        validate_padding_len(padding_len)?;
        let end = cursor
            .checked_add(padding_len)
            .ok_or(Hysteria2Error::Truncated)?;
        let padding = bytes.get(cursor..end).ok_or(Hysteria2Error::Truncated)?;
        Ok((
            Self {
                ok,
                message: message.to_string(),
                padding: padding.to_vec(),
            },
            end,
        ))
    }
}

/// One Hysteria 2 UDP datagram frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpMessage {
    /// UDP session identifier.
    pub session_id: u32,
    /// Packet identifier shared by all fragments.
    pub packet_id: u16,
    /// Fragment index starting at zero.
    pub fragment_id: u8,
    /// Total fragment count (1 for unfragmented packets).
    pub fragment_count: u8,
    /// Destination/source `host:port`.
    pub address: String,
    /// Datagram payload (a fragment slice when fragmented).
    pub data: Vec<u8>,
}

impl UdpMessage {
    /// Size of the fixed header plus encoded address length and address bytes.
    pub fn header_size(&self) -> usize {
        8 + encoded_varint_len(self.address.len() as u64) + self.address.len()
    }

    /// Total encoded frame size.
    pub fn size(&self) -> usize {
        self.header_size().saturating_add(self.data.len())
    }

    /// Encode the datagram frame.
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error`] for an empty/oversized address, empty payload or invalid
    /// fragment metadata.
    pub fn encode(&self) -> Result<Vec<u8>, Hysteria2Error> {
        let address = self.address.as_bytes();
        if address.is_empty() || address.len() > MAX_MESSAGE_LENGTH {
            return Err(Hysteria2Error::InvalidAddressLength(address.len()));
        }
        if self.data.is_empty() {
            return Err(Hysteria2Error::EmptyDatagram);
        }
        if self.fragment_count == 0
            || (self.fragment_count > 1 && self.fragment_id >= self.fragment_count)
        {
            return Err(Hysteria2Error::InvalidFragment {
                id: self.fragment_id,
                count: self.fragment_count,
            });
        }
        let mut output = Vec::with_capacity(self.size());
        output.extend_from_slice(&self.session_id.to_be_bytes());
        output.extend_from_slice(&self.packet_id.to_be_bytes());
        output.push(self.fragment_id);
        output.push(self.fragment_count);
        encode_varint(address.len() as u64, &mut output)?;
        output.extend_from_slice(address);
        output.extend_from_slice(&self.data);
        Ok(output)
    }

    /// Decode a UDP datagram frame.
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error`] for truncation, invalid address/message length,
    /// invalid UTF-8 address, empty payload or invalid fragment metadata.
    pub fn decode(bytes: &[u8]) -> Result<Self, Hysteria2Error> {
        if bytes.len() < 8 {
            return Err(Hysteria2Error::Truncated);
        }
        let session_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let packet_id = u16::from_be_bytes([bytes[4], bytes[5]]);
        let fragment_id = bytes[6];
        let fragment_count = bytes[7];
        if fragment_count == 0 || (fragment_count > 1 && fragment_id >= fragment_count) {
            return Err(Hysteria2Error::InvalidFragment {
                id: fragment_id,
                count: fragment_count,
            });
        }
        let (address_len, varint_bytes) = decode_varint(&bytes[8..])?;
        let address_len = usize::try_from(address_len)
            .map_err(|_| Hysteria2Error::InvalidAddressLength(usize::MAX))?;
        if address_len == 0 || address_len > MAX_MESSAGE_LENGTH {
            return Err(Hysteria2Error::InvalidAddressLength(address_len));
        }
        let address_start = 8_usize
            .checked_add(varint_bytes)
            .ok_or(Hysteria2Error::Truncated)?;
        let data_start = address_start
            .checked_add(address_len)
            .ok_or(Hysteria2Error::Truncated)?;
        let address_bytes = bytes
            .get(address_start..data_start)
            .ok_or(Hysteria2Error::Truncated)?;
        let address =
            std::str::from_utf8(address_bytes).map_err(|_| Hysteria2Error::InvalidUtf8)?;
        if bytes.len() == data_start {
            return Err(Hysteria2Error::EmptyDatagram);
        }
        Ok(Self {
            session_id,
            packet_id,
            fragment_id,
            fragment_count,
            address: address.to_string(),
            data: bytes[data_start..].to_vec(),
        })
    }
}

/// Split a UDP datagram into fragments no larger than `max_size` bytes.
///
/// Datagrams already within `max_size` are returned unchanged as a single element.
///
/// # Errors
///
/// Returns [`Hysteria2Error::FragmentBudget`] when the fixed header cannot fit
/// `max_size`, or [`Hysteria2Error::TooManyFragments`] when more than 255 fragments are
/// required.
pub fn fragment_udp_message(
    message: &UdpMessage,
    max_size: usize,
) -> Result<Vec<UdpMessage>, Hysteria2Error> {
    if message.size() <= max_size {
        return Ok(vec![message.clone()]);
    }
    let header_size = message.header_size();
    if max_size <= header_size {
        return Err(Hysteria2Error::FragmentBudget {
            max_size,
            header_size,
        });
    }
    let max_payload = max_size - header_size;
    let fragment_count = message.data.len().div_ceil(max_payload);
    let fragment_count = u8::try_from(fragment_count)
        .map_err(|_| Hysteria2Error::TooManyFragments(fragment_count))?;
    let mut fragments = Vec::with_capacity(usize::from(fragment_count));
    for (index, chunk) in message.data.chunks(max_payload).enumerate() {
        let fragment_id =
            u8::try_from(index).map_err(|_| Hysteria2Error::TooManyFragments(index))?;
        fragments.push(UdpMessage {
            session_id: message.session_id,
            packet_id: message.packet_id,
            fragment_id,
            fragment_count,
            address: message.address.clone(),
            data: chunk.to_vec(),
        });
    }
    Ok(fragments)
}

/// Single-packet UDP defragmenter matching the reference behavior.
///
/// Incoming fragments are grouped by packet id, count, session id and address; a new
/// packet identity discards any incomplete previous packet. Invalid fragment ids are
/// ignored without disturbing the current packet state.
#[derive(Debug, Default)]
pub struct Defragger {
    packet_id: u16,
    fragment_count: u8,
    session_id: u32,
    address: String,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
    total_size: usize,
}

impl Defragger {
    /// Create an empty defragmenter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one UDP message, returning the reassembled datagram when all fragments arrived.
    pub fn feed(&mut self, message: UdpMessage) -> Option<UdpMessage> {
        if message.fragment_count <= 1 {
            return Some(message);
        }
        if message.fragment_id >= message.fragment_count {
            return None;
        }
        let same_packet = !self.fragments.is_empty()
            && message.packet_id == self.packet_id
            && message.fragment_count == self.fragment_count
            && message.session_id == self.session_id
            && message.address == self.address;
        if !same_packet {
            self.packet_id = message.packet_id;
            self.fragment_count = message.fragment_count;
            self.session_id = message.session_id;
            self.address = message.address.clone();
            self.fragments = vec![None; usize::from(message.fragment_count)];
            self.received = 0;
            self.total_size = 0;
        }
        let index = usize::from(message.fragment_id);
        if self.fragments.get(index).is_none_or(Option::is_some) {
            return None;
        }
        let total_size = self.total_size.saturating_add(message.data.len());
        if total_size > MAX_UDP_PAYLOAD {
            self.fragments.clear();
            self.received = 0;
            self.total_size = 0;
            return None;
        }
        self.total_size = total_size;
        self.received += 1;
        if let Some(slot) = self.fragments.get_mut(index) {
            *slot = Some(message.data);
        }
        if self.received != usize::from(self.fragment_count) {
            return None;
        }
        let mut data = Vec::with_capacity(self.total_size);
        for fragment in self.fragments.iter().flatten() {
            data.extend_from_slice(fragment);
        }
        Some(UdpMessage {
            session_id: self.session_id,
            packet_id: self.packet_id,
            fragment_id: 0,
            fragment_count: 1,
            address: self.address.clone(),
            data,
        })
    }
}

/// Salamander packet obfuscator using `BLAKE2b-256(psk || salt)`.
pub struct Salamander {
    psk: Vec<u8>,
}

impl std::fmt::Debug for Salamander {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Salamander")
            .field("psk_len", &self.psk.len())
            .finish()
    }
}

impl Salamander {
    /// Create an obfuscator from a pre-shared key of at least 4 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error::PskTooShort`] for keys shorter than 4 bytes.
    pub fn new(psk: impl AsRef<[u8]>) -> Result<Self, Hysteria2Error> {
        let psk = psk.as_ref();
        if psk.len() < SALAMANDER_MIN_PSK_LEN {
            return Err(Hysteria2Error::PskTooShort {
                actual: psk.len(),
                minimum: SALAMANDER_MIN_PSK_LEN,
            });
        }
        Ok(Self { psk: psk.to_vec() })
    }

    /// Derive the 32-byte keystream for an 8-byte salt.
    pub fn key_for_salt(&self, salt: &[u8; SALAMANDER_SALT_LEN]) -> [u8; SALAMANDER_KEY_LEN] {
        let mut hasher = Blake2b256::new();
        hasher.update(&self.psk);
        hasher.update(salt);
        let digest = hasher.finalize();
        let mut key = [0_u8; SALAMANDER_KEY_LEN];
        key.copy_from_slice(&digest);
        key
    }

    /// Obfuscate `payload` with an explicit salt, returning `salt | ciphertext`.
    pub fn obfuscate_with_salt(&self, salt: [u8; SALAMANDER_SALT_LEN], payload: &[u8]) -> Vec<u8> {
        let key = self.key_for_salt(&salt);
        let mut output = Vec::with_capacity(SALAMANDER_SALT_LEN + payload.len());
        output.extend_from_slice(&salt);
        for (index, byte) in payload.iter().enumerate() {
            output.push(byte ^ key[index % SALAMANDER_KEY_LEN]);
        }
        output
    }

    /// Obfuscate `payload` with an OS-random salt, returning `salt | ciphertext`.
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error::NoRandom`] when the randomness source fails.
    pub fn obfuscate(&self, payload: &[u8]) -> Result<Vec<u8>, Hysteria2Error> {
        let mut salt = [0_u8; SALAMANDER_SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| Hysteria2Error::NoRandom)?;
        Ok(self.obfuscate_with_salt(salt, payload))
    }

    /// Remove the 8-byte salt and XOR-decrypt the payload.
    ///
    /// # Errors
    ///
    /// Returns [`Hysteria2Error::ObfuscatedPacketTooShort`] when the packet has no
    /// payload after the salt.
    pub fn deobfuscate(&self, packet: &[u8]) -> Result<Vec<u8>, Hysteria2Error> {
        if packet.len() <= SALAMANDER_SALT_LEN {
            return Err(Hysteria2Error::ObfuscatedPacketTooShort(packet.len()));
        }
        let mut salt = [0_u8; SALAMANDER_SALT_LEN];
        salt.copy_from_slice(&packet[..SALAMANDER_SALT_LEN]);
        let key = self.key_for_salt(&salt);
        let payload = &packet[SALAMANDER_SALT_LEN..];
        let mut output = Vec::with_capacity(payload.len());
        for (index, byte) in payload.iter().enumerate() {
            output.push(byte ^ key[index % SALAMANDER_KEY_LEN]);
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/hysteria2/protocol.json");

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

    fn headers_from(value: &serde_json::Value) -> Vec<(String, String)> {
        value
            .as_array()
            .expect("headers array")
            .iter()
            .map(|pair| {
                let pair = pair.as_array().expect("header pair");
                (
                    pair[0].as_str().expect("header name").to_string(),
                    pair[1].as_str().expect("header value").to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn varints_match_fixture_and_reject_malformed_inputs() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        for entry in fixture["varints"].as_array().expect("varints") {
            let value = match &entry["value"] {
                serde_json::Value::String(text) => text.parse::<u64>().expect("u64"),
                other => other.as_u64().expect("number"),
            };
            let expected_hex = entry["hex"].as_str().expect("hex");
            let expected_len =
                usize::try_from(entry["length"].as_u64().expect("len")).expect("usize");
            assert_eq!(varint_len(value).expect("len"), expected_len);
            let mut encoded = Vec::new();
            assert_eq!(
                encode_varint(value, &mut encoded).expect("encode"),
                expected_len
            );
            assert_eq!(hex(&encoded), expected_hex);
            assert_eq!(
                decode_varint(&encoded).expect("decode"),
                (value, expected_len)
            );
            if expected_len > 1 {
                assert_eq!(
                    decode_varint(&encoded[..expected_len - 1]),
                    Err(Hysteria2Error::Truncated)
                );
            }
        }
        assert_eq!(decode_varint(&[]), Err(Hysteria2Error::Truncated));
        // Non-minimal (8-byte) encoding of 64 is accepted.
        assert_eq!(
            decode_varint(&[0xC0, 0, 0, 0, 0, 0, 0, 0x40]).expect("non-minimal"),
            (64, 8)
        );
        let over = MAX_VARINT + 1;
        assert_eq!(
            encode_varint(over, &mut Vec::new()),
            Err(Hysteria2Error::VarIntTooLarge(over))
        );
        let mut output = vec![0xFF];
        assert_eq!(
            encode_varint(over, &mut output),
            Err(Hysteria2Error::VarIntTooLarge(over))
        );
        assert_eq!(output, vec![0xFF], "failed encode appends nothing");
        assert_eq!(varint_len(over), Err(Hysteria2Error::VarIntTooLarge(over)));
    }

    #[test]
    fn tcp_requests_and_responses_match_fixture_and_leave_trailing_data() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let tcp = &fixture["tcp"];
        let plain = hex_decode(tcp["request_plain_hex"].as_str().expect("plain"));
        let (request, consumed) = TcpRequest::decode(&plain).expect("plain request");
        assert_eq!(consumed, plain.len());
        assert_eq!(request.address, "google.com:443");
        assert!(request.padding.is_empty());
        assert_eq!(request.encode().expect("encode plain"), plain);

        let padded = hex_decode(tcp["request_padded_hex"].as_str().expect("padded"));
        let (request, consumed) = TcpRequest::decode(&padded).expect("padded request");
        assert_eq!(consumed, padded.len());
        assert_eq!(request.address, "holy.cc:443");
        assert_eq!(request.padding, b"gg");
        assert_eq!(request.encode().expect("encode padded"), padded);

        let mut with_stream_data = plain.clone();
        with_stream_data.extend_from_slice(b"raw payload");
        let (request, consumed) = TcpRequest::decode(&with_stream_data).expect("stream");
        assert_eq!(request.address, "google.com:443");
        assert_eq!(&with_stream_data[consumed..], b"raw payload");

        let ok_bytes = hex_decode(tcp["response_ok_hex"].as_str().expect("ok"));
        let (response, consumed) = TcpResponse::decode(&ok_bytes).expect("ok response");
        assert_eq!(consumed, ok_bytes.len());
        assert!(response.ok);
        assert_eq!(response.message, "hello world");
        assert!(response.padding.is_empty());
        assert_eq!(response.encode().expect("encode ok"), ok_bytes);

        let error_bytes = hex_decode(tcp["response_error_padded_hex"].as_str().expect("error"));
        let (response, consumed) = TcpResponse::decode(&error_bytes).expect("error response");
        assert_eq!(consumed, error_bytes.len());
        assert!(!response.ok);
        assert_eq!(response.message, "stop!!");
        assert_eq!(response.padding, b"xxxxx");
        assert_eq!(response.encode().expect("encode error"), error_bytes);

        let empty_message = hex_decode(
            tcp["response_error_empty_padded_hex"]
                .as_str()
                .expect("empty message"),
        );
        let (response, _) = TcpResponse::decode(&empty_message).expect("empty response");
        assert!(!response.ok);
        assert!(response.message.is_empty());
        assert_eq!(response.padding, b"xxxxx");
        assert_eq!(response.encode().expect("encode empty"), empty_message);

        let mut with_data = error_bytes.clone();
        with_data.extend_from_slice(b"stream");
        let (_, consumed) = TcpResponse::decode(&with_data).expect("response with data");
        assert_eq!(&with_data[consumed..], b"stream");
    }

    #[test]
    fn tcp_framing_rejects_malformed_and_oversized_inputs() {
        let mut wrong_frame = Vec::new();
        encode_varint(0x400, &mut wrong_frame).expect("varint");
        wrong_frame.extend_from_slice(&[1, b'a', 0]);
        assert_eq!(
            TcpRequest::decode(&wrong_frame),
            Err(Hysteria2Error::InvalidFrameType(0x400))
        );

        let mut zero_addr = Vec::new();
        encode_varint(FRAME_TYPE_TCP_REQUEST, &mut zero_addr).expect("varint");
        zero_addr.push(0);
        assert_eq!(
            TcpRequest::decode(&zero_addr),
            Err(Hysteria2Error::InvalidAddressLength(0))
        );

        let mut oversized_addr = Vec::new();
        encode_varint(FRAME_TYPE_TCP_REQUEST, &mut oversized_addr).expect("varint");
        encode_varint((MAX_ADDRESS_LENGTH + 1) as u64, &mut oversized_addr).expect("varint");
        assert_eq!(
            TcpRequest::decode(&oversized_addr),
            Err(Hysteria2Error::InvalidAddressLength(MAX_ADDRESS_LENGTH + 1))
        );

        let mut oversized_padding = Vec::new();
        encode_varint(FRAME_TYPE_TCP_REQUEST, &mut oversized_padding).expect("varint");
        encode_varint(1, &mut oversized_padding).expect("varint");
        oversized_padding.push(b'a');
        encode_varint((MAX_PADDING_LENGTH + 1) as u64, &mut oversized_padding).expect("varint");
        assert_eq!(
            TcpRequest::decode(&oversized_padding),
            Err(Hysteria2Error::InvalidPaddingLength(MAX_PADDING_LENGTH + 1))
        );

        let mut truncated = Vec::new();
        encode_varint(FRAME_TYPE_TCP_REQUEST, &mut truncated).expect("varint");
        encode_varint(3, &mut truncated).expect("varint");
        truncated.extend_from_slice(b"ho");
        assert_eq!(
            TcpRequest::decode(&truncated),
            Err(Hysteria2Error::Truncated)
        );

        let mut bad_utf8 = Vec::new();
        encode_varint(FRAME_TYPE_TCP_REQUEST, &mut bad_utf8).expect("varint");
        encode_varint(2, &mut bad_utf8).expect("varint");
        bad_utf8.extend_from_slice(&[0xFF, 0xFE, 0]);
        assert_eq!(
            TcpRequest::decode(&bad_utf8),
            Err(Hysteria2Error::InvalidUtf8)
        );

        assert_eq!(
            TcpResponse::decode(&[2, 0, 0]),
            Err(Hysteria2Error::InvalidStatus(2))
        );
        let mut oversized_message = vec![0];
        encode_varint((MAX_MESSAGE_LENGTH + 1) as u64, &mut oversized_message).expect("varint");
        assert_eq!(
            TcpResponse::decode(&oversized_message),
            Err(Hysteria2Error::InvalidMessageLength(MAX_MESSAGE_LENGTH + 1))
        );
        assert_eq!(
            TcpResponse::decode(&[0, 5, b'a']),
            Err(Hysteria2Error::Truncated)
        );
        assert_eq!(TcpResponse::decode(&[]), Err(Hysteria2Error::Truncated));

        let oversized_request = TcpRequest {
            address: "a".repeat(MAX_ADDRESS_LENGTH + 1),
            padding: Vec::new(),
        };
        assert_eq!(
            oversized_request.encode(),
            Err(Hysteria2Error::InvalidAddressLength(MAX_ADDRESS_LENGTH + 1))
        );
        let oversized_pad_request = TcpRequest {
            address: "example.com:443".to_string(),
            padding: vec![0; MAX_PADDING_LENGTH + 1],
        };
        assert_eq!(
            oversized_pad_request.encode(),
            Err(Hysteria2Error::InvalidPaddingLength(MAX_PADDING_LENGTH + 1))
        );
        let oversized_response = TcpResponse {
            ok: true,
            message: "a".repeat(MAX_MESSAGE_LENGTH + 1),
            padding: Vec::new(),
        };
        assert_eq!(
            oversized_response.encode(),
            Err(Hysteria2Error::InvalidMessageLength(MAX_MESSAGE_LENGTH + 1))
        );
    }

    #[test]
    fn udp_messages_match_fixture_and_validate_bounds() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let plain_bytes = hex_decode(fixture["udp"]["plain_hex"].as_str().expect("plain udp"));
        let plain = UdpMessage::decode(&plain_bytes).expect("plain udp decode");
        assert_eq!(plain.session_id, 1);
        assert_eq!(plain.packet_id, 1);
        assert_eq!(plain.fragment_id, 0);
        assert_eq!(plain.fragment_count, 1);
        assert_eq!(plain.address, "example.com:80");
        assert_eq!(plain.data, b"GET /nothing HTTP/1.1\r\n");
        assert_eq!(plain.header_size(), 8 + 1 + 14);
        assert_eq!(plain.size(), plain_bytes.len());
        assert_eq!(plain.encode().expect("encode plain"), plain_bytes);

        let multibyte_bytes = hex_decode(
            fixture["udp"]["multibyte_addr_hex"]
                .as_str()
                .expect("multibyte udp"),
        );
        let multibyte = UdpMessage::decode(&multibyte_bytes).expect("multibyte decode");
        assert_eq!(multibyte.session_id, 0x0102_0304);
        assert_eq!(multibyte.packet_id, 0x0506);
        assert_eq!(multibyte.fragment_id, 1);
        assert_eq!(multibyte.fragment_count, 2);
        let expected_addr = format!("{}:443", "a".repeat(60));
        assert_eq!(multibyte.address, expected_addr);
        assert_eq!(multibyte.data, b"payload");
        assert_eq!(multibyte.header_size(), 8 + 2 + 64);
        assert_eq!(
            multibyte.encode().expect("encode multibyte"),
            multibyte_bytes
        );

        assert_eq!(UdpMessage::decode(&[]), Err(Hysteria2Error::Truncated));
        assert_eq!(UdpMessage::decode(&[0; 7]), Err(Hysteria2Error::Truncated));
        let zero_addr = [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        assert_eq!(
            UdpMessage::decode(&zero_addr),
            Err(Hysteria2Error::InvalidAddressLength(0))
        );
        let mut oversized_addr = vec![0, 0, 0, 0, 0, 0, 0, 1];
        encode_varint((MAX_MESSAGE_LENGTH + 1) as u64, &mut oversized_addr).expect("varint");
        oversized_addr.extend_from_slice(b"addrdata");
        assert_eq!(
            UdpMessage::decode(&oversized_addr),
            Err(Hysteria2Error::InvalidAddressLength(MAX_MESSAGE_LENGTH + 1))
        );
        let no_data = [0, 0, 0, 1, 0, 1, 0, 1, 1, b'a'];
        assert_eq!(
            UdpMessage::decode(&no_data),
            Err(Hysteria2Error::EmptyDatagram)
        );
        let mut bad_utf8 = vec![0, 0, 0, 1, 0, 1, 0, 1, 1, 0xFF, b'x'];
        bad_utf8.push(b'y');
        assert_eq!(
            UdpMessage::decode(&bad_utf8),
            Err(Hysteria2Error::InvalidUtf8)
        );
        let mut truncated_addr = vec![0, 0, 0, 1, 0, 1, 0, 1, 2, b'a'];
        assert_eq!(
            UdpMessage::decode(&truncated_addr),
            Err(Hysteria2Error::Truncated)
        );
        truncated_addr.push(b'b');
        assert_eq!(
            UdpMessage::decode(&truncated_addr),
            Err(Hysteria2Error::EmptyDatagram)
        );
        let mut bad_fragment = plain_bytes.clone();
        bad_fragment[7] = 0;
        assert_eq!(
            UdpMessage::decode(&bad_fragment),
            Err(Hysteria2Error::InvalidFragment { id: 0, count: 0 })
        );
        bad_fragment[7] = 2;
        bad_fragment[6] = 2;
        assert_eq!(
            UdpMessage::decode(&bad_fragment),
            Err(Hysteria2Error::InvalidFragment { id: 2, count: 2 })
        );

        let mut invalid = plain.clone();
        invalid.address.clear();
        assert_eq!(
            invalid.encode(),
            Err(Hysteria2Error::InvalidAddressLength(0))
        );
        invalid = plain.clone();
        invalid.data.clear();
        assert_eq!(invalid.encode(), Err(Hysteria2Error::EmptyDatagram));
        invalid = plain.clone();
        invalid.fragment_count = 0;
        assert_eq!(
            invalid.encode(),
            Err(Hysteria2Error::InvalidFragment { id: 0, count: 0 })
        );
        invalid = plain.clone();
        invalid.fragment_count = 3;
        invalid.fragment_id = 3;
        assert_eq!(
            invalid.encode(),
            Err(Hysteria2Error::InvalidFragment { id: 3, count: 3 })
        );
        invalid = plain.clone();
        invalid.fragment_count = 1;
        invalid.fragment_id = 9;
        assert!(
            invalid.encode().is_ok(),
            "unfragmented fragment id is irrelevant"
        );
    }

    #[test]
    fn udp_fragmentation_matches_fixture_and_defragments_messages() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let spec = &fixture["fragment"];
        let original = UdpMessage {
            session_id: u32::try_from(spec["session_id"].as_u64().expect("session")).expect("u32"),
            packet_id: u16::try_from(spec["packet_id"].as_u64().expect("packet")).expect("u16"),
            fragment_id: 0,
            fragment_count: 1,
            address: spec["address"].as_str().expect("address").to_string(),
            data: hex_decode(spec["data_hex"].as_str().expect("data")),
        };
        let max_size = usize::try_from(spec["max_size"].as_u64().expect("max")).expect("usize");
        let fragments = fragment_udp_message(&original, max_size).expect("fragment");
        let expected = spec["fragments"].as_array().expect("fragments");
        assert_eq!(fragments.len(), expected.len());
        for (fragment, want) in fragments.iter().zip(expected) {
            assert_eq!(
                u32::from(fragment.fragment_id),
                u32::try_from(want["frag_id"].as_u64().expect("id")).expect("u32")
            );
            assert_eq!(
                u32::from(fragment.fragment_count),
                u32::try_from(want["frag_count"].as_u64().expect("count")).expect("u32")
            );
            assert_eq!(
                hex(&fragment.data),
                want["data_hex"].as_str().expect("data hex")
            );
            assert!(fragment.size() <= max_size);
            let encoded = fragment.encode().expect("encode fragment");
            assert_eq!(encoded.len(), fragment.size());
            let decoded = UdpMessage::decode(&encoded).expect("decode fragment");
            assert_eq!(decoded, *fragment);
        }
        let unchanged =
            fragment_udp_message(&original, MAX_DATAGRAM_FRAME_SIZE).expect("unchanged");
        assert_eq!(unchanged, vec![original.clone()]);
        assert_eq!(
            fragment_udp_message(&original, fragments[0].header_size()),
            Err(Hysteria2Error::FragmentBudget {
                max_size: fragments[0].header_size(),
                header_size: fragments[0].header_size(),
            })
        );
        let tiny_header_budget = fragment_udp_message(&original, 5);
        assert_eq!(
            tiny_header_budget,
            Err(Hysteria2Error::FragmentBudget {
                max_size: 5,
                header_size: original.header_size(),
            })
        );
        let big = UdpMessage {
            session_id: 1,
            packet_id: 1,
            fragment_id: 0,
            fragment_count: 1,
            address: "a:1".to_string(),
            data: vec![0; 256],
        };
        assert_eq!(
            fragment_udp_message(&big, big.header_size() + 1),
            Err(Hysteria2Error::TooManyFragments(256))
        );

        let mut defragger = Defragger::new();
        assert_eq!(defragger.feed(fragments[1].clone()), None);
        let reassembled = defragger.feed(fragments[0].clone()).expect("reassembled");
        assert_eq!(reassembled, original);
        assert_eq!(
            defragger.feed(original.clone()),
            Some(original.clone()),
            "unfragmented messages pass through"
        );

        // Duplicate fragments are ignored while the packet identity is active.
        let mut duplicate_defragger = Defragger::new();
        assert_eq!(duplicate_defragger.feed(fragments[0].clone()), None);
        assert_eq!(duplicate_defragger.feed(fragments[0].clone()), None);
        assert_eq!(
            duplicate_defragger.feed(fragments[1].clone()),
            Some(original.clone())
        );

        // A new packet id discards an incomplete previous packet.
        let part = |packet_id, fragment_id, fragment_count, data: &[u8]| UdpMessage {
            session_id: 1,
            packet_id,
            fragment_id,
            fragment_count,
            address: "test:123".to_string(),
            data: data.to_vec(),
        };
        let mut reset_defragger = Defragger::new();
        assert_eq!(reset_defragger.feed(part(200, 0, 2, b"aa")), None);
        assert_eq!(reset_defragger.feed(part(201, 0, 2, b"bb")), None);
        let assembled = reset_defragger
            .feed(part(201, 1, 2, b"cc"))
            .expect("second packet");
        assert_eq!(assembled.data, b"bbcc");

        // Invalid fragment id is ignored without clearing valid state.
        let mut invalid_defragger = Defragger::new();
        assert_eq!(invalid_defragger.feed(part(300, 1, 2, b"x")), None);
        assert_eq!(invalid_defragger.feed(part(300, 88, 2, b"bad")), None);
        let assembled = invalid_defragger
            .feed(part(300, 0, 2, b"y"))
            .expect("preserved state");
        assert_eq!(assembled.data, b"yx");
    }

    #[test]
    fn auth_headers_and_status_match_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let auth = &fixture["auth"];
        let request_spec = &auth["request"];
        let request_headers = headers_from(&request_spec["headers"]);
        let request = AuthRequest::decode_headers(&request_headers).expect("request headers");
        assert_eq!(request.auth, request_spec["auth"].as_str().expect("auth"));
        assert_eq!(request.rx, request_spec["rx"].as_u64().expect("rx"));
        assert_eq!(
            request
                .encode_headers(request_spec["padding"].as_str().expect("padding"))
                .expect("encode request"),
            request_headers
        );
        assert!(request.authenticate("synthetic-password"));
        assert!(!request.authenticate("synthetic-passwore"));
        assert!(!request.authenticate("short"));
        let lowercase: Vec<(String, String)> = request_headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
            .collect();
        assert_eq!(
            AuthRequest::decode_headers(&lowercase).expect("case insensitive"),
            request
        );
        assert_eq!(
            AuthRequest::decode_headers(&[(HEADER_AUTH.to_string(), "x".to_string())]),
            Err(Hysteria2Error::MissingHeader(HEADER_CC_RX))
        );
        assert_eq!(
            AuthRequest::decode_headers(&[(HEADER_CC_RX.to_string(), "0".to_string())]),
            Err(Hysteria2Error::MissingHeader(HEADER_AUTH))
        );
        assert_eq!(
            AuthRequest::decode_headers(&[
                (HEADER_AUTH.to_string(), "x".to_string()),
                (HEADER_CC_RX.to_string(), "nope".to_string()),
            ]),
            Err(Hysteria2Error::InvalidHeader(HEADER_CC_RX))
        );

        let response_spec = &auth["response"];
        let response_headers = headers_from(&response_spec["headers"]);
        let response = AuthResponse::decode_headers(&response_headers).expect("response headers");
        assert!(response.udp_enabled);
        assert_eq!(
            response.rx,
            RxRate::Bytes(response_spec["rx"].as_u64().expect("rx"))
        );
        assert_eq!(
            response
                .encode_headers(response_spec["padding"].as_str().expect("padding"))
                .expect("encode response"),
            response_headers
        );
        let auto_headers = headers_from(&auth["auto_rx_headers"]);
        let auto = AuthResponse::decode_headers(&auto_headers).expect("auto response");
        assert!(!auto.udp_enabled);
        assert_eq!(auto.rx, RxRate::Auto);
        assert_eq!(
            auto.encode_headers("").expect("encoding auto"),
            auto_headers
        );

        let unlimited = AuthResponse::decode_headers(&[
            (HEADER_UDP.to_string(), "1".to_string()),
            (HEADER_CC_RX.to_string(), "0".to_string()),
        ])
        .expect("unlimited");
        assert!(unlimited.udp_enabled);
        assert_eq!(unlimited.rx, RxRate::Unlimited);
        assert_eq!(
            unlimited.encode_headers("").expect("encode unlimited"),
            vec![
                (HEADER_UDP.to_string(), "true".to_string()),
                (HEADER_CC_RX.to_string(), "0".to_string()),
                (HEADER_PADDING.to_string(), String::new()),
            ]
        );
        assert_eq!(
            AuthResponse::decode_headers(&[
                (HEADER_UDP.to_string(), "maybe".to_string()),
                (HEADER_CC_RX.to_string(), "0".to_string()),
            ]),
            Err(Hysteria2Error::InvalidHeader(HEADER_UDP))
        );
        assert_eq!(
            AuthResponse::decode_headers(&[
                (HEADER_UDP.to_string(), "true".to_string()),
                (HEADER_CC_RX.to_string(), "many".to_string()),
            ]),
            Err(Hysteria2Error::InvalidHeader(HEADER_CC_RX))
        );
        assert_eq!(
            AuthResponse::decode_headers(&[(HEADER_UDP.to_string(), "true".to_string())]),
            Err(Hysteria2Error::MissingHeader(HEADER_CC_RX))
        );
        assert_eq!(
            AuthResponse::decode_headers(&[(HEADER_CC_RX.to_string(), "0".to_string())]),
            Err(Hysteria2Error::MissingHeader(HEADER_UDP))
        );

        let ok_status = u16::try_from(auth["status_ok"].as_u64().expect("status")).expect("u16");
        let fail_status =
            u16::try_from(auth["status_fail"].as_u64().expect("status")).expect("u16");
        assert!(AuthResponse::is_auth_success_status(ok_status));
        assert!(!AuthResponse::is_auth_success_status(fail_status));
        assert!(!AuthResponse::is_auth_success_status(0));
        assert_eq!(URL_HOST, "hysteria");
        assert_eq!(URL_PATH, "/auth");

        let too_long = "a".repeat(MAX_PADDING_LENGTH + 1);
        assert_eq!(
            request.encode_headers(&too_long),
            Err(Hysteria2Error::InvalidPaddingLength(MAX_PADDING_LENGTH + 1))
        );
        assert_eq!(
            response.encode_headers(&too_long),
            Err(Hysteria2Error::InvalidPaddingLength(MAX_PADDING_LENGTH + 1))
        );
    }

    #[test]
    fn padding_ranges_generate_deterministic_strings() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let case = &fixture["padding_case"];
        let min = usize::try_from(case["range"]["min"].as_u64().expect("min")).expect("usize");
        let max = usize::try_from(case["range"]["max"].as_u64().expect("max")).expect("usize");
        let draws: Vec<u32> = case["entropy"]
            .as_array()
            .expect("entropy")
            .iter()
            .map(|value| u32::try_from(value.as_u64().expect("draw")).expect("u32"))
            .collect();
        let mut index = 0_usize;
        let range = PaddingRange { min, max };
        let generated = range
            .generate(|| {
                let value = draws.get(index).copied().unwrap_or(0);
                index += 1;
                value
            })
            .expect("padding");
        assert_eq!(generated, case["expected"].as_str().expect("expected"));

        let minimum = AUTH_REQUEST_PADDING
            .generate(|| 0)
            .expect("minimum padding");
        assert_eq!(minimum.len(), AUTH_REQUEST_PADDING.min);
        assert!(minimum.chars().all(|character| character == 'a'));
        let tcp = TCP_REQUEST_PADDING
            .generate(|| u32::MAX)
            .expect("tcp padding");
        assert!(tcp.len() >= TCP_REQUEST_PADDING.min && tcp.len() < TCP_REQUEST_PADDING.max);
        assert!(
            tcp.bytes()
                .all(|byte| PADDING_ALPHABET.as_bytes().contains(&byte))
        );
        let response = TCP_RESPONSE_PADDING
            .generate(|| 12)
            .expect("response padding");
        assert!(
            response.len() >= TCP_RESPONSE_PADDING.min && response.len() < TCP_RESPONSE_PADDING.max
        );
        assert_eq!(
            PaddingRange { min: 4, max: 4 }.generate(|| 0),
            Err(Hysteria2Error::InvalidPaddingRange { min: 4, max: 4 })
        );
        assert_eq!(
            PaddingRange { min: 5, max: 4 }.generate(|| 0),
            Err(Hysteria2Error::InvalidPaddingRange { min: 5, max: 4 })
        );
        assert_eq!(
            PaddingRange {
                min: 0,
                max: MAX_PADDING_LENGTH + 2
            }
            .generate(|| 0),
            Err(Hysteria2Error::InvalidPaddingRange {
                min: 0,
                max: MAX_PADDING_LENGTH + 2
            })
        );
    }

    #[test]
    fn salamander_matches_fixture_and_round_trips() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let spec = &fixture["salamander"];
        let psk = spec["psk"].as_str().expect("psk");
        let salt_bytes = hex_decode(spec["salt_hex"].as_str().expect("salt"));
        let salt: [u8; SALAMANDER_SALT_LEN] = salt_bytes.try_into().expect("8-byte salt");
        let payload = hex_decode(spec["payload_hex"].as_str().expect("payload"));
        let expected_key = spec["key_hex"].as_str().expect("key");
        let expected_packet = spec["packet_hex"].as_str().expect("packet");
        let salamander = Salamander::new(psk).expect("salamander");
        assert_eq!(hex(&salamander.key_for_salt(&salt)), expected_key);
        let packet = salamander.obfuscate_with_salt(salt, &payload);
        assert_eq!(hex(&packet), expected_packet);
        assert_eq!(
            salamander.deobfuscate(&packet).expect("deobfuscate"),
            payload
        );
        assert_eq!(packet.len(), payload.len() + SALAMANDER_SALT_LEN);

        for length in [1_usize, 31, 32, 33, 257] {
            let plain = vec![0xA5_u8; length];
            let obfuscated = salamander.obfuscate(&plain).expect("random obfuscate");
            assert_eq!(obfuscated.len(), length + SALAMANDER_SALT_LEN);
            assert_eq!(
                salamander.deobfuscate(&obfuscated).expect("roundtrip"),
                plain
            );
        }
        let other_key = Salamander::new(b"different-psk").expect("other");
        assert_ne!(
            salamander.obfuscate_with_salt(salt, &payload),
            other_key.obfuscate_with_salt(salt, &payload)
        );
        assert_eq!(
            salamander.deobfuscate(&packet[..SALAMANDER_SALT_LEN]),
            Err(Hysteria2Error::ObfuscatedPacketTooShort(
                SALAMANDER_SALT_LEN
            ))
        );
        assert_eq!(
            salamander.deobfuscate(&[]),
            Err(Hysteria2Error::ObfuscatedPacketTooShort(0))
        );
        assert_eq!(
            Salamander::new(b"abc").expect_err("short psk"),
            Hysteria2Error::PskTooShort {
                actual: 3,
                minimum: SALAMANDER_MIN_PSK_LEN
            }
        );
        assert_eq!(
            Salamander::new(b"abcd")
                .expect("4-byte psk is valid")
                .obfuscate(&[1])
                .expect("valid")
                .len(),
            9
        );
        let debug = format!("{:?}", salamander);
        assert!(debug.contains("Salamander"));
        assert!(!debug.contains(psk));
    }
}
