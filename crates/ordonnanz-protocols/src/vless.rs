//! VLESS codec: v0 request/response headers, addons, target and UDP framing.
//!
//! Request header layout (wire spec 30): version byte 0, 16-byte UUID, 1-byte addons
//! length, protobuf addons (`Addons { Flow = 1; Seed = 2; }`), 1-byte command, then for TCP
//! and UDP the target in port-then-address order (Mux and Rvs omit the target). The response
//! header echoes the request version followed by addons. UDP without a flow prefixes each
//! datagram with a 2-byte big-endian length.

use ordonnanz_core::Target;

use crate::address::{self, AddressError};

/// Authenticated native VLESS Encryption codec.
pub mod encryption;

/// The VLESS protocol version this codec writes.
pub const VERSION: u8 = 0;

/// Request commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// TCP stream.
    Tcp,
    /// UDP packets framed by a 2-byte length.
    Udp,
    /// Mux.Cool control stream (no target in the header).
    Mux,
    /// Reverse proxy control stream (no target in the header).
    Rvs,
}

impl Command {
    /// The wire byte.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Tcp => 0x01,
            Self::Udp => 0x02,
            Self::Mux => 0x03,
            Self::Rvs => 0x04,
        }
    }

    /// Parse a wire byte.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Tcp),
            0x02 => Some(Self::Udp),
            0x03 => Some(Self::Mux),
            0x04 => Some(Self::Rvs),
            _ => None,
        }
    }

    /// Whether the request header carries a destination target.
    pub const fn carries_target(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }
}

/// The protobuf `Addons` message carried by request and response headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Addons {
    /// Flow name, for example `xtls-rprx-vision`; `None` is the zero-overhead common case.
    pub flow: Option<String>,
    /// Optional seed bytes (used by Vision test seed).
    pub seed: Option<Vec<u8>>,
}

impl Addons {
    /// No addons: encoded as a single zero length byte.
    pub fn none() -> Self {
        Self::default()
    }

    /// A flow addon with no seed.
    pub fn flow(flow: impl Into<String>) -> Self {
        Self {
            flow: Some(flow.into()),
            seed: None,
        }
    }

    fn encode_protobuf(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        if let Some(flow) = &self.flow {
            if !flow.is_empty() {
                bytes.push(0x0a);
                push_varint(&mut bytes, flow.len() as u64);
                bytes.extend_from_slice(flow.as_bytes());
            }
        }
        if let Some(seed) = &self.seed {
            if !seed.is_empty() {
                bytes.push(0x12);
                push_varint(&mut bytes, seed.len() as u64);
                bytes.extend_from_slice(seed);
            }
        }
        bytes
    }

    fn encode_header(&self) -> Result<Vec<u8>, VlessError> {
        let body = self.encode_protobuf();
        if body.len() > u8::MAX as usize {
            return Err(VlessError::AddonsTooLong);
        }
        let mut bytes = Vec::with_capacity(1 + body.len());
        bytes.push(body.len() as u8);
        bytes.extend_from_slice(&body);
        Ok(bytes)
    }

    fn decode_header(bytes: &[u8]) -> Result<(Self, usize), VlessError> {
        let length = usize::from(*bytes.first().ok_or(VlessError::Truncated)?);
        let body = bytes.get(1..1 + length).ok_or(VlessError::Truncated)?;
        Ok((Self::decode_protobuf(body)?, 1 + length))
    }

    fn decode_protobuf(mut bytes: &[u8]) -> Result<Self, VlessError> {
        let mut addons = Self::default();
        while !bytes.is_empty() {
            let (key, rest) = read_varint(bytes)?;
            bytes = rest;
            let field = key >> 3;
            let wire = key & 0x07;
            if wire != 2 {
                return Err(VlessError::MalformedAddons(
                    "only length-delimited fields are valid",
                ));
            }
            let (length, rest) = read_varint(bytes)?;
            bytes = rest;
            let length = usize::try_from(length)
                .map_err(|_| VlessError::MalformedAddons("field length overflows"))?;
            let value = bytes.get(..length).ok_or(VlessError::Truncated)?;
            bytes = &bytes[length..];
            match field {
                1 => {
                    let flow = std::str::from_utf8(value)
                        .map_err(|_| VlessError::MalformedAddons("flow is not UTF-8"))?;
                    addons.flow = Some(flow.to_string());
                }
                2 => addons.seed = Some(value.to_vec()),
                _ => {
                    return Err(VlessError::MalformedAddons("unknown addons field"));
                }
            }
        }
        Ok(addons)
    }
}

/// A decoded VLESS request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Protocol version; only 0 is understood.
    pub version: u8,
    /// User UUID bytes.
    pub user_id: [u8; 16],
    /// Header addons.
    pub addons: Addons,
    /// Requested command.
    pub command: Command,
    /// Destination for TCP and UDP; `None` for Mux and Rvs.
    pub target: Option<Target>,
}

impl Request {
    /// A TCP CONNECT request with no addons and version 0.
    pub fn connect(user_id: [u8; 16], target: Target) -> Self {
        Self {
            version: VERSION,
            user_id,
            addons: Addons::none(),
            command: Command::Tcp,
            target: Some(target),
        }
    }

    /// A UDP ASSOCIATE request with no addons and version 0.
    pub fn udp(user_id: [u8; 16], target: Target) -> Self {
        Self {
            version: VERSION,
            user_id,
            addons: Addons::none(),
            command: Command::Udp,
            target: Some(target),
        }
    }

    /// Encode the request header (the payload follows untouched).
    ///
    /// # Errors
    ///
    /// Returns [`VlessError`] for a non-zero version, oversized addons, a missing target on
    /// TCP/UDP, or an address that cannot be encoded.
    pub fn encode(&self) -> Result<Vec<u8>, VlessError> {
        if self.version != VERSION {
            return Err(VlessError::UnsupportedVersion(self.version));
        }
        let mut bytes = Vec::with_capacity(1 + 16 + 1 + 8 + 2 + 259);
        bytes.push(self.version);
        bytes.extend_from_slice(&self.user_id);
        bytes.extend_from_slice(&self.addons.encode_header()?);
        bytes.push(self.command.to_u8());
        if self.command.carries_target() {
            let target = self.target.as_ref().ok_or(VlessError::MissingTarget)?;
            bytes.extend_from_slice(&address::encode_port_then_address(target)?);
        }
        Ok(bytes)
    }

    /// Decode a request header, returning it with the number of header bytes consumed.
    ///
    /// # Errors
    ///
    /// Returns [`VlessError`] for a malformed or truncated header.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), VlessError> {
        let mut cursor = 0_usize;
        let version = take(bytes, &mut cursor, 1)?[0];
        if version != VERSION {
            return Err(VlessError::UnsupportedVersion(version));
        }
        let user_id: [u8; 16] = take(bytes, &mut cursor, 16)?
            .try_into()
            .map_err(|_| VlessError::Truncated)?;
        let (addons, consumed) = Addons::decode_header(&bytes[cursor..])?;
        cursor += consumed;
        let command = Command::from_u8(take(bytes, &mut cursor, 1)?[0])
            .ok_or_else(|| VlessError::UnknownCommand(bytes[cursor - 1]))?;
        let target = if command.carries_target() {
            let (target, consumed) = address::decode_port_then_address(&bytes[cursor..])?;
            cursor += consumed;
            Some(target)
        } else {
            None
        };
        Ok((
            Self {
                version,
                user_id,
                addons,
                command,
                target,
            },
            cursor,
        ))
    }
}

/// A decoded VLESS response header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Echoed request version.
    pub version: u8,
    /// Response addons.
    pub addons: Addons,
}

impl Response {
    /// Encode the response header.
    ///
    /// # Errors
    ///
    /// Returns [`VlessError`] when addons exceed the one-byte length.
    pub fn encode(&self) -> Result<Vec<u8>, VlessError> {
        if self.version != VERSION {
            return Err(VlessError::UnsupportedVersion(self.version));
        }
        let mut bytes = vec![self.version];
        bytes.extend_from_slice(&self.addons.encode_header()?);
        Ok(bytes)
    }

    /// Decode a response header for a request version, returning it and bytes consumed.
    ///
    /// # Errors
    ///
    /// Returns [`VlessError::VersionMismatch`] when the echo differs, or a decode error.
    pub fn decode(bytes: &[u8], request_version: u8) -> Result<(Self, usize), VlessError> {
        let version = *bytes.first().ok_or(VlessError::Truncated)?;
        if version != request_version {
            return Err(VlessError::VersionMismatch {
                expected: request_version,
                found: version,
            });
        }
        let (addons, consumed) = Addons::decode_header(&bytes[1..])?;
        Ok((Self { version, addons }, 1 + consumed))
    }
}

/// Frame one VLESS UDP datagram: 2-byte big-endian length, then payload.
///
/// # Errors
///
/// Returns [`VlessError::DatagramTooLarge`] when the payload exceeds 65535 bytes.
pub fn encode_udp_datagram(payload: &[u8]) -> Result<Vec<u8>, VlessError> {
    if payload.len() > u16::MAX as usize {
        return Err(VlessError::DatagramTooLarge);
    }
    let mut frame = Vec::with_capacity(2 + payload.len());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Read one VLESS UDP datagram frame, returning its payload and bytes consumed.
///
/// # Errors
///
/// Returns [`VlessError::Truncated`] when the buffer does not hold the declared datagram.
pub fn decode_udp_datagram(bytes: &[u8]) -> Result<(Vec<u8>, usize), VlessError> {
    let length_bytes = bytes.get(0..2).ok_or(VlessError::Truncated)?;
    let length = usize::from(u16::from_be_bytes([length_bytes[0], length_bytes[1]]));
    let payload = bytes.get(2..2 + length).ok_or(VlessError::Truncated)?;
    Ok((payload.to_vec(), 2 + length))
}

/// Why a VLESS header or frame could not be encoded or decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VlessError {
    /// A version byte other than 0.
    #[error("unsupported VLESS version {0}")]
    UnsupportedVersion(u8),
    /// The buffer ended inside the header or frame.
    #[error("truncated VLESS data")]
    Truncated,
    /// The command byte is not 1, 2, 3 or 4.
    #[error("unknown VLESS command {0}")]
    UnknownCommand(u8),
    /// TCP and UDP requests require a destination target.
    #[error("a TCP/UDP request needs a target")]
    MissingTarget,
    /// Addons do not fit the one-byte length or do not parse.
    #[error("malformed VLESS addons: {0}")]
    MalformedAddons(&'static str),
    /// The encoded addons are longer than 255 bytes.
    #[error("VLESS addons exceed 255 bytes")]
    AddonsTooLong,
    /// The response version does not echo the request.
    #[error("response version {found} does not match request version {expected}")]
    VersionMismatch {
        /// Request version.
        expected: u8,
        /// Response version.
        found: u8,
    },
    /// The target address is invalid.
    #[error("address error: {0}")]
    Address(#[from] AddressError),
    /// A UDP payload exceeds the 16-bit length field.
    #[error("UDP payload exceeds 65535 bytes")]
    DatagramTooLarge,
}

fn take<'a>(bytes: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8], VlessError> {
    let end = cursor.checked_add(length).ok_or(VlessError::Truncated)?;
    let slice = bytes.get(*cursor..end).ok_or(VlessError::Truncated)?;
    *cursor = end;
    Ok(slice)
}

fn push_varint(bytes: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            bytes.push(byte);
            break;
        }
        bytes.push(byte | 0x80);
    }
}

fn read_varint(bytes: &[u8]) -> Result<(u64, &[u8]), VlessError> {
    let mut value = 0_u64;
    let mut shift = 0_u32;
    for (index, byte) in bytes.iter().enumerate() {
        if index >= 10 {
            return Err(VlessError::MalformedAddons("varint is too long"));
        }
        value |= u64::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or(VlessError::MalformedAddons("varint overflows"))?;
        if byte & 0x80 == 0 {
            return Ok((value, &bytes[index + 1..]));
        }
        shift += 7;
    }
    Err(VlessError::Truncated)
}
