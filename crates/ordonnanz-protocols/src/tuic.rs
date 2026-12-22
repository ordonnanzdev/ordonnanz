//! TUIC v5 protocol codec (`P-14`): commands, addresses, UDP packet framing and
//! fragmentation/reassembly, plus TLS keying-material token derivation.
//!
//! Every command starts with `VER(1) | TYPE(1)` (`0x05`), followed by type-specific
//! options: Authenticate (`UUID(16) | TOKEN(32)`), Connect (address), Packet (UDP header,
//! address and payload fragment), Dissociate (`ASSOC_ID(2)`) or Heartbeat (empty). All
//! integers are big-endian. Command decoding returns bytes consumed so stream callers keep
//! trailing TCP payload or the next concatenated command untouched.

use std::collections::BTreeMap;

use subtle::ConstantTimeEq;

/// TUIC protocol version.
pub const VERSION: u8 = 0x05;
/// Client UUID length in the Authenticate option.
pub const AUTH_UUID_LEN: usize = 16;
/// Exported token length in the Authenticate option.
pub const AUTH_TOKEN_LEN: usize = 32;
/// Authenticate option length (`UUID | TOKEN`).
pub const AUTH_OPT_LEN: usize = AUTH_UUID_LEN + AUTH_TOKEN_LEN;
/// Fixed Packet option header length (`ASSOC_ID | PKT_ID | FRAG_TOTAL | FRAG_ID | SIZE`).
pub const PACKET_FIXED_LEN: usize = 8;
/// Maximum number of UDP fragments representable by `FRAG_TOTAL`.
pub const MAX_FRAGMENTS: usize = 255;
/// Maximum reassembled UDP payload (IPv4 UDP payload ceiling).
pub const MAX_UDP_PAYLOAD: usize = 65_507;

/// Address type byte for no address (non-first UDP fragments).
pub const ADDRESS_TYPE_NONE: u8 = 0xff;
/// Address type byte for a domain name.
pub const ADDRESS_TYPE_DOMAIN: u8 = 0x00;
/// Address type byte for IPv4.
pub const ADDRESS_TYPE_IPV4: u8 = 0x01;
/// Address type byte for IPv6.
pub const ADDRESS_TYPE_IPV6: u8 = 0x02;

/// TUIC command type byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CommandType {
    /// Authenticate the multiplexed stream (`0x00`).
    Authenticate = 0x00,
    /// Establish a TCP relay stream (`0x01`).
    Connect = 0x01,
    /// Relay a UDP packet fragment (`0x02`).
    Packet = 0x02,
    /// Terminate a UDP association (`0x03`).
    Dissociate = 0x03,
    /// Keep the connection alive (`0x04`).
    Heartbeat = 0x04,
}

impl CommandType {
    /// Parse a command type byte.
    ///
    /// # Errors
    ///
    /// Returns [`TuicError::UnknownCommand`] for bytes above `0x04`.
    pub fn from_u8(byte: u8) -> Result<Self, TuicError> {
        match byte {
            0x00 => Ok(Self::Authenticate),
            0x01 => Ok(Self::Connect),
            0x02 => Ok(Self::Packet),
            0x03 => Ok(Self::Dissociate),
            0x04 => Ok(Self::Heartbeat),
            other => Err(TuicError::UnknownCommand(other)),
        }
    }

    /// The wire command type byte.
    pub const fn to_u8(self) -> u8 {
        self as u8
    }
}

/// Why a TUIC command, address or UDP operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TuicError {
    /// Input ended before the command or field completed.
    #[error("truncated TUIC data")]
    Truncated,
    /// Version byte is not `0x05`.
    #[error("unsupported TUIC version {0}")]
    UnsupportedVersion(u8),
    /// Command type byte is outside `0x00..=0x04`.
    #[error("unknown TUIC command {0:#x}")]
    UnknownCommand(u8),
    /// Domain length is zero or exceeds one byte.
    #[error("invalid TUIC domain length {0}")]
    InvalidDomainLength(usize),
    /// Address type byte is not none/domain/IPv4/IPv6.
    #[error("invalid TUIC address type {0:#x}")]
    InvalidAddressType(u8),
    /// Address host is not valid UTF-8.
    #[error("invalid UTF-8 in TUIC address")]
    InvalidUtf8,
    /// A Connect or first UDP fragment must carry a concrete address.
    #[error("TUIC command requires a concrete address")]
    AddressMissing,
    /// A non-first UDP fragment must use the None address type.
    #[error("TUIC non-first UDP fragment must use the None address type")]
    AddressNotAllowed,
    /// Fragment count/id pair is invalid.
    #[error("invalid TUIC UDP fragment {id} of {total}")]
    InvalidFragment {
        /// Fragment index.
        id: u8,
        /// Fragment total.
        total: u8,
    },
    /// Packet payload exceeds the 16-bit SIZE field or the UDP payload ceiling.
    #[error("TUIC UDP payload of {0} bytes is too large")]
    PacketTooLarge(usize),
    /// Fragment payload budget must be greater than zero.
    #[error("TUIC fragment payload budget must be greater than zero")]
    InvalidFragmentSize,
    /// Fragmentation would require more than 255 fragments.
    #[error("TUIC payload requires {0} fragments; the limit is 255")]
    TooManyFragments(usize),
    /// A fragment disagrees with the total already recorded for its packet id.
    #[error("TUIC fragment total {found} disagrees with expected {expected}")]
    InconsistentFragmentTotal {
        /// Total of the in-progress packet.
        expected: u8,
        /// Total announced by the new fragment.
        found: u8,
    },
    /// Reassembly table reached its concurrent pending-packet cap.
    #[error("TUIC reassembly table is full at {0} pending packets")]
    TooManyPendingPackets(usize),
    /// TLS exporter returned an error.
    #[error("TLS keying-material exporter failed: {0}")]
    Exporter(String),
    /// TLS exporter returned fewer or more bytes than the 32-byte token.
    #[error("TLS exporter returned {0} bytes; TUIC needs 32")]
    ExporterLength(usize),
}

/// TLS keying-material exporter abstraction (RFC 5705) used to derive the TUIC token.
pub trait TlsExporter {
    /// Export `length` bytes for `label` with `context`.
    ///
    /// # Errors
    ///
    /// Returns [`TuicError`] when the underlying TLS stack cannot export material.
    fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>, TuicError>;
}

/// Derive the 32-byte Authenticate token with the UUID as label and password as context.
///
/// # Errors
///
/// Returns [`TuicError::ExporterLength`] when the exporter does not return exactly 32 bytes,
/// or propagates the exporter's error.
pub fn derive_auth_token(
    exporter: &impl TlsExporter,
    uuid_label: &[u8],
    password: &[u8],
) -> Result<[u8; AUTH_TOKEN_LEN], TuicError> {
    let material = exporter.export_keying_material(uuid_label, password, AUTH_TOKEN_LEN)?;
    if material.len() != AUTH_TOKEN_LEN {
        return Err(TuicError::ExporterLength(material.len()));
    }
    let mut token = [0_u8; AUTH_TOKEN_LEN];
    token.copy_from_slice(&material);
    Ok(token)
}

/// Authenticate command option (`UUID | TOKEN`).
#[derive(Clone, PartialEq, Eq)]
pub struct Authenticate {
    /// Client UUID bytes.
    pub uuid: [u8; AUTH_UUID_LEN],
    /// Token exported from the TLS session.
    pub token: [u8; AUTH_TOKEN_LEN],
}

impl Authenticate {
    /// Constant-time token comparison.
    pub fn verify_token(&self, expected: &[u8; AUTH_TOKEN_LEN]) -> bool {
        bool::from(self.token.as_slice().ct_eq(expected.as_slice()))
    }
}

impl std::fmt::Debug for Authenticate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Authenticate")
            .field("uuid", &self.uuid)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// TUIC address (`TYPE | ADDR | PORT`), with `None` omitting host and port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuicAddress {
    /// No address (address type `0xff`), used by non-first UDP fragments.
    None,
    /// Domain name (length-prefixed UTF-8) and port.
    Domain {
        /// Domain name.
        host: String,
        /// Destination/source port.
        port: u16,
    },
    /// IPv4 address and port.
    Ipv4 {
        /// Four IPv4 bytes.
        address: [u8; 4],
        /// Destination/source port.
        port: u16,
    },
    /// IPv6 address and port.
    Ipv6 {
        /// Sixteen IPv6 bytes.
        address: [u8; 16],
        /// Destination/source port.
        port: u16,
    },
}

impl TuicAddress {
    /// Whether this is the `None` address type.
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Append the encoded address.
    ///
    /// # Errors
    ///
    /// Returns [`TuicError::InvalidDomainLength`] for empty or over-255-byte domains.
    pub fn encode(&self, output: &mut Vec<u8>) -> Result<(), TuicError> {
        match self {
            Self::None => output.push(ADDRESS_TYPE_NONE),
            Self::Domain { host, port } => {
                let bytes = host.as_bytes();
                if bytes.is_empty() {
                    return Err(TuicError::InvalidDomainLength(0));
                }
                let length = u8::try_from(bytes.len())
                    .map_err(|_| TuicError::InvalidDomainLength(bytes.len()))?;
                output.push(ADDRESS_TYPE_DOMAIN);
                output.push(length);
                output.extend_from_slice(bytes);
                output.extend_from_slice(&port.to_be_bytes());
            }
            Self::Ipv4 { address, port } => {
                output.push(ADDRESS_TYPE_IPV4);
                output.extend_from_slice(address);
                output.extend_from_slice(&port.to_be_bytes());
            }
            Self::Ipv6 { address, port } => {
                output.push(ADDRESS_TYPE_IPV6);
                output.extend_from_slice(address);
                output.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Decode one address, returning it and bytes consumed.
    ///
    /// # Errors
    ///
    /// Returns [`TuicError`] for unknown address types, invalid domain lengths/UTF-8 or
    /// truncation.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), TuicError> {
        let kind = *bytes.first().ok_or(TuicError::Truncated)?;
        match kind {
            ADDRESS_TYPE_NONE => Ok((Self::None, 1)),
            ADDRESS_TYPE_DOMAIN => {
                let length = usize::from(*bytes.get(1).ok_or(TuicError::Truncated)?);
                if length == 0 {
                    return Err(TuicError::InvalidDomainLength(0));
                }
                let domain_end = 2_usize.checked_add(length).ok_or(TuicError::Truncated)?;
                let host_bytes = bytes.get(2..domain_end).ok_or(TuicError::Truncated)?;
                let host = std::str::from_utf8(host_bytes).map_err(|_| TuicError::InvalidUtf8)?;
                let port_bytes = bytes
                    .get(domain_end..domain_end + 2)
                    .ok_or(TuicError::Truncated)?;
                let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
                Ok((
                    Self::Domain {
                        host: host.to_string(),
                        port,
                    },
                    domain_end + 2,
                ))
            }
            ADDRESS_TYPE_IPV4 => {
                let address_bytes = bytes.get(1..5).ok_or(TuicError::Truncated)?;
                let address: [u8; 4] =
                    address_bytes.try_into().map_err(|_| TuicError::Truncated)?;
                let port_bytes = bytes.get(5..7).ok_or(TuicError::Truncated)?;
                let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
                Ok((Self::Ipv4 { address, port }, 7))
            }
            ADDRESS_TYPE_IPV6 => {
                let address_bytes = bytes.get(1..17).ok_or(TuicError::Truncated)?;
                let address: [u8; 16] =
                    address_bytes.try_into().map_err(|_| TuicError::Truncated)?;
                let port_bytes = bytes.get(17..19).ok_or(TuicError::Truncated)?;
                let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
                Ok((Self::Ipv6 { address, port }, 19))
            }
            other => Err(TuicError::InvalidAddressType(other)),
        }
    }
}

/// One UDP Packet command option and payload fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// UDP association/session id.
    pub assoc_id: u16,
    /// UDP packet id shared by fragments.
    pub packet_id: u16,
    /// Total number of fragments.
    pub fragment_total: u8,
    /// Fragment index starting at zero.
    pub fragment_id: u8,
    /// Target/source address on the first fragment, `None` on later fragments.
    pub address: TuicAddress,
    /// Fragment payload bytes.
    pub payload: Vec<u8>,
}

impl Packet {
    /// Validate fragment metadata, payload size and address rules.
    ///
    /// # Errors
    ///
    /// Returns [`TuicError::InvalidFragment`], [`TuicError::PacketTooLarge`],
    /// [`TuicError::AddressMissing`] or [`TuicError::AddressNotAllowed`].
    pub fn validate(&self) -> Result<(), TuicError> {
        if self.fragment_total == 0 || self.fragment_id >= self.fragment_total {
            return Err(TuicError::InvalidFragment {
                id: self.fragment_id,
                total: self.fragment_total,
            });
        }
        if self.payload.len() > usize::from(u16::MAX) {
            return Err(TuicError::PacketTooLarge(self.payload.len()));
        }
        if self.fragment_id == 0 {
            if self.address.is_none() {
                return Err(TuicError::AddressMissing);
            }
        } else if !self.address.is_none() {
            return Err(TuicError::AddressNotAllowed);
        }
        Ok(())
    }
}

/// One TUIC v5 command.
#[derive(Clone, PartialEq, Eq)]
pub enum Command {
    /// Authenticate the connection.
    Authenticate(Authenticate),
    /// Open a TCP relay stream to an address.
    Connect {
        /// TCP destination address.
        address: TuicAddress,
    },
    /// Relay a UDP packet or fragment.
    Packet(Packet),
    /// Terminate a UDP association.
    Dissociate {
        /// Association id to release.
        assoc_id: u16,
    },
    /// Connection keepalive.
    Heartbeat,
}

impl std::fmt::Debug for Command {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authenticate(auth) => formatter.debug_tuple("Authenticate").field(auth).finish(),
            Self::Connect { address } => formatter
                .debug_struct("Connect")
                .field("address", address)
                .finish(),
            Self::Packet(packet) => formatter.debug_tuple("Packet").field(packet).finish(),
            Self::Dissociate { assoc_id } => formatter
                .debug_struct("Dissociate")
                .field("assoc_id", assoc_id)
                .finish(),
            Self::Heartbeat => formatter.write_str("Heartbeat"),
        }
    }
}

impl Command {
    /// The command's type byte.
    pub const fn command_type(&self) -> CommandType {
        match self {
            Self::Authenticate(_) => CommandType::Authenticate,
            Self::Connect { .. } => CommandType::Connect,
            Self::Packet(_) => CommandType::Packet,
            Self::Dissociate { .. } => CommandType::Dissociate,
            Self::Heartbeat => CommandType::Heartbeat,
        }
    }

    /// Encode this command into a fresh buffer.
    ///
    /// # Errors
    ///
    /// Returns [`TuicError`] for invalid addresses, fragment metadata or payload size.
    pub fn encode(&self) -> Result<Vec<u8>, TuicError> {
        let mut output = Vec::new();
        self.encode_into(&mut output)?;
        Ok(output)
    }

    /// Append the encoded command to `output`.
    ///
    /// # Errors
    ///
    /// Returns [`TuicError`] for invalid addresses, fragment metadata or payload size.
    pub fn encode_into(&self, output: &mut Vec<u8>) -> Result<(), TuicError> {
        let mut encoded = Vec::new();
        match self {
            Self::Authenticate(auth) => {
                encoded.push(VERSION);
                encoded.push(CommandType::Authenticate.to_u8());
                encoded.extend_from_slice(&auth.uuid);
                encoded.extend_from_slice(&auth.token);
            }
            Self::Connect { address } => {
                if address.is_none() {
                    return Err(TuicError::AddressMissing);
                }
                encoded.push(VERSION);
                encoded.push(CommandType::Connect.to_u8());
                address.encode(&mut encoded)?;
            }
            Self::Packet(packet) => {
                packet.validate()?;
                let size = u16::try_from(packet.payload.len())
                    .map_err(|_| TuicError::PacketTooLarge(packet.payload.len()))?;
                encoded.push(VERSION);
                encoded.push(CommandType::Packet.to_u8());
                encoded.extend_from_slice(&packet.assoc_id.to_be_bytes());
                encoded.extend_from_slice(&packet.packet_id.to_be_bytes());
                encoded.push(packet.fragment_total);
                encoded.push(packet.fragment_id);
                encoded.extend_from_slice(&size.to_be_bytes());
                packet.address.encode(&mut encoded)?;
                encoded.extend_from_slice(&packet.payload);
            }
            Self::Dissociate { assoc_id } => {
                encoded.push(VERSION);
                encoded.push(CommandType::Dissociate.to_u8());
                encoded.extend_from_slice(&assoc_id.to_be_bytes());
            }
            Self::Heartbeat => {
                encoded.push(VERSION);
                encoded.push(CommandType::Heartbeat.to_u8());
            }
        }
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Decode one command from the start of `bytes`, returning it and bytes consumed.
    ///
    /// # Errors
    ///
    /// Returns [`TuicError`] for an unsupported version/command, malformed address or
    /// fragment metadata, oversized payload or truncation.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), TuicError> {
        let version = *bytes.first().ok_or(TuicError::Truncated)?;
        if version != VERSION {
            return Err(TuicError::UnsupportedVersion(version));
        }
        let command_type = CommandType::from_u8(*bytes.get(1).ok_or(TuicError::Truncated)?)?;
        match command_type {
            CommandType::Authenticate => {
                let end = 2_usize
                    .checked_add(AUTH_OPT_LEN)
                    .ok_or(TuicError::Truncated)?;
                let option = bytes.get(2..end).ok_or(TuicError::Truncated)?;
                let uuid: [u8; AUTH_UUID_LEN] = option[..AUTH_UUID_LEN]
                    .try_into()
                    .map_err(|_| TuicError::Truncated)?;
                let token: [u8; AUTH_TOKEN_LEN] = option[AUTH_UUID_LEN..]
                    .try_into()
                    .map_err(|_| TuicError::Truncated)?;
                Ok((Self::Authenticate(Authenticate { uuid, token }), end))
            }
            CommandType::Connect => {
                let (address, consumed) = TuicAddress::decode(&bytes[2..])?;
                if address.is_none() {
                    return Err(TuicError::AddressMissing);
                }
                Ok((Self::Connect { address }, 2 + consumed))
            }
            CommandType::Packet => {
                let fixed_end = 2_usize
                    .checked_add(PACKET_FIXED_LEN)
                    .ok_or(TuicError::Truncated)?;
                let fixed = bytes.get(2..fixed_end).ok_or(TuicError::Truncated)?;
                let assoc_id = u16::from_be_bytes([fixed[0], fixed[1]]);
                let packet_id = u16::from_be_bytes([fixed[2], fixed[3]]);
                let fragment_total = fixed[4];
                let fragment_id = fixed[5];
                let size = usize::from(u16::from_be_bytes([fixed[6], fixed[7]]));
                if fragment_total == 0 || fragment_id >= fragment_total {
                    return Err(TuicError::InvalidFragment {
                        id: fragment_id,
                        total: fragment_total,
                    });
                }
                let (address, address_consumed) = TuicAddress::decode(&bytes[fixed_end..])?;
                if fragment_id == 0 {
                    if address.is_none() {
                        return Err(TuicError::AddressMissing);
                    }
                } else if !address.is_none() {
                    return Err(TuicError::AddressNotAllowed);
                }
                let payload_start = fixed_end
                    .checked_add(address_consumed)
                    .ok_or(TuicError::Truncated)?;
                let payload_end = payload_start
                    .checked_add(size)
                    .ok_or(TuicError::Truncated)?;
                let payload = bytes
                    .get(payload_start..payload_end)
                    .ok_or(TuicError::Truncated)?;
                Ok((
                    Self::Packet(Packet {
                        assoc_id,
                        packet_id,
                        fragment_total,
                        fragment_id,
                        address,
                        payload: payload.to_vec(),
                    }),
                    payload_end,
                ))
            }
            CommandType::Dissociate => {
                let assoc = bytes.get(2..4).ok_or(TuicError::Truncated)?;
                Ok((
                    Self::Dissociate {
                        assoc_id: u16::from_be_bytes([assoc[0], assoc[1]]),
                    },
                    4,
                ))
            }
            CommandType::Heartbeat => Ok((Self::Heartbeat, 2)),
        }
    }
}

/// Split one UDP payload into Packet values no larger than `max_payload` bytes each.
///
/// # Errors
///
/// Returns [`TuicError::AddressMissing`] for a None address, [`TuicError::InvalidFragmentSize`]
/// for a zero payload budget, [`TuicError::PacketTooLarge`] above [`MAX_UDP_PAYLOAD`] or
/// [`TuicError::TooManyFragments`] when more than 255 fragments are needed.
pub fn fragment_udp_packet(
    assoc_id: u16,
    packet_id: u16,
    address: &TuicAddress,
    payload: &[u8],
    max_payload: usize,
) -> Result<Vec<Packet>, TuicError> {
    if address.is_none() {
        return Err(TuicError::AddressMissing);
    }
    if max_payload == 0 {
        return Err(TuicError::InvalidFragmentSize);
    }
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(TuicError::PacketTooLarge(payload.len()));
    }
    if payload.len() <= max_payload {
        return Ok(vec![Packet {
            assoc_id,
            packet_id,
            fragment_total: 1,
            fragment_id: 0,
            address: address.clone(),
            payload: payload.to_vec(),
        }]);
    }
    let fragment_count = payload.len().div_ceil(max_payload);
    let fragment_total =
        u8::try_from(fragment_count).map_err(|_| TuicError::TooManyFragments(fragment_count))?;
    let mut fragments = Vec::with_capacity(usize::from(fragment_total));
    for (index, chunk) in payload.chunks(max_payload).enumerate() {
        let fragment_id = u8::try_from(index).map_err(|_| TuicError::TooManyFragments(index))?;
        fragments.push(Packet {
            assoc_id,
            packet_id,
            fragment_total,
            fragment_id,
            address: if index == 0 {
                address.clone()
            } else {
                TuicAddress::None
            },
            payload: chunk.to_vec(),
        });
    }
    Ok(fragments)
}

/// Reassembled UDP datagram returned by [`UdpReassembler::feed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledDatagram {
    /// UDP association/session id.
    pub assoc_id: u16,
    /// UDP packet id shared by the fragments.
    pub packet_id: u16,
    /// Address carried by the first fragment.
    pub address: TuicAddress,
    /// Concatenated fragment payload.
    pub payload: Vec<u8>,
}

#[derive(Debug)]
struct FragmentEntry {
    fragment_total: u8,
    address: Option<TuicAddress>,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
    total_size: usize,
}

/// Bounded concurrent UDP fragment reassembler keyed by `(assoc_id, packet_id)`.
#[derive(Debug)]
pub struct UdpReassembler {
    max_pending: usize,
    pending: BTreeMap<(u16, u16), FragmentEntry>,
}

impl UdpReassembler {
    /// Create a reassembler with at most `max_pending` incomplete packets.
    pub fn new(max_pending: usize) -> Self {
        Self {
            max_pending: max_pending.max(1),
            pending: BTreeMap::new(),
        }
    }

    /// Number of incomplete packets currently buffered.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Feed one Packet fragment.
    ///
    /// Unfragmented packets are returned directly. Duplicate fragments return `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Returns [`TuicError`] for invalid packet metadata, inconsistent fragment totals,
    /// exceeding the pending cap or reassembled payload above [`MAX_UDP_PAYLOAD`].
    pub fn feed(&mut self, packet: Packet) -> Result<Option<ReassembledDatagram>, TuicError> {
        packet.validate()?;
        if packet.fragment_total == 1 {
            return Ok(Some(ReassembledDatagram {
                assoc_id: packet.assoc_id,
                packet_id: packet.packet_id,
                address: packet.address,
                payload: packet.payload,
            }));
        }
        let key = (packet.assoc_id, packet.packet_id);
        if !self.pending.contains_key(&key) && self.pending.len() >= self.max_pending {
            return Err(TuicError::TooManyPendingPackets(self.max_pending));
        }
        let entry = self.pending.entry(key).or_insert_with(|| FragmentEntry {
            fragment_total: packet.fragment_total,
            address: None,
            fragments: vec![None; usize::from(packet.fragment_total)],
            received: 0,
            total_size: 0,
        });
        if entry.fragment_total != packet.fragment_total {
            return Err(TuicError::InconsistentFragmentTotal {
                expected: entry.fragment_total,
                found: packet.fragment_total,
            });
        }
        if packet.fragment_id == 0 {
            entry.address = Some(packet.address);
        }
        let index = usize::from(packet.fragment_id);
        let Some(slot) = entry.fragments.get_mut(index) else {
            return Err(TuicError::InvalidFragment {
                id: packet.fragment_id,
                total: packet.fragment_total,
            });
        };
        if slot.is_some() {
            return Ok(None);
        }
        let new_total = entry.total_size.saturating_add(packet.payload.len());
        if new_total > MAX_UDP_PAYLOAD {
            self.pending.remove(&key);
            return Err(TuicError::PacketTooLarge(new_total));
        }
        entry.total_size = new_total;
        entry.received += 1;
        *slot = Some(packet.payload);
        if entry.received != usize::from(entry.fragment_total) {
            return Ok(None);
        }
        let Some(entry) = self.pending.remove(&key) else {
            return Ok(None);
        };
        let address = entry.address.ok_or(TuicError::AddressMissing)?;
        let mut payload = Vec::with_capacity(entry.total_size);
        for fragment in entry.fragments.into_iter().flatten() {
            payload.extend_from_slice(&fragment);
        }
        Ok(Some(ReassembledDatagram {
            assoc_id: packet.assoc_id,
            packet_id: packet.packet_id,
            address,
            payload,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/tuic/protocol.json");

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

    fn fixture_array<const N: usize>(value: &serde_json::Value) -> [u8; N] {
        let bytes = hex_decode(value.as_str().expect("hex string"));
        bytes.try_into().expect("array length")
    }

    type ExportCall = (Vec<u8>, Vec<u8>, usize);

    struct FakeExporter {
        output: Result<Vec<u8>, TuicError>,
        seen: RefCell<Option<ExportCall>>,
    }

    impl TlsExporter for FakeExporter {
        fn export_keying_material(
            &self,
            label: &[u8],
            context: &[u8],
            length: usize,
        ) -> Result<Vec<u8>, TuicError> {
            *self.seen.borrow_mut() = Some((label.to_vec(), context.to_vec(), length));
            self.output.clone()
        }
    }

    #[test]
    fn commands_match_pinned_fixture_and_round_trip() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let uuid = fixture_array::<AUTH_UUID_LEN>(&fixture["uuid"]);
        let token = fixture_array::<AUTH_TOKEN_LEN>(&fixture["token"]);
        let commands = &fixture["commands"];

        let auth = Command::Authenticate(Authenticate { uuid, token });
        let auth_hex = commands["authenticate_hex"].as_str().expect("auth hex");
        assert_eq!(hex(&auth.encode().expect("encode auth")), auth_hex);
        let (decoded, consumed) = Command::decode(&hex_decode(auth_hex)).expect("decode auth");
        assert_eq!(consumed, hex_decode(auth_hex).len());
        assert_eq!(decoded, auth);
        let Command::Authenticate(authenticate) = &decoded else {
            panic!("expected authenticate");
        };
        assert!(authenticate.verify_token(&token));
        let mut wrong_token = token;
        wrong_token[0] ^= 0xFF;
        assert!(!authenticate.verify_token(&wrong_token));

        let domain = Command::Connect {
            address: TuicAddress::Domain {
                host: "example.com".to_string(),
                port: 443,
            },
        };
        let domain_hex = commands["connect_domain_hex"].as_str().expect("domain hex");
        assert_eq!(hex(&domain.encode().expect("encode domain")), domain_hex);
        assert_eq!(
            Command::decode(&hex_decode(domain_hex)).expect("decode domain"),
            (domain.clone(), hex_decode(domain_hex).len())
        );
        let mut with_stream_payload = hex_decode(domain_hex);
        with_stream_payload.extend_from_slice(b"tcp stream bytes");
        let (decoded, consumed) = Command::decode(&with_stream_payload).expect("stream");
        assert_eq!(decoded, domain);
        assert_eq!(&with_stream_payload[consumed..], b"tcp stream bytes");

        let ipv4 = Command::Connect {
            address: TuicAddress::Ipv4 {
                address: [203, 0, 113, 7],
                port: 53,
            },
        };
        let ipv4_hex = commands["connect_ipv4_hex"].as_str().expect("ipv4 hex");
        assert_eq!(hex(&ipv4.encode().expect("encode ipv4")), ipv4_hex);
        assert_eq!(
            Command::decode(&hex_decode(ipv4_hex)).expect("decode ipv4"),
            (ipv4, hex_decode(ipv4_hex).len())
        );

        let ipv6_address: [u8; 16] = hex_decode("20010db8000000000000000000000001")
            .try_into()
            .expect("ipv6");
        let ipv6 = Command::Connect {
            address: TuicAddress::Ipv6 {
                address: ipv6_address,
                port: 443,
            },
        };
        let ipv6_hex = commands["connect_ipv6_hex"].as_str().expect("ipv6 hex");
        assert_eq!(hex(&ipv6.encode().expect("encode ipv6")), ipv6_hex);
        assert_eq!(
            Command::decode(&hex_decode(ipv6_hex)).expect("decode ipv6"),
            (ipv6, hex_decode(ipv6_hex).len())
        );

        let single = Command::Packet(Packet {
            assoc_id: 1,
            packet_id: 1,
            fragment_total: 1,
            fragment_id: 0,
            address: TuicAddress::Domain {
                host: "example.com".to_string(),
                port: 80,
            },
            payload: b"hello".to_vec(),
        });
        let single_hex = commands["packet_single_hex"].as_str().expect("single hex");
        assert_eq!(hex(&single.encode().expect("encode single")), single_hex);
        assert_eq!(
            Command::decode(&hex_decode(single_hex)).expect("decode single"),
            (single.clone(), hex_decode(single_hex).len())
        );

        let first = Command::Packet(Packet {
            assoc_id: 7,
            packet_id: 0x1234,
            fragment_total: 2,
            fragment_id: 0,
            address: TuicAddress::Domain {
                host: "a.test".to_string(),
                port: 53,
            },
            payload: b"abc".to_vec(),
        });
        let first_hex = commands["packet_fragment_first_hex"]
            .as_str()
            .expect("first hex");
        assert_eq!(hex(&first.encode().expect("encode first")), first_hex);
        assert_eq!(
            Command::decode(&hex_decode(first_hex)).expect("decode first"),
            (first, hex_decode(first_hex).len())
        );
        let second = Command::Packet(Packet {
            assoc_id: 7,
            packet_id: 0x1234,
            fragment_total: 2,
            fragment_id: 1,
            address: TuicAddress::None,
            payload: b"de".to_vec(),
        });
        let second_hex = commands["packet_fragment_second_hex"]
            .as_str()
            .expect("second hex");
        assert_eq!(hex(&second.encode().expect("encode second")), second_hex);
        assert_eq!(
            Command::decode(&hex_decode(second_hex)).expect("decode second"),
            (second, hex_decode(second_hex).len())
        );

        let dissociate = Command::Dissociate { assoc_id: 0x0102 };
        let dissociate_hex = commands["dissociate_hex"].as_str().expect("dissociate hex");
        assert_eq!(
            hex(&dissociate.encode().expect("encode dissociate")),
            dissociate_hex
        );
        assert_eq!(
            Command::decode(&hex_decode(dissociate_hex)).expect("decode dissociate"),
            (dissociate.clone(), 4)
        );
        let heartbeat = Command::Heartbeat;
        let heartbeat_hex = commands["heartbeat_hex"].as_str().expect("heartbeat hex");
        assert_eq!(
            hex(&heartbeat.encode().expect("encode heartbeat")),
            heartbeat_hex
        );
        assert_eq!(
            Command::decode(&hex_decode(heartbeat_hex)).expect("decode heartbeat"),
            (heartbeat.clone(), 2)
        );
        assert_eq!(auth.command_type(), CommandType::Authenticate);
        assert_eq!(domain.command_type(), CommandType::Connect);
        assert_eq!(single.command_type(), CommandType::Packet);
        assert_eq!(dissociate.command_type(), CommandType::Dissociate);
        assert_eq!(heartbeat.command_type(), CommandType::Heartbeat);

        // Concatenated stream commands decode sequentially.
        let mut stream = Vec::new();
        heartbeat.encode_into(&mut stream).expect("heartbeat");
        dissociate.encode_into(&mut stream).expect("dissociate");
        let (first_decoded, first_len) = Command::decode(&stream).expect("first command");
        assert_eq!(first_decoded, heartbeat);
        let (second_decoded, second_len) =
            Command::decode(&stream[first_len..]).expect("second command");
        assert_eq!(second_decoded, dissociate);
        assert_eq!(first_len + second_len, stream.len());
    }

    #[test]
    fn commands_reject_malformed_versions_types_and_fields() {
        assert_eq!(
            Command::decode(&[4, 4]),
            Err(TuicError::UnsupportedVersion(4))
        );
        assert_eq!(Command::decode(&[5, 9]), Err(TuicError::UnknownCommand(9)));
        assert_eq!(Command::decode(&[]), Err(TuicError::Truncated));
        assert_eq!(Command::decode(&[5]), Err(TuicError::Truncated));
        assert_eq!(Command::decode(&[5, 0, 0]), Err(TuicError::Truncated));
        assert_eq!(
            Command::decode(&[5, 1, ADDRESS_TYPE_DOMAIN, 0, 0, 0]),
            Err(TuicError::InvalidDomainLength(0))
        );
        assert_eq!(
            Command::decode(&[5, 1, ADDRESS_TYPE_DOMAIN, 1, 0xFF, 0, 80]),
            Err(TuicError::InvalidUtf8)
        );
        assert_eq!(
            Command::decode(&[5, 1, 0x55]),
            Err(TuicError::InvalidAddressType(0x55))
        );
        assert_eq!(
            Command::decode(&[5, 1, ADDRESS_TYPE_NONE]),
            Err(TuicError::AddressMissing)
        );
        assert_eq!(
            Command::decode(&[5, 1, ADDRESS_TYPE_IPV4, 1, 2, 3]),
            Err(TuicError::Truncated)
        );
        assert_eq!(
            Command::decode(&[5, 1, ADDRESS_TYPE_IPV6, 0, 0]),
            Err(TuicError::Truncated)
        );
        assert_eq!(Command::decode(&[5, 3, 0]), Err(TuicError::Truncated));
        assert_eq!(
            Command::decode(&[5, 2, 0, 1, 0, 2]),
            Err(TuicError::Truncated)
        );

        let fixed_none_address = [5, 2, 0, 1, 0, 2, 1, 0, 0, 0, ADDRESS_TYPE_NONE];
        assert_eq!(
            Command::decode(&fixed_none_address),
            Err(TuicError::AddressMissing)
        );
        let valid_first = Command::Packet(Packet {
            assoc_id: 1,
            packet_id: 2,
            fragment_total: 2,
            fragment_id: 0,
            address: TuicAddress::Domain {
                host: "a.test".to_string(),
                port: 53,
            },
            payload: b"ab".to_vec(),
        })
        .encode()
        .expect("valid first");
        let mut zero_total = valid_first.clone();
        zero_total[6] = 0;
        assert_eq!(
            Command::decode(&zero_total),
            Err(TuicError::InvalidFragment { id: 0, total: 0 })
        );
        let mut bad_id = valid_first.clone();
        bad_id[7] = 2;
        assert_eq!(
            Command::decode(&bad_id),
            Err(TuicError::InvalidFragment { id: 2, total: 2 })
        );
        let mut truncated_payload = valid_first.clone();
        truncated_payload.pop();
        assert_eq!(
            Command::decode(&truncated_payload),
            Err(TuicError::Truncated)
        );
        let second_with_address = Command::Packet(Packet {
            assoc_id: 1,
            packet_id: 2,
            fragment_total: 2,
            fragment_id: 1,
            address: TuicAddress::Domain {
                host: "a.test".to_string(),
                port: 53,
            },
            payload: b"c".to_vec(),
        })
        .encode();
        assert_eq!(second_with_address, Err(TuicError::AddressNotAllowed));
        let first_without_address = Command::Packet(Packet {
            assoc_id: 1,
            packet_id: 2,
            fragment_total: 1,
            fragment_id: 0,
            address: TuicAddress::None,
            payload: b"c".to_vec(),
        })
        .encode();
        assert_eq!(first_without_address, Err(TuicError::AddressMissing));
        let oversized_payload = Command::Packet(Packet {
            assoc_id: 1,
            packet_id: 2,
            fragment_total: 1,
            fragment_id: 0,
            address: TuicAddress::Domain {
                host: "a.test".to_string(),
                port: 53,
            },
            payload: vec![0; usize::from(u16::MAX) + 1],
        })
        .encode();
        assert_eq!(
            oversized_payload,
            Err(TuicError::PacketTooLarge(usize::from(u16::MAX) + 1))
        );
        assert_eq!(
            Command::Connect {
                address: TuicAddress::None
            }
            .encode(),
            Err(TuicError::AddressMissing)
        );
        assert_eq!(
            TuicAddress::Domain {
                host: String::new(),
                port: 80
            }
            .encode(&mut Vec::new()),
            Err(TuicError::InvalidDomainLength(0))
        );
        assert_eq!(
            TuicAddress::Domain {
                host: "a".repeat(256),
                port: 80
            }
            .encode(&mut Vec::new()),
            Err(TuicError::InvalidDomainLength(256))
        );
        assert!(Command::decode(&[5, 1, ADDRESS_TYPE_NONE]).is_err());

        let auth = Command::Authenticate(Authenticate {
            uuid: [0x11; AUTH_UUID_LEN],
            token: [0x22; AUTH_TOKEN_LEN],
        });
        let debug = format!("{auth:?}");
        assert!(debug.contains("redacted"));
        assert!(!debug.contains("34, 34"));
        let auth_debug = format!(
            "{:?}",
            Authenticate {
                uuid: [0x11; AUTH_UUID_LEN],
                token: [0x22; AUTH_TOKEN_LEN]
            }
        );
        assert!(auth_debug.contains("redacted"));
    }

    #[test]
    fn addresses_round_trip_and_reject_bad_inputs() {
        let cases = [
            TuicAddress::None,
            TuicAddress::Domain {
                host: "example.com".to_string(),
                port: 443,
            },
            TuicAddress::Ipv4 {
                address: [203, 0, 113, 7],
                port: 53,
            },
            TuicAddress::Ipv6 {
                address: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                port: 443,
            },
        ];
        for address in cases {
            let mut encoded = Vec::new();
            address.encode(&mut encoded).expect("encode address");
            let (decoded, consumed) = TuicAddress::decode(&encoded).expect("decode address");
            assert_eq!(consumed, encoded.len());
            assert_eq!(decoded, address);
            if address.is_none() {
                assert_eq!(encoded, vec![ADDRESS_TYPE_NONE]);
            }
        }
        assert_eq!(TuicAddress::decode(&[]), Err(TuicError::Truncated));
        assert_eq!(
            TuicAddress::decode(&[ADDRESS_TYPE_DOMAIN, 2, b'a']),
            Err(TuicError::Truncated)
        );
        assert_eq!(
            TuicAddress::decode(&[ADDRESS_TYPE_IPV4, 1, 2, 3, 4, 0]),
            Err(TuicError::Truncated)
        );
        assert_eq!(
            TuicAddress::decode(&[ADDRESS_TYPE_IPV6, 0, 0, 0]),
            Err(TuicError::Truncated)
        );
    }

    #[test]
    fn tls_exporter_token_derivation_uses_uuid_label_and_password_context() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let expected = fixture_array::<AUTH_TOKEN_LEN>(&fixture["token"]);
        let uuid_text = fixture["uuid"].as_str().expect("uuid").to_string();
        let exporter = FakeExporter {
            output: Ok(expected.to_vec()),
            seen: RefCell::new(None),
        };
        let token = derive_auth_token(&exporter, uuid_text.as_bytes(), b"synthetic-password")
            .expect("derive token");
        assert_eq!(token, expected);
        let seen = exporter.seen.borrow().clone().expect("exporter called");
        assert_eq!(seen.0, uuid_text.as_bytes());
        assert_eq!(seen.1, b"synthetic-password");
        assert_eq!(seen.2, AUTH_TOKEN_LEN);

        let short_output = FakeExporter {
            output: Ok(vec![0; AUTH_TOKEN_LEN - 1]),
            seen: RefCell::new(None),
        };
        assert_eq!(
            derive_auth_token(&short_output, b"label", b"context"),
            Err(TuicError::ExporterLength(AUTH_TOKEN_LEN - 1))
        );
        let failing = FakeExporter {
            output: Err(TuicError::Exporter("no exporter".to_string())),
            seen: RefCell::new(None),
        };
        assert_eq!(
            derive_auth_token(&failing, b"label", b"context"),
            Err(TuicError::Exporter("no exporter".to_string()))
        );
        let auth = Authenticate {
            uuid: fixture_array::<AUTH_UUID_LEN>(&fixture["uuid"]),
            token,
        };
        assert!(auth.verify_token(&expected));
    }

    #[test]
    fn udp_fragmentation_matches_fixture_and_reassembler_handles_concurrency() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let spec = &fixture["fragment"];
        let assoc_id = u16::try_from(spec["assoc_id"].as_u64().expect("assoc")).expect("u16");
        let packet_id = u16::try_from(spec["packet_id"].as_u64().expect("packet")).expect("u16");
        let address = TuicAddress::Domain {
            host: spec["address"]["host"].as_str().expect("host").to_string(),
            port: u16::try_from(spec["address"]["port"].as_u64().expect("port")).expect("u16"),
        };
        let payload = hex_decode(spec["payload_hex"].as_str().expect("payload"));
        let max_payload =
            usize::try_from(spec["max_payload"].as_u64().expect("max")).expect("usize");
        let fragments = fragment_udp_packet(assoc_id, packet_id, &address, &payload, max_payload)
            .expect("fragment");
        let expected = spec["fragments"].as_array().expect("fragments");
        assert_eq!(fragments.len(), expected.len());
        for (fragment, want) in fragments.iter().zip(expected) {
            assert_eq!(
                u16::from(fragment.fragment_id),
                u16::try_from(want["frag_id"].as_u64().expect("id")).expect("u16")
            );
            assert_eq!(
                u16::from(fragment.fragment_total),
                u16::try_from(want["frag_total"].as_u64().expect("total")).expect("u16")
            );
            assert_eq!(
                fragment.payload.len(),
                usize::try_from(want["size"].as_u64().expect("size")).expect("usize")
            );
            assert_eq!(
                fragment.address.is_none(),
                want["addr_none"].as_bool().expect("addr none")
            );
            assert_eq!(
                hex(&fragment.payload),
                want["payload_hex"].as_str().expect("payload hex")
            );
            let command = Command::Packet(fragment.clone());
            let encoded = command.encode().expect("encode fragment");
            let (decoded, consumed) = Command::decode(&encoded).expect("decode fragment");
            assert_eq!(consumed, encoded.len());
            assert_eq!(decoded, command);
        }
        let single =
            fragment_udp_packet(assoc_id, packet_id, &address, b"hi", 10).expect("unfragmented");
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].fragment_total, 1);
        assert_eq!(single[0].fragment_id, 0);
        assert_eq!(single[0].address, address);
        assert_eq!(single[0].payload, b"hi");
        let empty =
            fragment_udp_packet(assoc_id, packet_id, &address, b"", 10).expect("empty payload");
        assert_eq!(empty.len(), 1);
        assert!(empty[0].payload.is_empty());
        assert_eq!(
            fragment_udp_packet(assoc_id, packet_id, &TuicAddress::None, b"x", 10),
            Err(TuicError::AddressMissing)
        );
        assert_eq!(
            fragment_udp_packet(assoc_id, packet_id, &address, b"abc", 0),
            Err(TuicError::InvalidFragmentSize)
        );
        assert_eq!(
            fragment_udp_packet(
                assoc_id,
                packet_id,
                &address,
                &vec![0; MAX_UDP_PAYLOAD + 1],
                100
            ),
            Err(TuicError::PacketTooLarge(MAX_UDP_PAYLOAD + 1))
        );
        assert_eq!(
            fragment_udp_packet(assoc_id, packet_id, &address, &vec![0; 256], 1),
            Err(TuicError::TooManyFragments(256))
        );

        // Interleaved packets with distinct packet ids reassemble independently.
        let mut reassembler = UdpReassembler::new(4);
        let first_address = TuicAddress::Domain {
            host: "a.test".to_string(),
            port: 53,
        };
        let second_address = TuicAddress::Ipv4 {
            address: [203, 0, 113, 9],
            port: 5353,
        };
        let first_fragments =
            fragment_udp_packet(1, 1, &first_address, b"abcdef", 2).expect("first");
        let second_fragments =
            fragment_udp_packet(2, 2, &second_address, b"uvwxyz", 2).expect("second");
        assert_eq!(first_fragments.len(), 3);
        assert_eq!(second_fragments.len(), 3);
        // Out-of-order first arrivals wait for fragment 0 to supply the address.
        assert_eq!(reassembler.feed(second_fragments[1].clone()), Ok(None));
        assert_eq!(reassembler.pending_count(), 1);
        assert_eq!(reassembler.feed(second_fragments[0].clone()), Ok(None));
        assert_eq!(reassembler.feed(first_fragments[2].clone()), Ok(None));
        assert_eq!(reassembler.feed(first_fragments[1].clone()), Ok(None));
        assert_eq!(reassembler.pending_count(), 2);
        assert_eq!(
            reassembler.feed(first_fragments[0].clone()),
            Ok(Some(ReassembledDatagram {
                assoc_id: 1,
                packet_id: 1,
                address: first_address.clone(),
                payload: b"abcdef".to_vec(),
            }))
        );
        assert_eq!(reassembler.pending_count(), 1);
        assert_eq!(
            reassembler.feed(second_fragments[2].clone()),
            Ok(Some(ReassembledDatagram {
                assoc_id: 2,
                packet_id: 2,
                address: second_address.clone(),
                payload: b"uvwxyz".to_vec(),
            }))
        );
        assert_eq!(reassembler.pending_count(), 0);

        // Duplicate fragments are ignored; unfragmented packets return immediately.
        let single_packet = Packet {
            assoc_id: 9,
            packet_id: 9,
            fragment_total: 1,
            fragment_id: 0,
            address: first_address.clone(),
            payload: b"solo".to_vec(),
        };
        let single_done = reassembler.feed(single_packet.clone()).expect("single");
        assert_eq!(
            single_done,
            Some(ReassembledDatagram {
                assoc_id: 9,
                packet_id: 9,
                address: first_address.clone(),
                payload: b"solo".to_vec(),
            })
        );
        let mut duplicate_reassembler = UdpReassembler::new(2);
        let pair = fragment_udp_packet(3, 3, &first_address, b"abcd", 2).expect("pair");
        assert_eq!(duplicate_reassembler.feed(pair[0].clone()), Ok(None));
        assert_eq!(duplicate_reassembler.feed(pair[0].clone()), Ok(None));
        assert_eq!(
            duplicate_reassembler
                .feed(pair[1].clone())
                .expect("pair done"),
            Some(ReassembledDatagram {
                assoc_id: 3,
                packet_id: 3,
                address: first_address.clone(),
                payload: b"abcd".to_vec(),
            })
        );

        // Inconsistent total and pending cap are rejected.
        let mut inconsistent = UdpReassembler::new(2);
        assert_eq!(inconsistent.feed(pair[0].clone()), Ok(None));
        let mut conflicting = pair[1].clone();
        conflicting.fragment_total = 3;
        assert_eq!(
            inconsistent.feed(conflicting),
            Err(TuicError::InconsistentFragmentTotal {
                expected: 2,
                found: 3
            })
        );
        let mut capped = UdpReassembler::new(1);
        assert_eq!(capped.feed(pair[0].clone()), Ok(None));
        let mut other_packet = pair[0].clone();
        other_packet.packet_id = 99;
        assert_eq!(
            capped.feed(other_packet),
            Err(TuicError::TooManyPendingPackets(1))
        );
        // Reassembled size above the UDP payload ceiling drops the pending packet.
        let mut oversized = UdpReassembler::new(2);
        let big = Packet {
            assoc_id: 5,
            packet_id: 5,
            fragment_total: 2,
            fragment_id: 0,
            address: first_address,
            payload: vec![0; 40_000],
        };
        assert_eq!(oversized.feed(big), Ok(None));
        let big_second = Packet {
            assoc_id: 5,
            packet_id: 5,
            fragment_total: 2,
            fragment_id: 1,
            address: TuicAddress::None,
            payload: vec![0; 30_000],
        };
        assert_eq!(
            oversized.feed(big_second),
            Err(TuicError::PacketTooLarge(70_000))
        );
        assert_eq!(oversized.pending_count(), 0);
    }
}
