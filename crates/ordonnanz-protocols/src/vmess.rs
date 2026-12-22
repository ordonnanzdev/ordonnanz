//! VMess AEAD (`P-12`): auth ID, sealed request/response headers, timestamp window, replay
//! filter and length-prefixed body chunks.
//!
//! The auth ID is a 16-byte AES block over `timestamp(8 BE) | random(4) | crc32(4)` with the
//! key `KDF16(cmdKey, "AES Auth ID Encryption")`. The request prepends the auth ID, an
//! 18-byte sealed length, an 8-byte connection nonce and the sealed inner header; keys and
//! 12-byte nonces come from the nested HMAC-SHA256 KDF and every AES-128-GCM seal uses the
//! auth ID as associated data. Servers reject negative timestamps, skew beyond ±120 seconds
//! and any auth ID replayed within the 120-second window.

use std::{collections::HashMap, io};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as _};
use ordonnanz_core::Target;
use ordonnanz_core::crypto::{Aead, AeadAlgorithm};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::address::{self, AddressError};

/// VMess protocol version byte.
pub const VERSION: u8 = 1;
/// Maximum accepted clock skew for an auth ID, in seconds.
pub const MAX_TIMESTAMP_SKEW: i64 = 120;
/// Replay history retained for a matched auth ID, in seconds.
pub const REPLAY_WINDOW_SECS: i64 = 120;
/// Largest body chunk payload accepted (2^14).
pub const MAX_CHUNK_SIZE: usize = 1 << 14;
/// Largest inner header accepted.
pub const MAX_INNER_HEADER: usize = 65_535;

const KDF_SALT: &str = "VMess AEAD KDF";
const AUTH_ID_KEY: &str = "AES Auth ID Encryption";
const HEADER_KEY: &str = "VMess Header AEAD Key";
const HEADER_IV: &str = "VMess Header AEAD Nonce";
const HEADER_LEN_KEY: &str = "VMess Header AEAD Key_Length";
const HEADER_LEN_IV: &str = "VMess Header AEAD Nonce_Length";
const RESP_LEN_KEY: &str = "AEAD Resp Header Len Key";
const RESP_LEN_IV: &str = "AEAD Resp Header Len IV";
const RESP_PAYLOAD_KEY: &str = "AEAD Resp Header Key";
const RESP_PAYLOAD_IV: &str = "AEAD Resp Header IV";

/// Request option bitflags.
pub mod options {
    /// Chunked request body.
    pub const CHUNK_STREAM: u8 = 0x01;
    /// Connection reuse requested.
    pub const CONNECTION_REUSE: u8 = 0x02;
    /// Shake-based chunk length masking.
    pub const CHUNK_MASKING: u8 = 0x04;
    /// Global padding.
    pub const GLOBAL_PADDING: u8 = 0x08;
    /// AEAD-authenticated chunk lengths.
    pub const AUTHENTICATED_LENGTH: u8 = 0x10;
}

/// Request body encryption security.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity {
    /// Legacy AES-CFB stream.
    Legacy,
    /// AES-128-GCM chunks.
    Aes128Gcm,
    /// ChaCha20-Poly1305 chunks.
    ChaCha20Poly1305,
    /// No body encryption.
    None,
}

impl VmessSecurity {
    /// The nibble written into the inner header.
    pub const fn code(self) -> u8 {
        match self {
            Self::Legacy => 1,
            Self::Aes128Gcm => 3,
            Self::ChaCha20Poly1305 => 4,
            Self::None => 5,
        }
    }

    fn parse(code: u8) -> Result<Self, VmessError> {
        match code {
            1 => Ok(Self::Legacy),
            3 => Ok(Self::Aes128Gcm),
            4 => Ok(Self::ChaCha20Poly1305),
            5 => Ok(Self::None),
            other => Err(VmessError::InvalidSecurity(other)),
        }
    }
}

/// VMess request command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessCommand {
    /// TCP stream.
    Tcp,
    /// UDP stream.
    Udp,
    /// Mux.Cool control stream (no address in the inner header).
    Mux,
}

impl VmessCommand {
    /// The command byte.
    pub const fn code(self) -> u8 {
        match self {
            Self::Tcp => 1,
            Self::Udp => 2,
            Self::Mux => 3,
        }
    }

    fn parse(code: u8) -> Result<Self, VmessError> {
        match code {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            3 => Ok(Self::Mux),
            other => Err(VmessError::InvalidCommand(other)),
        }
    }
}

/// A decoded VMess inner request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeader {
    /// 16-byte client request body IV.
    pub request_body_iv: [u8; 16],
    /// 16-byte client request body key.
    pub request_body_key: [u8; 16],
    /// Response authentication byte the server must echo.
    pub response_header: u8,
    /// Request option bitflags.
    pub option: u8,
    /// Body security.
    pub security: VmessSecurity,
    /// Request command.
    pub command: VmessCommand,
    /// Target for TCP/UDP; `None` for Mux.
    pub target: Option<Target>,
}

impl RequestHeader {
    /// Encode the inner header with explicit padding and the trailing FNV1a checksum.
    ///
    /// # Errors
    ///
    /// Returns padding/target/address errors when the header cannot be represented.
    pub fn encode_inner(&self, padding: &[u8]) -> Result<Vec<u8>, VmessError> {
        if padding.len() > 15 {
            return Err(VmessError::PaddingTooLong(padding.len()));
        }
        let mut bytes = Vec::with_capacity(38 + padding.len() + 4 + 32);
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.request_body_iv);
        bytes.extend_from_slice(&self.request_body_key);
        bytes.push(self.response_header);
        bytes.push(self.option);
        bytes.push(((padding.len() as u8) << 4) | self.security.code());
        bytes.push(0);
        bytes.push(self.command.code());
        match (&self.target, self.command) {
            (Some(target), VmessCommand::Tcp | VmessCommand::Udp) => {
                bytes.extend_from_slice(&address::encode_port_then_address(target)?);
            }
            (None, VmessCommand::Mux) => {}
            (Some(_), VmessCommand::Mux) => {
                return Err(VmessError::UnexpectedTarget);
            }
            (None, _) => return Err(VmessError::MissingTarget),
        }
        bytes.extend_from_slice(padding);
        let checksum = fnv1a32(&bytes);
        bytes.extend_from_slice(&checksum.to_be_bytes());
        Ok(bytes)
    }

    /// Decode and verify an inner header (checksum, padding, address and checksum).
    ///
    /// # Errors
    ///
    /// Returns [`VmessError`] for truncation, a bad checksum, unknown security/command or an
    /// invalid address/padding.
    pub fn decode_inner(bytes: &[u8]) -> Result<Self, VmessError> {
        if bytes.len() < 42 {
            return Err(VmessError::Truncated);
        }
        if bytes[0] != VERSION {
            return Err(VmessError::InvalidVersion(bytes[0]));
        }
        let payload = &bytes[..bytes.len() - 4];
        let stated = u32::from_be_bytes([
            bytes[bytes.len() - 4],
            bytes[bytes.len() - 3],
            bytes[bytes.len() - 2],
            bytes[bytes.len() - 1],
        ]);
        if fnv1a32(payload) != stated {
            return Err(VmessError::InvalidChecksum);
        }
        let request_body_iv: [u8; 16] =
            bytes[1..17].try_into().map_err(|_| VmessError::Truncated)?;
        let request_body_key: [u8; 16] = bytes[17..33]
            .try_into()
            .map_err(|_| VmessError::Truncated)?;
        let response_header = bytes[33];
        let option = bytes[34];
        let padding_len = usize::from(bytes[35] >> 4);
        let security = VmessSecurity::parse(bytes[35] & 0x0f)?;
        if bytes[36] != 0 {
            return Err(VmessError::InvalidReserved(bytes[36]));
        }
        let command = VmessCommand::parse(bytes[37])?;
        let mut cursor = 38;
        let target = match command {
            VmessCommand::Mux => None,
            VmessCommand::Tcp | VmessCommand::Udp => {
                let (target, consumed) = address::decode_port_then_address(&payload[cursor..])?;
                cursor += consumed;
                Some(target)
            }
        };
        let body_end = payload
            .len()
            .checked_sub(padding_len)
            .ok_or(VmessError::Truncated)?;
        if cursor > body_end {
            return Err(VmessError::Truncated);
        }
        if body_end - cursor != 0 {
            return Err(VmessError::TrailingHeaderBytes);
        }
        Ok(Self {
            request_body_iv,
            request_body_key,
            response_header,
            option,
            security,
            command,
            target,
        })
    }
}

/// A decoded auth ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedAuthId {
    /// Unix timestamp in seconds.
    pub timestamp: i64,
    /// Four random bytes carried by the auth ID.
    pub random: [u8; 4],
}

/// The inner payload of a decrypted sealed header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedSealedHeader {
    /// Auth ID that authenticated the seal.
    pub auth_id: [u8; 16],
    /// Decoded auth ID fields.
    pub auth: DecodedAuthId,
    /// 8-byte connection nonce.
    pub connection_nonce: [u8; 8],
    /// Decrypted inner header bytes.
    pub inner: Vec<u8>,
    /// Bytes consumed from the input (auth ID + sealed length + nonce + sealed payload).
    pub consumed: usize,
}

/// A decrypted request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedRequestHeader {
    /// Auth ID that authenticated the request.
    pub auth_id: [u8; 16],
    /// Decoded auth ID fields.
    pub auth: DecodedAuthId,
    /// 8-byte connection nonce.
    pub connection_nonce: [u8; 8],
    /// Parsed inner request header.
    pub header: RequestHeader,
    /// Bytes consumed from the input.
    pub consumed: usize,
}

/// Plain response header fields (the server echoes `response_header`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseHeader {
    /// Auth byte that must match the request's `response_header`.
    pub response_auth: u8,
    /// Response option byte.
    pub option: u8,
}

/// Why a VMess AEAD operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VmessError {
    /// The key was not 16 bytes.
    #[error("VMess cmdKey must be 16 bytes")]
    InvalidKeyLength,
    /// A header or frame ended before its declared size.
    #[error("VMess frame is truncated")]
    Truncated,
    /// AEAD authentication failed or a key could not be built.
    #[error("VMess AEAD authentication failed")]
    Decrypt,
    /// The inner header version byte is not 1.
    #[error("VMess version {0} is not supported")]
    InvalidVersion(u8),
    /// The inner header reserved byte is not zero.
    #[error("VMess reserved header byte is {0}, expected 0")]
    InvalidReserved(u8),
    /// The security nibble is unknown.
    #[error("VMess security type {0} is not supported")]
    InvalidSecurity(u8),
    /// The command byte is unknown.
    #[error("VMess command {0} is not supported")]
    InvalidCommand(u8),
    /// The inner header checksum does not match.
    #[error("VMess inner header checksum mismatch")]
    InvalidChecksum,
    /// Extra bytes appeared between the address and padding.
    #[error("VMess inner header has trailing bytes")]
    TrailingHeaderBytes,
    /// A non-Mux request lacks an address.
    #[error("VMess TCP/UDP request is missing a target")]
    MissingTarget,
    /// A Mux request carried an address.
    #[error("VMess Mux request must not carry a target")]
    UnexpectedTarget,
    /// Padding exceeded the 4-bit length field.
    #[error("VMess padding of {0} bytes exceeds 15")]
    PaddingTooLong(usize),
    /// The inner header is larger than its 16-bit length field.
    #[error("VMess header exceeds the 16-bit length limit")]
    HeaderTooLong,
    /// The auth ID CRC check failed (unknown user or corrupt auth ID).
    #[error("VMess auth ID does not authenticate")]
    InvalidAuthId,
    /// The auth ID timestamp is negative.
    #[error("VMess auth ID timestamp is negative")]
    NegativeTimestamp,
    /// The auth ID timestamp is outside the ±120 second window.
    #[error("VMess auth ID timestamp {timestamp} is more than 120 seconds from {now}")]
    TimestampOutOfWindow {
        /// Timestamp in the auth ID.
        timestamp: i64,
        /// Server time.
        now: i64,
    },
    /// The auth ID was already seen within the replay window.
    #[error("VMess auth ID replay detected")]
    Replay,
    /// The response header length or command is malformed.
    #[error("VMess response header is malformed")]
    InvalidResponseHeader,
    /// A body chunk exceeds the 2^14 byte cap.
    #[error("VMess chunk of {0} bytes exceeds 16384")]
    ChunkTooLong(usize),
    /// The two-byte body record counter cannot be advanced further.
    #[error("VMess body record counter exhausted")]
    BodyCounterExhausted,
    /// The address inside the header is invalid.
    #[error("VMess address is invalid: {0}")]
    Address(#[from] AddressError),
}

/// The nested HMAC-SHA256 KDF used by VMess AEAD.
///
/// Each path element wraps the previous hash in an HMAC keyed by that element; the innermost
/// hash is SHA-256 and the root salt is `VMess AEAD KDF`.
pub fn kdf(key: &[u8], path: &[&str]) -> [u8; 32] {
    let mut keys: Vec<&[u8]> = Vec::with_capacity(path.len() + 1);
    keys.push(KDF_SALT.as_bytes());
    for segment in path {
        keys.push(segment.as_bytes());
    }
    nested_kdf(&keys, key)
}

/// The same KDF with raw byte path segments (used for binary auth IDs and nonces).
pub fn kdf_bytes(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut keys: Vec<&[u8]> = Vec::with_capacity(path.len() + 1);
    keys.push(KDF_SALT.as_bytes());
    keys.extend_from_slice(path);
    nested_kdf(&keys, key)
}

fn nested_kdf(keys: &[&[u8]], data: &[u8]) -> [u8; 32] {
    let Some((last, rest)) = keys.split_last() else {
        return sha256(data);
    };
    let hash = |chunk: &[u8]| nested_kdf(rest, chunk);
    hmac_with_hash(&hash, last, data)
}

fn hmac_with_hash(hash: &impl Fn(&[u8]) -> [u8; 32], key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0_u8; 64];
    if key.len() > 64 {
        let digest = hash(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36_u8; 64];
    let mut outer_pad = [0x5c_u8; 64];
    for index in 0..64 {
        inner_pad[index] ^= block[index];
        outer_pad[index] ^= block[index];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&inner_pad);
    inner.extend_from_slice(data);
    let inner_digest = hash(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&outer_pad);
    outer.extend_from_slice(&inner_digest);
    hash(&outer)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut output = [0_u8; 32];
    output.copy_from_slice(&digest);
    output
}

/// `KDF` truncated to its first 16 bytes.
pub fn kdf16(key: &[u8], path: &[&str]) -> [u8; 16] {
    let full = kdf(key, path);
    let mut output = [0_u8; 16];
    output.copy_from_slice(&full[..16]);
    output
}

fn kdf16_bytes(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = kdf_bytes(key, path);
    let mut output = [0_u8; 16];
    output.copy_from_slice(&full[..16]);
    output
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5_u32;
    for byte in data {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn auth_id_cipher(cmd_key: &[u8; 16]) -> Result<aes::Aes128, VmessError> {
    let key = kdf16(cmd_key, &[AUTH_ID_KEY]);
    aes::Aes128::new_from_slice(&key).map_err(|_| VmessError::InvalidKeyLength)
}

/// Create an auth ID for an explicit timestamp and random value.
///
/// # Errors
///
/// Returns [`VmessError::InvalidKeyLength`] if the AES block cannot be built.
pub fn create_auth_id(
    cmd_key: &[u8; 16],
    timestamp: i64,
    random: [u8; 4],
) -> Result<[u8; 16], VmessError> {
    let mut plaintext = [0_u8; 16];
    plaintext[..8].copy_from_slice(&timestamp.to_be_bytes());
    plaintext[8..12].copy_from_slice(&random);
    let checksum = crc32_ieee(&plaintext[..12]);
    plaintext[12..16].copy_from_slice(&checksum.to_be_bytes());
    let cipher = auth_id_cipher(cmd_key)?;
    let mut block = aes::Block::from(plaintext);
    cipher.encrypt_block(&mut block);
    let mut output = [0_u8; 16];
    output.copy_from_slice(&block);
    Ok(output)
}

/// Generate an auth ID with a fresh random value from the OS entropy source.
///
/// # Errors
///
/// Returns [`VmessError::InvalidKeyLength`] or a random-source error encoded as
/// [`VmessError::Decrypt`].
pub fn generate_auth_id(cmd_key: &[u8; 16], timestamp: i64) -> Result<[u8; 16], VmessError> {
    let mut random = [0_u8; 4];
    getrandom::fill(&mut random).map_err(|_| VmessError::Decrypt)?;
    create_auth_id(cmd_key, timestamp, random)
}

/// Decrypt an auth ID and verify its CRC32.
///
/// # Errors
///
/// Returns [`VmessError::InvalidAuthId`] when the CRC does not match (including a wrong key)
/// or [`VmessError::InvalidKeyLength`].
pub fn decode_auth_id(cmd_key: &[u8; 16], auth_id: &[u8; 16]) -> Result<DecodedAuthId, VmessError> {
    let cipher = auth_id_cipher(cmd_key)?;
    let mut block = aes::Block::from(*auth_id);
    cipher.decrypt_block(&mut block);
    let plaintext: [u8; 16] = block.into();
    let expected = crc32_ieee(&plaintext[..12]);
    let stated = u32::from_be_bytes([plaintext[12], plaintext[13], plaintext[14], plaintext[15]]);
    if expected != stated {
        return Err(VmessError::InvalidAuthId);
    }
    let mut timestamp_bytes = [0_u8; 8];
    timestamp_bytes.copy_from_slice(&plaintext[..8]);
    let timestamp = i64::from_be_bytes(timestamp_bytes);
    let random = [plaintext[8], plaintext[9], plaintext[10], plaintext[11]];
    Ok(DecodedAuthId { timestamp, random })
}

/// Validate an auth ID's CRC and ±120 second timestamp window against `now`.
///
/// # Errors
///
/// Returns [`VmessError::InvalidAuthId`], [`VmessError::NegativeTimestamp`] or
/// [`VmessError::TimestampOutOfWindow`].
pub fn validate_auth_id(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    now: i64,
) -> Result<DecodedAuthId, VmessError> {
    let decoded = decode_auth_id(cmd_key, auth_id)?;
    if decoded.timestamp < 0 {
        return Err(VmessError::NegativeTimestamp);
    }
    let skew = decoded.timestamp.abs_diff(now);
    if skew > MAX_TIMESTAMP_SKEW as u64 {
        return Err(VmessError::TimestampOutOfWindow {
            timestamp: decoded.timestamp,
            now,
        });
    }
    Ok(decoded)
}

/// Replay filter retaining auth IDs for 120 seconds.
#[derive(Debug, Default)]
pub struct ReplayFilter {
    seen: HashMap<[u8; 16], i64>,
}

impl ReplayFilter {
    /// An empty filter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Check and record an auth ID; a duplicate within the retained window is a replay.
    ///
    /// # Errors
    ///
    /// Returns [`VmessError::Replay`] when the auth ID is already present.
    pub fn check(&mut self, auth_id: &[u8; 16], now: i64) -> Result<(), VmessError> {
        self.seen.retain(|_, expires| *expires > now);
        if self.seen.contains_key(auth_id) {
            return Err(VmessError::Replay);
        }
        self.seen
            .insert(*auth_id, now.saturating_add(REPLAY_WINDOW_SECS));
        Ok(())
    }

    /// Number of retained entries (mostly for tests and status).
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether no entries are retained.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Seal an inner header payload into the VMess AEAD request envelope.
///
/// The caller supplies the timestamp, random bytes and 8-byte connection nonce; identical
/// inputs produce deterministic bytes for fixtures.
///
/// # Errors
///
/// Returns [`VmessError`] for an oversized header, invalid key or crypto failure.
pub fn seal_request_payload(
    cmd_key: &[u8; 16],
    inner: &[u8],
    timestamp: i64,
    random: [u8; 4],
    connection_nonce: [u8; 8],
) -> Result<Vec<u8>, VmessError> {
    let length = u16::try_from(inner.len()).map_err(|_| VmessError::HeaderTooLong)?;
    let auth_id = create_auth_id(cmd_key, timestamp, random)?;
    let length_key = kdf16_bytes(
        cmd_key,
        &[HEADER_LEN_KEY.as_bytes(), &auth_id, &connection_nonce],
    );
    let length_nonce_full = kdf_bytes(
        cmd_key,
        &[HEADER_LEN_IV.as_bytes(), &auth_id, &connection_nonce],
    );
    let length_aead =
        Aead::new(AeadAlgorithm::Aes128Gcm, &length_key).map_err(|_| VmessError::Decrypt)?;
    let sealed_length = length_aead
        .encrypt(&length_nonce_full[..12], &auth_id, &length.to_be_bytes())
        .map_err(|_| VmessError::Decrypt)?;
    let header_key = kdf16_bytes(
        cmd_key,
        &[HEADER_KEY.as_bytes(), &auth_id, &connection_nonce],
    );
    let header_nonce_full = kdf_bytes(
        cmd_key,
        &[HEADER_IV.as_bytes(), &auth_id, &connection_nonce],
    );
    let payload_aead =
        Aead::new(AeadAlgorithm::Aes128Gcm, &header_key).map_err(|_| VmessError::Decrypt)?;
    let sealed_header = payload_aead
        .encrypt(&header_nonce_full[..12], &auth_id, inner)
        .map_err(|_| VmessError::Decrypt)?;
    let mut output = Vec::with_capacity(16 + 18 + 8 + inner.len() + 16);
    output.extend_from_slice(&auth_id);
    output.extend_from_slice(&sealed_length);
    output.extend_from_slice(&connection_nonce);
    output.extend_from_slice(&sealed_header);
    Ok(output)
}

/// Open and authenticate a sealed request payload, enforcing the timestamp window and replay
/// filter.
///
/// # Errors
///
/// Returns [`VmessError`] for truncation, an invalid auth ID, timestamp skew, replay, a
/// failed length or payload tag, or an oversized inner length.
pub fn open_request_payload(
    cmd_key: &[u8; 16],
    sealed: &[u8],
    now: i64,
    replay: &mut ReplayFilter,
) -> Result<OpenedSealedHeader, VmessError> {
    if sealed.len() < 16 {
        return Err(VmessError::Truncated);
    }
    let auth_id: [u8; 16] = sealed[..16].try_into().map_err(|_| VmessError::Truncated)?;
    let auth = validate_auth_id(cmd_key, &auth_id, now)?;
    replay.check(&auth_id, now)?;
    if sealed.len() < 16 + 18 + 8 {
        return Err(VmessError::Truncated);
    }
    let sealed_length = &sealed[16..34];
    let connection_nonce: [u8; 8] = sealed[34..42]
        .try_into()
        .map_err(|_| VmessError::Truncated)?;
    let length_key = kdf16_bytes(
        cmd_key,
        &[HEADER_LEN_KEY.as_bytes(), &auth_id, &connection_nonce],
    );
    let length_nonce_full = kdf_bytes(
        cmd_key,
        &[HEADER_LEN_IV.as_bytes(), &auth_id, &connection_nonce],
    );
    let length_aead =
        Aead::new(AeadAlgorithm::Aes128Gcm, &length_key).map_err(|_| VmessError::Decrypt)?;
    let length_plain = length_aead
        .decrypt(&length_nonce_full[..12], &auth_id, sealed_length)
        .map_err(|_| VmessError::Decrypt)?;
    if length_plain.len() != 2 {
        return Err(VmessError::Decrypt);
    }
    let inner_len = usize::from(u16::from_be_bytes([length_plain[0], length_plain[1]]));
    if inner_len > MAX_INNER_HEADER {
        return Err(VmessError::HeaderTooLong);
    }
    let payload_end = 42_usize
        .checked_add(inner_len)
        .and_then(|value| value.checked_add(16))
        .ok_or(VmessError::Truncated)?;
    if sealed.len() < payload_end {
        return Err(VmessError::Truncated);
    }
    let header_key = kdf16_bytes(
        cmd_key,
        &[HEADER_KEY.as_bytes(), &auth_id, &connection_nonce],
    );
    let header_nonce_full = kdf_bytes(
        cmd_key,
        &[HEADER_IV.as_bytes(), &auth_id, &connection_nonce],
    );
    let payload_aead =
        Aead::new(AeadAlgorithm::Aes128Gcm, &header_key).map_err(|_| VmessError::Decrypt)?;
    let inner = payload_aead
        .decrypt(&header_nonce_full[..12], &auth_id, &sealed[42..payload_end])
        .map_err(|_| VmessError::Decrypt)?;
    Ok(OpenedSealedHeader {
        auth_id,
        auth,
        connection_nonce,
        inner,
        consumed: payload_end,
    })
}

/// Encode and seal a complete request header.
///
/// # Errors
///
/// Returns [`VmessError`] for a bad inner header or crypto failure.
pub fn seal_request_header(
    cmd_key: &[u8; 16],
    header: &RequestHeader,
    padding: &[u8],
    timestamp: i64,
    random: [u8; 4],
    connection_nonce: [u8; 8],
) -> Result<Vec<u8>, VmessError> {
    let inner = header.encode_inner(padding)?;
    seal_request_payload(cmd_key, &inner, timestamp, random, connection_nonce)
}

/// Open a sealed request header and parse its inner header.
///
/// # Errors
///
/// Returns [`VmessError`] for authentication, timestamp/replay or inner-header errors.
pub fn open_request_header(
    cmd_key: &[u8; 16],
    sealed: &[u8],
    now: i64,
    replay: &mut ReplayFilter,
) -> Result<OpenedRequestHeader, VmessError> {
    let opened = open_request_payload(cmd_key, sealed, now, replay)?;
    let header = RequestHeader::decode_inner(&opened.inner)?;
    Ok(OpenedRequestHeader {
        auth_id: opened.auth_id,
        auth: opened.auth,
        connection_nonce: opened.connection_nonce,
        header,
        consumed: opened.consumed,
    })
}

fn response_keys(request_body_key: &[u8; 16], request_body_iv: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let key_digest = sha256(request_body_key);
    let iv_digest = sha256(request_body_iv);
    let mut key = [0_u8; 16];
    let mut iv = [0_u8; 16];
    key.copy_from_slice(&key_digest[..16]);
    iv.copy_from_slice(&iv_digest[..16]);
    (key, iv)
}

/// Derive the VMess command key for an account UUID.
pub fn command_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut data = uuid.to_vec();
    data.extend_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    crate::anytls::md5_digest(&data)
}

/// VMess AEAD body records with an explicit length and per-direction nonce counter.
pub struct BodyCipher {
    aead: Aead,
    nonce: [u8; 12],
    counter: u32,
}

impl BodyCipher {
    /// Build a cipher for the request or response direction.
    ///
    /// # Errors
    /// Returns an error for an unauthenticated security mode or invalid key.
    pub fn from_header(header: &RequestHeader, response: bool) -> Result<Self, VmessError> {
        let (key, iv) = if response {
            response_keys(&header.request_body_key, &header.request_body_iv)
        } else {
            (header.request_body_key, header.request_body_iv)
        };
        let aead = match header.security {
            VmessSecurity::Aes128Gcm => Aead::new(AeadAlgorithm::Aes128Gcm, &key),
            VmessSecurity::ChaCha20Poly1305 => {
                let first = crate::anytls::md5_digest(&key);
                let second = crate::anytls::md5_digest(&first);
                let combined = [first, second].concat();
                Aead::new(AeadAlgorithm::ChaCha20Poly1305, &combined)
            }
            other => return Err(VmessError::InvalidSecurity(other.code())),
        }
        .map_err(|_| VmessError::Decrypt)?;
        let mut nonce = [0; 12];
        nonce.copy_from_slice(&iv[..12]);
        Ok(Self {
            aead,
            nonce,
            counter: 0,
        })
    }

    fn advance(&mut self) -> Result<(), VmessError> {
        let counter = u16::try_from(self.counter).map_err(|_| VmessError::BodyCounterExhausted)?;
        self.nonce[..2].copy_from_slice(&counter.to_be_bytes());
        self.counter += 1;
        Ok(())
    }

    /// Encode a record. An empty payload is the authenticated EOF marker.
    ///
    /// # Errors
    /// Returns an error for an oversize record, an exhausted counter or a crypto failure.
    pub fn seal(&mut self, payload: &[u8]) -> Result<Vec<u8>, VmessError> {
        if payload.len() > MAX_CHUNK_SIZE - 16 {
            return Err(VmessError::ChunkTooLong(payload.len()));
        }
        self.advance()?;
        let sealed = self
            .aead
            .encrypt(&self.nonce, &[], payload)
            .map_err(|_| VmessError::Decrypt)?;
        let mut wire = (sealed.len() as u16).to_be_bytes().to_vec();
        wire.extend_from_slice(&sealed);
        Ok(wire)
    }

    /// Read and authenticate one record.
    ///
    /// # Errors
    /// Returns an error if a record is truncated, malformed or fails authentication.
    pub async fn read(&mut self, reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
        let length = usize::from(reader.read_u16().await?);
        if !(16..=MAX_CHUNK_SIZE).contains(&length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid VMess record size",
            ));
        }
        let mut encrypted = vec![0; length];
        reader.read_exact(&mut encrypted).await?;
        self.advance().map_err(invalid_stream)?;
        self.aead
            .decrypt(&self.nonce, &[], &encrypted)
            .map_err(|_| invalid_stream(VmessError::Decrypt))
    }
}

fn invalid_stream(error: VmessError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// Seal the server response header with the response keys derived from the request header.
///
/// # Errors
///
/// Returns [`VmessError::Decrypt`] on a crypto failure.
pub fn seal_response_header(
    request_body_key: &[u8; 16],
    request_body_iv: &[u8; 16],
    response_auth: u8,
    option: u8,
) -> Result<Vec<u8>, VmessError> {
    let (key, iv) = response_keys(request_body_key, request_body_iv);
    let plaintext = [response_auth, option, 0, 0];
    let length_key = kdf16(&key, &[RESP_LEN_KEY]);
    let length_nonce = kdf(&iv, &[RESP_LEN_IV]);
    let length_aead =
        Aead::new(AeadAlgorithm::Aes128Gcm, &length_key).map_err(|_| VmessError::Decrypt)?;
    let sealed_length = length_aead
        .encrypt(
            &length_nonce[..12],
            &[],
            &(plaintext.len() as u16).to_be_bytes(),
        )
        .map_err(|_| VmessError::Decrypt)?;
    let payload_key = kdf16(&key, &[RESP_PAYLOAD_KEY]);
    let payload_nonce = kdf(&iv, &[RESP_PAYLOAD_IV]);
    let payload_aead =
        Aead::new(AeadAlgorithm::Aes128Gcm, &payload_key).map_err(|_| VmessError::Decrypt)?;
    let sealed_payload = payload_aead
        .encrypt(&payload_nonce[..12], &[], &plaintext)
        .map_err(|_| VmessError::Decrypt)?;
    let mut output = Vec::with_capacity(sealed_length.len() + sealed_payload.len());
    output.extend_from_slice(&sealed_length);
    output.extend_from_slice(&sealed_payload);
    Ok(output)
}

/// Open a sealed response header and validate the echoed response auth byte.
///
/// Returns the header and bytes consumed from `sealed`.
///
/// # Errors
///
/// Returns [`VmessError`] for truncation, decryption failure, a malformed length or a
/// mismatched response auth byte.
pub fn open_response_header(
    request_body_key: &[u8; 16],
    request_body_iv: &[u8; 16],
    sealed: &[u8],
) -> Result<(ResponseHeader, usize), VmessError> {
    if sealed.len() < 18 {
        return Err(VmessError::Truncated);
    }
    let (key, iv) = response_keys(request_body_key, request_body_iv);
    let payload_len = open_response_length(&key, &iv, &sealed[..18])?;
    let total = 18 + payload_len + 16;
    if sealed.len() < total {
        return Err(VmessError::Truncated);
    }
    let payload_key = kdf16(&key, &[RESP_PAYLOAD_KEY]);
    let payload_nonce = kdf(&iv, &[RESP_PAYLOAD_IV]);
    let payload_aead =
        Aead::new(AeadAlgorithm::Aes128Gcm, &payload_key).map_err(|_| VmessError::Decrypt)?;
    let plaintext = payload_aead
        .decrypt(&payload_nonce[..12], &[], &sealed[18..total])
        .map_err(|_| VmessError::Decrypt)?;
    if plaintext.len() < 4 || plaintext[2] != 0 || plaintext[3] != 0 {
        return Err(VmessError::InvalidResponseHeader);
    }
    Ok((
        ResponseHeader {
            response_auth: plaintext[0],
            option: plaintext[1],
        },
        total,
    ))
}

fn open_response_length(key: &[u8; 16], iv: &[u8; 16], sealed: &[u8]) -> Result<usize, VmessError> {
    let length_key = kdf16(key, &[RESP_LEN_KEY]);
    let length_nonce = kdf(iv, &[RESP_LEN_IV]);
    let aead = Aead::new(AeadAlgorithm::Aes128Gcm, &length_key).map_err(|_| VmessError::Decrypt)?;
    let plaintext = aead
        .decrypt(&length_nonce[..12], &[], sealed)
        .map_err(|_| VmessError::Decrypt)?;
    let bytes = plaintext
        .try_into()
        .map_err(|_| VmessError::InvalidResponseHeader)?;
    let length = usize::from(u16::from_be_bytes(bytes));
    if !(4..=256).contains(&length) {
        return Err(VmessError::InvalidResponseHeader);
    }
    Ok(length)
}

/// Read a response header and confirm the server echoed this request's auth byte.
///
/// # Errors
/// Returns an error for I/O failure, invalid framing or authentication failure.
pub async fn read_response(
    reader: &mut (impl AsyncRead + Unpin),
    request: &RequestHeader,
) -> io::Result<()> {
    let mut sealed = vec![0; 18];
    reader.read_exact(&mut sealed).await?;
    let (key, iv) = response_keys(&request.request_body_key, &request.request_body_iv);
    let length = open_response_length(&key, &iv, &sealed).map_err(invalid_stream)?;
    sealed.resize(18 + length + 16, 0);
    reader.read_exact(&mut sealed[18..]).await?;
    let (header, _) =
        open_response_header(&request.request_body_key, &request.request_body_iv, &sealed)
            .map_err(invalid_stream)?;
    if header.response_auth != request.response_header {
        return Err(invalid_stream(VmessError::InvalidResponseHeader));
    }
    Ok(())
}

/// Encode one length-prefixed body chunk; an empty payload encodes the terminator `0x0000`.
///
/// # Errors
///
/// Returns [`VmessError::ChunkTooLong`] when the payload exceeds [`MAX_CHUNK_SIZE`].
pub fn encode_chunk(payload: &[u8]) -> Result<Vec<u8>, VmessError> {
    if payload.len() > MAX_CHUNK_SIZE {
        return Err(VmessError::ChunkTooLong(payload.len()));
    }
    let mut output = Vec::with_capacity(2 + payload.len());
    output.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    output.extend_from_slice(payload);
    Ok(output)
}

/// Decode one length-prefixed body chunk.
///
/// Returns `None` for the zero-length terminator, otherwise `(payload, consumed)`.
///
/// # Errors
///
/// Returns [`VmessError::ChunkTooLong`] when the declared length exceeds 2^14 or
/// [`VmessError::Truncated`] when the buffer is incomplete.
pub fn decode_chunk(bytes: &[u8]) -> Result<Option<(&[u8], usize)>, VmessError> {
    if bytes.len() < 2 {
        return Err(VmessError::Truncated);
    }
    let length = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    if length == 0 {
        return Ok(None);
    }
    if length > MAX_CHUNK_SIZE {
        return Err(VmessError::ChunkTooLong(length));
    }
    let end = 2 + length;
    if bytes.len() < end {
        return Err(VmessError::Truncated);
    }
    Ok(Some((&bytes[2..end], end)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_core::Host;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/vmess/aead.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).expect("fixture JSON")
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn kdf_auth_id_and_sealed_header_match_reference_vectors() {
        let fixture = fixture();
        let long = kdf(
            b"Demo Key for KDF Value Test",
            &[
                "Demo Path for KDF Value Test",
                "Demo Path for KDF Value Test2",
                "Demo Path for KDF Value Test3",
            ],
        );
        assert_eq!(hex_encode(&long), fixture["kdf"].as_str().expect("kdf"));

        let key = kdf16(
            b"Demo Key for Auth ID Test",
            &["Demo Path for Auth ID Test"],
        );
        assert_eq!(hex_encode(&key), fixture["kdf16"].as_str().expect("kdf16"));
        let auth_id = create_auth_id(&key, 1_700_000_000, [1, 2, 3, 4]).expect("auth id");
        assert_eq!(
            hex_encode(&auth_id),
            fixture["auth_id"].as_str().expect("auth id")
        );
        let decoded = decode_auth_id(&key, &auth_id).expect("decodes");
        assert_eq!(decoded.timestamp, 1_700_000_000);
        assert_eq!(decoded.random, [1, 2, 3, 4]);

        let nonce = [8, 9, 10, 11, 12, 13, 14, 15];
        let sealed = seal_request_payload(&key, b"Test Header", 1_700_000_000, [1, 2, 3, 4], nonce)
            .expect("seals");
        assert_eq!(
            hex_encode(&sealed),
            fixture["sealed_request"].as_str().expect("sealed")
        );
        let mut replay = ReplayFilter::new();
        let opened =
            open_request_payload(&key, &sealed, 1_700_000_000, &mut replay).expect("opens");
        assert_eq!(opened.auth_id, auth_id);
        assert_eq!(opened.connection_nonce, nonce);
        assert_eq!(opened.inner, b"Test Header");
        assert_eq!(opened.consumed, sealed.len());
        assert_eq!(opened.auth.timestamp, 1_700_000_000);
    }

    #[test]
    fn request_header_round_trips_and_rejects_malformed_bytes() {
        let header = RequestHeader {
            request_body_iv: [0x11; 16],
            request_body_key: [0x22; 16],
            response_header: 0x42,
            option: options::CHUNK_STREAM,
            security: VmessSecurity::Aes128Gcm,
            command: VmessCommand::Tcp,
            target: Some(Target::new(Host::Domain("example.com".to_string()), 443)),
        };
        let key = [0x33_u8; 16];
        let padding = [0x77_u8; 5];
        let sealed =
            seal_request_header(&key, &header, &padding, 1_700_000_000, [4, 3, 2, 1], [1; 8])
                .expect("seal");
        let mut replay = ReplayFilter::new();
        let opened = open_request_header(&key, &sealed, 1_700_000_000, &mut replay).expect("open");
        assert_eq!(opened.header, header);
        assert_eq!(opened.consumed, sealed.len());
        assert!(matches!(
            open_request_header(&key, &sealed, 1_700_000_000, &mut replay),
            Err(VmessError::Replay)
        ));

        let inner = header.encode_inner(&padding).expect("encode");
        assert_eq!(&inner[1..17], &[0x11; 16]);
        assert_eq!(inner[33], 0x42);
        assert_eq!(inner[35], (5 << 4) | 3);
        assert_eq!(inner[37], 1);
        assert_eq!(&inner[38..42], &[0x01, 0xbb, 2, 11]);
        let mut corrupted = inner.clone();
        corrupted[3] ^= 1;
        assert_eq!(
            RequestHeader::decode_inner(&corrupted),
            Err(VmessError::InvalidChecksum)
        );
        let overflow = header.encode_inner(&[0; 16]);
        assert_eq!(overflow, Err(VmessError::PaddingTooLong(16)));

        let mux = RequestHeader {
            command: VmessCommand::Mux,
            target: None,
            ..header.clone()
        };
        let mux_inner = mux.encode_inner(&[]).expect("mux encodes");
        assert_eq!(
            RequestHeader::decode_inner(&mux_inner).expect("mux decodes"),
            mux
        );
        let bad_mux = RequestHeader {
            command: VmessCommand::Mux,
            target: header.target.clone(),
            ..header.clone()
        };
        assert_eq!(bad_mux.encode_inner(&[]), Err(VmessError::UnexpectedTarget));
    }

    #[test]
    fn response_header_and_chunks_match_vectors_and_limits() {
        let fixture = fixture();
        let request_key: [u8; 16] = std::array::from_fn(|index| index as u8);
        let request_iv: [u8; 16] = std::array::from_fn(|index| (0x20 + index) as u8);
        let sealed = seal_response_header(&request_key, &request_iv, 0x42, 0x01).expect("seal");
        assert_eq!(
            hex_encode(&sealed),
            fixture["response_sealed"]
                .as_str()
                .expect("response sealed")
        );
        let (header, consumed) =
            open_response_header(&request_key, &request_iv, &sealed).expect("open");
        assert_eq!(
            header,
            ResponseHeader {
                response_auth: 0x42,
                option: 0x01
            }
        );
        assert_eq!(consumed, sealed.len());
        let tampered = {
            let mut bytes = sealed.clone();
            bytes[3] ^= 0x80;
            bytes
        };
        assert_eq!(
            open_response_header(&request_key, &request_iv, &tampered),
            Err(VmessError::Decrypt)
        );
        assert_eq!(
            open_response_header(&request_key, &request_iv, &sealed[..10]),
            Err(VmessError::Truncated)
        );

        let chunk = encode_chunk(b"hello").expect("chunk");
        assert_eq!(chunk, vec![0, 5, b'h', b'e', b'l', b'l', b'o']);
        assert_eq!(
            decode_chunk(&chunk).expect("decode"),
            Some((b"hello".as_slice(), 7))
        );
        assert_eq!(decode_chunk(&[0, 0]).expect("terminator"), None);
        assert_eq!(
            encode_chunk(&vec![0; MAX_CHUNK_SIZE + 1]),
            Err(VmessError::ChunkTooLong(MAX_CHUNK_SIZE + 1))
        );
        assert_eq!(
            decode_chunk(&[0x40, 0x01]),
            Err(VmessError::ChunkTooLong(16385))
        );
        assert_eq!(decode_chunk(&[0, 5, 1]), Err(VmessError::Truncated));
    }

    #[test]
    fn timestamp_window_replay_and_tampering_are_rejected() {
        let key = [0x5a_u8; 16];
        let now = 1_700_000_000_i64;
        let at_edge = create_auth_id(&key, now + 120, [1, 1, 1, 1]).expect("auth");
        assert!(validate_auth_id(&key, &at_edge, now).is_ok());
        let past_edge = create_auth_id(&key, now - 120, [2, 2, 2, 2]).expect("auth");
        assert!(validate_auth_id(&key, &past_edge, now).is_ok());
        let too_far = create_auth_id(&key, now + 121, [3, 3, 3, 3]).expect("auth");
        assert!(matches!(
            validate_auth_id(&key, &too_far, now),
            Err(VmessError::TimestampOutOfWindow { .. })
        ));
        let negative = create_auth_id(&key, -1, [4, 4, 4, 4]).expect("auth");
        assert_eq!(
            validate_auth_id(&key, &negative, now),
            Err(VmessError::NegativeTimestamp)
        );
        let wrong_key = [0x5b_u8; 16];
        assert_eq!(
            decode_auth_id(&wrong_key, &at_edge),
            Err(VmessError::InvalidAuthId)
        );

        let sealed = seal_request_header(
            &key,
            &RequestHeader {
                request_body_iv: [1; 16],
                request_body_key: [2; 16],
                response_header: 3,
                option: 0,
                security: VmessSecurity::None,
                command: VmessCommand::Tcp,
                target: Some(Target::new(Host::Ipv4([203, 0, 113, 9].into()), 80)),
            },
            &[],
            now,
            [9, 8, 7, 6],
            [5; 8],
        )
        .expect("sealed");
        for cut in 0..sealed.len() {
            let mut replay = ReplayFilter::new();
            assert!(
                open_request_header(&key, &sealed[..cut], now, &mut replay).is_err(),
                "prefix of {cut} bytes must be refused"
            );
        }
        let mut tampered = sealed.clone();
        tampered[20] ^= 0xff;
        let mut replay = ReplayFilter::new();
        assert!(open_request_header(&key, &tampered, now, &mut replay).is_err());
        assert_eq!(
            replay.len(),
            1,
            "the auth ID was consumed before the corrupt payload failed authentication"
        );

        // A valid auth ID replay after aging past the filter window is pruned, while an
        // immediate replay is refused.
        let mut filter = ReplayFilter::new();
        let auth_id = [0x10_u8; 16];
        assert!(filter.check(&auth_id, now).is_ok());
        assert_eq!(filter.check(&auth_id, now + 1), Err(VmessError::Replay));
        assert_eq!(filter.len(), 1);
        assert!(
            filter
                .check(&[0x11_u8; 16], now + REPLAY_WINDOW_SECS + 1)
                .is_ok()
        );
        assert_eq!(filter.len(), 1, "expired entries are pruned");
    }
}
