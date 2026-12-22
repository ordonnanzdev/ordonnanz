//! Shadowsocks 2022, TCP streams.
//!
//! The session subkey is BLAKE3's key-derivation mode over `psk || salt`; the nonce is a
//! 96-bit little-endian counter that advances once per AEAD operation. A request stream
//! carries a salt, a fixed header, a variable header and then length/payload chunk pairs; a
//! response stream carries a salt and a fixed header that doubles as its first length chunk.
//!
//! Invariants: the salt length is the key length, a timestamp more than 30 seconds from now
//! is a replay, and every chunk is authenticated before its contents are used.

use ordonnanz_core::Target;
use ordonnanz_core::crypto::{self, Aead, AeadAlgorithm, CryptoError};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::address::{self, AddressError};

/// BLAKE3 context string for the session subkey.
pub const SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
/// A request stream starts with this type byte.
pub const HEADER_TYPE_CLIENT: u8 = 0;
/// A response stream starts with this type byte.
pub const HEADER_TYPE_SERVER: u8 = 1;
/// Largest payload chunk the length field can describe.
pub const MAX_PAYLOAD_CHUNK: usize = 0xFFFF;
/// Largest padding the specification allows.
pub const MAX_PADDING: usize = 900;
/// Largest clock difference accepted for a header timestamp, in seconds.
pub const MAX_TIMESTAMP_SKEW: u64 = 30;
/// AEAD tag length for every method.
const TAG_LEN: usize = 16;

/// A Shadowsocks 2022 method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `2022-blake3-aes-128-gcm`, 16-byte key and salt.
    Aes128Gcm,
    /// `2022-blake3-aes-256-gcm`, 32-byte key and salt.
    Aes256Gcm,
    /// `2022-blake3-chacha20-poly1305`, 32-byte key and salt.
    ChaCha20Poly1305,
}

impl Method {
    /// The method name as it appears in a share link.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Aes256Gcm => "2022-blake3-aes-256-gcm",
            Self::ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
        }
    }

    /// Pre-shared key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// Salt length in bytes; Shadowsocks 2022 sets it equal to the key length.
    pub const fn salt_len(self) -> usize {
        self.key_len()
    }

    /// The AEAD this method uses.
    pub const fn algorithm(self) -> AeadAlgorithm {
        match self {
            Self::Aes128Gcm => AeadAlgorithm::Aes128Gcm,
            Self::Aes256Gcm => AeadAlgorithm::Aes256Gcm,
            Self::ChaCha20Poly1305 => AeadAlgorithm::ChaCha20Poly1305,
        }
    }
}

/// Why a Shadowsocks 2022 frame could not be built or read.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Ss2022Error {
    /// The pre-shared key is not the length the method requires.
    #[error("key is {actual} bytes; {method} needs {expected}")]
    InvalidKeyLength {
        /// Method name.
        method: &'static str,
        /// Required length.
        expected: usize,
        /// Supplied length.
        actual: usize,
    },
    /// The salt is not the length the method requires.
    #[error("salt is {actual} bytes; {method} needs {expected}")]
    InvalidSaltLength {
        /// Method name.
        method: &'static str,
        /// Required length.
        expected: usize,
        /// Supplied length.
        actual: usize,
    },
    /// Padding exceeded the 900-byte maximum.
    #[error("padding of {0} bytes exceeds the 900-byte maximum")]
    PaddingTooLong(usize),
    /// The buffer ended inside a frame.
    #[error("frame is truncated")]
    Truncated,
    /// Authentication failed.
    #[error("frame does not authenticate")]
    Decrypt,
    /// The header type or its framing is wrong.
    #[error("frame header is not valid for this stream")]
    InvalidHeader,
    /// The header timestamp is outside the accepted window.
    #[error("header timestamp is more than 30 seconds from now")]
    TimestampReplay,
    /// The address inside the header is invalid.
    #[error("address is invalid: {0}")]
    Address(#[from] AddressError),
    /// The nonce counter ran out; this stream cannot continue.
    #[error("chunk counter is exhausted")]
    CounterExhausted,
}

impl Method {
    fn check_key(self, psk: &[u8]) -> Result<(), Ss2022Error> {
        if psk.len() == self.key_len() {
            return Ok(());
        }
        Err(Ss2022Error::InvalidKeyLength {
            method: self.name(),
            expected: self.key_len(),
            actual: psk.len(),
        })
    }

    fn check_salt(self, salt: &[u8]) -> Result<(), Ss2022Error> {
        if salt.len() == self.salt_len() {
            return Ok(());
        }
        Err(Ss2022Error::InvalidSaltLength {
            method: self.name(),
            expected: self.salt_len(),
            actual: salt.len(),
        })
    }
}

/// Derive the session subkey for one stream.
///
/// # Errors
///
/// Returns [`Ss2022Error::InvalidKeyLength`] or [`Ss2022Error::InvalidSaltLength`] when either
/// input is the wrong size.
pub fn session_subkey(method: Method, psk: &[u8], salt: &[u8]) -> Result<Vec<u8>, Ss2022Error> {
    method.check_key(psk)?;
    method.check_salt(salt)?;

    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    let subkey = crypto::blake3_derive_key(SUBKEY_CONTEXT, &material);
    Ok(subkey[..method.key_len()].to_vec())
}

/// One direction of a TCP stream: an AEAD bound to a subkey and a nonce counter.
struct StreamCipher {
    aead: Aead,
    counter: u64,
}

impl StreamCipher {
    fn new(method: Method, psk: &[u8], salt: &[u8]) -> Result<Self, Ss2022Error> {
        let subkey = session_subkey(method, psk, salt)?;
        let aead = Aead::new(method.algorithm(), &subkey).map_err(map_crypto)?;
        Ok(Self { aead, counter: 0 })
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0_u8; 12];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        nonce
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Ss2022Error> {
        if self.counter == u64::MAX {
            return Err(Ss2022Error::CounterExhausted);
        }
        let nonce = self.nonce();
        self.counter += 1;
        self.aead
            .encrypt(&nonce, &[], plaintext)
            .map_err(map_crypto)
    }

    fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, Ss2022Error> {
        if self.counter == u64::MAX {
            return Err(Ss2022Error::CounterExhausted);
        }
        let nonce = self.nonce();
        self.counter += 1;
        self.aead
            .decrypt(&nonce, &[], ciphertext)
            .map_err(map_crypto)
    }
}

fn map_crypto(error: CryptoError) -> Ss2022Error {
    match error {
        CryptoError::InvalidKeyLength { .. } => Ss2022Error::Decrypt,
        CryptoError::InvalidNonceLength { .. } => Ss2022Error::Decrypt,
        CryptoError::Decrypt => Ss2022Error::Decrypt,
        CryptoError::InvalidOutputLength(_) => Ss2022Error::Decrypt,
    }
}

fn check_timestamp(timestamp: u64, now: u64) -> Result<(), Ss2022Error> {
    if now.abs_diff(timestamp) > MAX_TIMESTAMP_SKEW {
        return Err(Ss2022Error::TimestampReplay);
    }
    Ok(())
}

/// A decoded request stream header and its payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedRequest {
    /// Salt the client used, which the response header must echo.
    pub salt: Vec<u8>,
    /// Timestamp from the fixed header.
    pub timestamp: u64,
    /// Destination the client asked for.
    pub target: Target,
    /// Initial payload plus every following payload chunk.
    pub payload: Vec<u8>,
}

/// A decoded response stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedResponse {
    /// Timestamp from the fixed header.
    pub timestamp: u64,
    /// Every payload chunk, concatenated.
    pub payload: Vec<u8>,
}

/// Build a request stream: salt, fixed header, variable header, then chunk pairs.
///
/// # Errors
///
/// Returns [`Ss2022Error`] for a wrong key or salt length, padding over 900 bytes, or an
/// address that cannot be encoded.
pub fn encode_request(
    method: Method,
    psk: &[u8],
    salt: &[u8],
    timestamp: u64,
    target: &Target,
    padding: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, Ss2022Error> {
    let (mut stream, mut sender, first) =
        TcpSender::start(method, psk, salt, timestamp, target, padding, payload)?;
    for chunk in payload[first..].chunks(MAX_PAYLOAD_CHUNK) {
        stream.extend_from_slice(&sender.seal_chunk(chunk)?);
    }
    Ok(stream)
}

/// Stateful client-side encoder for Shadowsocks 2022 TCP payload chunks.
pub struct TcpSender(StreamCipher);

impl TcpSender {
    /// Encode the request header and return the sender and consumed initial payload length.
    ///
    /// # Errors
    /// Returns a framing or key error when the request cannot be encoded.
    pub fn start(
        method: Method,
        psk: &[u8],
        salt: &[u8],
        timestamp: u64,
        target: &Target,
        padding: &[u8],
        payload: &[u8],
    ) -> Result<(Vec<u8>, Self, usize), Ss2022Error> {
        method.check_key(psk)?;
        method.check_salt(salt)?;
        if padding.len() > MAX_PADDING {
            return Err(Ss2022Error::PaddingTooLong(padding.len()));
        }

        let mut cipher = StreamCipher::new(method, psk, salt)?;

        let mut variable = address::encode(target)?;
        variable.extend_from_slice(&(padding.len() as u16).to_be_bytes());
        variable.extend_from_slice(padding);

        let capacity = MAX_PAYLOAD_CHUNK.saturating_sub(variable.len());
        let first = payload.len().min(capacity);
        variable.extend_from_slice(&payload[..first]);

        let mut fixed = Vec::with_capacity(11);
        fixed.push(HEADER_TYPE_CLIENT);
        fixed.extend_from_slice(&timestamp.to_be_bytes());
        fixed.extend_from_slice(&(variable.len() as u16).to_be_bytes());

        let mut stream = Vec::new();
        stream.extend_from_slice(salt);
        stream.extend_from_slice(&cipher.seal(&fixed)?);
        stream.extend_from_slice(&cipher.seal(&variable)?);

        Ok((stream, Self(cipher), first))
    }

    /// Encode one payload chunk and its authenticated length.
    ///
    /// # Errors
    /// Returns a framing error if the chunk is too large or the cipher cannot continue.
    pub fn seal_chunk(&mut self, data: &[u8]) -> Result<Vec<u8>, Ss2022Error> {
        let length = u16::try_from(data.len()).map_err(|_| Ss2022Error::InvalidHeader)?;
        let mut chunk = self.0.seal(&length.to_be_bytes())?;
        chunk.extend_from_slice(&self.0.seal(data)?);
        Ok(chunk)
    }
}

/// Read a request stream. `now` is the current Unix time in seconds.
///
/// # Errors
///
/// Returns [`Ss2022Error::TimestampReplay`] for a stale header, [`Ss2022Error::Decrypt`] when
/// a chunk does not authenticate, and [`Ss2022Error::Truncated`] for a short buffer.
pub fn decode_request(
    method: Method,
    psk: &[u8],
    stream: &[u8],
    now: u64,
) -> Result<DecodedRequest, Ss2022Error> {
    method.check_key(psk)?;
    let salt_len = method.salt_len();
    if stream.len() < salt_len + 11 + TAG_LEN {
        return Err(Ss2022Error::Truncated);
    }
    let salt = &stream[..salt_len];
    let mut cipher = StreamCipher::new(method, psk, salt)?;
    let mut offset = salt_len;

    let fixed = read_sealed(&mut cipher, stream, &mut offset, 11)?;
    if fixed[0] != HEADER_TYPE_CLIENT {
        return Err(Ss2022Error::InvalidHeader);
    }
    let timestamp = u64::from_be_bytes([
        fixed[1], fixed[2], fixed[3], fixed[4], fixed[5], fixed[6], fixed[7], fixed[8],
    ]);
    check_timestamp(timestamp, now)?;

    let variable_len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
    let variable = read_sealed(&mut cipher, stream, &mut offset, variable_len)?;

    let (target, consumed) = address::decode(&variable)?;
    let padding_start = consumed;
    let padding_bytes = variable
        .get(padding_start..padding_start + 2)
        .ok_or(Ss2022Error::Truncated)?;
    let padding_len = usize::from(u16::from_be_bytes([padding_bytes[0], padding_bytes[1]]));
    let payload_start = padding_start + 2 + padding_len;
    let payload = variable
        .get(payload_start..)
        .ok_or(Ss2022Error::Truncated)?
        .to_vec();

    let mut request = DecodedRequest {
        salt: salt.to_vec(),
        timestamp,
        target,
        payload,
    };
    read_chunks(&mut cipher, stream, &mut offset, &mut request.payload)?;
    Ok(request)
}

/// Build a response stream: salt, fixed header (which is the first length chunk), then chunks.
///
/// # Errors
///
/// Returns [`Ss2022Error`] for a wrong key or salt length, or a payload too large for one
/// header length field.
pub fn encode_response(
    method: Method,
    psk: &[u8],
    salt: &[u8],
    request_salt: &[u8],
    timestamp: u64,
    payload: &[u8],
) -> Result<Vec<u8>, Ss2022Error> {
    method.check_key(psk)?;
    method.check_salt(salt)?;
    method.check_salt(request_salt)?;

    let mut cipher = StreamCipher::new(method, psk, salt)?;
    let first = payload.len().min(MAX_PAYLOAD_CHUNK);

    let mut fixed = Vec::with_capacity(1 + 8 + salt.len() + 2);
    fixed.push(HEADER_TYPE_SERVER);
    fixed.extend_from_slice(&timestamp.to_be_bytes());
    fixed.extend_from_slice(request_salt);
    fixed.extend_from_slice(&(first as u16).to_be_bytes());

    let mut stream = Vec::new();
    stream.extend_from_slice(salt);
    stream.extend_from_slice(&cipher.seal(&fixed)?);
    stream.extend_from_slice(&cipher.seal(&payload[..first])?);

    let mut rest = &payload[first..];
    while !rest.is_empty() {
        let take = rest.len().min(MAX_PAYLOAD_CHUNK);
        let (chunk, tail) = rest.split_at(take);
        stream.extend_from_slice(&cipher.seal(&(take as u16).to_be_bytes())?);
        stream.extend_from_slice(&cipher.seal(chunk)?);
        rest = tail;
    }

    Ok(stream)
}

/// Read a response stream, checking that it answers the request whose salt is `request_salt`.
///
/// # Errors
///
/// Returns [`Ss2022Error::InvalidHeader`] when the response does not echo the request salt,
/// [`Ss2022Error::TimestampReplay`] for a stale header, and [`Ss2022Error::Decrypt`] when a
/// chunk does not authenticate.
pub fn decode_response(
    method: Method,
    psk: &[u8],
    stream: &[u8],
    request_salt: &[u8],
    now: u64,
) -> Result<DecodedResponse, Ss2022Error> {
    method.check_key(psk)?;
    method.check_salt(request_salt)?;
    let salt_len = method.salt_len();
    let fixed_len = 1 + 8 + salt_len + 2;

    if stream.len() < salt_len + fixed_len + TAG_LEN {
        return Err(Ss2022Error::Truncated);
    }
    let salt = &stream[..salt_len];
    let mut cipher = StreamCipher::new(method, psk, salt)?;
    let mut offset = salt_len;

    let fixed = read_sealed(&mut cipher, stream, &mut offset, fixed_len)?;
    let (timestamp, first) = response_fields(&fixed, request_salt, now)?;
    let mut payload = read_sealed(&mut cipher, stream, &mut offset, first)?;
    read_chunks(&mut cipher, stream, &mut offset, &mut payload)?;

    Ok(DecodedResponse { timestamp, payload })
}

fn response_fields(
    fixed: &[u8],
    request_salt: &[u8],
    now: u64,
) -> Result<(u64, usize), Ss2022Error> {
    let salt_len = request_salt.len();
    if fixed[0] != HEADER_TYPE_SERVER {
        return Err(Ss2022Error::InvalidHeader);
    }
    let timestamp = u64::from_be_bytes([
        fixed[1], fixed[2], fixed[3], fixed[4], fixed[5], fixed[6], fixed[7], fixed[8],
    ]);
    check_timestamp(timestamp, now)?;

    if &fixed[9..9 + salt_len] != request_salt {
        return Err(Ss2022Error::InvalidHeader);
    }

    let length_offset = 9 + salt_len;
    let first = usize::from(u16::from_be_bytes([
        fixed[length_offset],
        fixed[length_offset + 1],
    ]));
    Ok((timestamp, first))
}

/// Stateful client-side reader for authenticated Shadowsocks 2022 TCP responses.
pub struct TcpReceiver<R> {
    reader: R,
    cipher: StreamCipher,
    first_length: Option<usize>,
}

impl<R: AsyncRead + Unpin> TcpReceiver<R> {
    /// Read and authenticate the response header before exposing any payload bytes.
    ///
    /// # Errors
    /// Returns an I/O or data error for a truncated, invalid or unauthenticated header.
    pub async fn open(
        mut reader: R,
        method: Method,
        psk: &[u8],
        request_salt: &[u8],
        now: impl FnOnce() -> io::Result<u64>,
    ) -> io::Result<Self> {
        method.check_salt(request_salt).map_err(invalid_stream)?;
        let mut salt = vec![0; method.salt_len()];
        reader.read_exact(&mut salt).await?;
        let mut cipher = StreamCipher::new(method, psk, &salt).map_err(invalid_stream)?;
        let header = read_from(&mut reader, &mut cipher, 11 + salt.len()).await?;
        let (_, first) = response_fields(&header, request_salt, now()?).map_err(invalid_stream)?;
        Ok(Self {
            reader,
            cipher,
            first_length: Some(first),
        })
    }

    /// Read one authenticated chunk, or return `None` at a complete record boundary on EOF.
    ///
    /// # Errors
    /// Returns an I/O or data error if the chunk cannot be read or authenticated.
    pub async fn read_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        let length = if let Some(first) = self.first_length.take() {
            first
        } else {
            let mut sealed_length = [0; 2 + TAG_LEN];
            if self.reader.read(&mut sealed_length[..1]).await? == 0 {
                return Ok(None);
            }
            self.reader.read_exact(&mut sealed_length[1..]).await?;
            let length = self.cipher.open(&sealed_length).map_err(invalid_stream)?;
            usize::from(u16::from_be_bytes([length[0], length[1]]))
        };
        Ok(Some(
            read_from(&mut self.reader, &mut self.cipher, length).await?,
        ))
    }
}

async fn read_from(
    reader: &mut (impl AsyncRead + Unpin),
    cipher: &mut StreamCipher,
    plaintext_len: usize,
) -> io::Result<Vec<u8>> {
    let mut sealed = vec![0; plaintext_len + TAG_LEN];
    reader.read_exact(&mut sealed).await?;
    cipher.open(&sealed).map_err(invalid_stream)
}

fn invalid_stream(error: Ss2022Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn read_chunks(
    cipher: &mut StreamCipher,
    stream: &[u8],
    offset: &mut usize,
    payload: &mut Vec<u8>,
) -> Result<(), Ss2022Error> {
    loop {
        if *offset == stream.len() {
            return Ok(());
        }
        if stream.len() - *offset < 2 + TAG_LEN {
            return Err(Ss2022Error::Truncated);
        }
        let length = read_sealed(cipher, stream, offset, 2)?;
        let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
        let chunk = read_sealed(cipher, stream, offset, length)?;
        payload.extend_from_slice(&chunk);
    }
}

fn read_sealed(
    cipher: &mut StreamCipher,
    stream: &[u8],
    offset: &mut usize,
    plaintext_len: usize,
) -> Result<Vec<u8>, Ss2022Error> {
    let total = plaintext_len
        .checked_add(TAG_LEN)
        .ok_or(Ss2022Error::Truncated)?;
    let end = offset.checked_add(total).ok_or(Ss2022Error::Truncated)?;
    let slice = stream.get(*offset..end).ok_or(Ss2022Error::Truncated)?;
    *offset = end;
    cipher.open(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_core::Host;

    const PSK_128: [u8; 16] = [0x11; 16];
    const PSK_256: [u8; 32] = [0x22; 32];
    const SALT: [u8; 16] = [0x33; 16];
    const SALT_256: [u8; 32] = [0x44; 32];
    const NOW: u64 = 1_700_000_000;

    fn target() -> Target {
        Target::new(Host::Domain("example.com".to_string()), 443)
    }

    #[test]
    fn method_lengths_match_the_specification() {
        assert_eq!(Method::Aes128Gcm.key_len(), 16);
        assert_eq!(Method::Aes256Gcm.key_len(), 32);
        assert_eq!(Method::ChaCha20Poly1305.key_len(), 32);
        assert_eq!(Method::Aes128Gcm.salt_len(), 16);
        assert_eq!(Method::Aes256Gcm.salt_len(), 32);
    }

    #[test]
    fn a_request_round_trips_with_target_and_payload() {
        for (method, psk, salt) in [
            (Method::Aes128Gcm, &PSK_128[..], &SALT[..]),
            (Method::Aes256Gcm, &PSK_256[..], &SALT_256[..]),
            (Method::ChaCha20Poly1305, &PSK_256[..], &SALT_256[..]),
        ] {
            let stream = encode_request(method, psk, salt, NOW, &target(), b"padding", b"hello")
                .expect("request encodes");
            assert_eq!(&stream[..salt.len()], salt);

            let decoded = decode_request(method, psk, &stream, NOW).expect("request decodes");
            assert_eq!(decoded.target, target());
            assert_eq!(decoded.payload, b"hello");
            assert_eq!(decoded.timestamp, NOW);
            assert_eq!(decoded.salt, salt);
        }
    }

    #[test]
    fn a_large_payload_is_split_into_chunks() {
        let payload = vec![0xAB_u8; 70_000];
        let stream = encode_request(
            Method::Aes128Gcm,
            &PSK_128,
            &SALT,
            NOW,
            &target(),
            b"",
            &payload,
        )
        .expect("request encodes");
        let decoded =
            decode_request(Method::Aes128Gcm, &PSK_128, &stream, NOW).expect("request decodes");
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn a_response_round_trips_and_must_echo_the_request_salt() {
        let response_salt = [0x55_u8; 16];
        let stream = encode_response(
            Method::Aes128Gcm,
            &PSK_128,
            &response_salt,
            &SALT,
            NOW,
            b"world",
        )
        .expect("response encodes");
        let decoded =
            decode_response(Method::Aes128Gcm, &PSK_128, &stream, &SALT, NOW).expect("decodes");
        assert_eq!(decoded.payload, b"world");

        let error = decode_response(Method::Aes128Gcm, &PSK_128, &stream, &[0x66_u8; 16], NOW)
            .expect_err("the request salt does not match");
        assert_eq!(error, Ss2022Error::InvalidHeader);
    }

    #[test]
    fn a_tampered_frame_or_wrong_key_is_refused() {
        let stream = encode_request(
            Method::Aes128Gcm,
            &PSK_128,
            &SALT,
            NOW,
            &target(),
            b"",
            b"payload",
        )
        .expect("request encodes");

        let mut tampered = stream.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            decode_request(Method::Aes128Gcm, &PSK_128, &tampered, NOW),
            Err(Ss2022Error::Decrypt)
        );

        assert_eq!(
            decode_request(Method::Aes128Gcm, &[0x77_u8; 16], &stream, NOW),
            Err(Ss2022Error::Decrypt)
        );
    }

    #[test]
    fn a_stale_or_future_timestamp_is_a_replay() {
        let stream = encode_request(Method::Aes128Gcm, &PSK_128, &SALT, NOW, &target(), b"", b"")
            .expect("request encodes");

        assert_eq!(
            decode_request(
                Method::Aes128Gcm,
                &PSK_128,
                &stream,
                NOW + MAX_TIMESTAMP_SKEW + 1
            ),
            Err(Ss2022Error::TimestampReplay)
        );
        decode_request(
            Method::Aes128Gcm,
            &PSK_128,
            &stream,
            NOW + MAX_TIMESTAMP_SKEW,
        )
        .expect("the edge of the window is accepted");
    }

    #[test]
    fn a_truncated_stream_is_refused_without_panicking() {
        let stream = encode_request(
            Method::Aes128Gcm,
            &PSK_128,
            &SALT,
            NOW,
            &target(),
            b"",
            b"payload",
        )
        .expect("request encodes");

        for cut in 0..stream.len() {
            let result = decode_request(Method::Aes128Gcm, &PSK_128, &stream[..cut], NOW);
            assert!(result.is_err(), "cut at {cut} must not succeed");
        }
    }

    #[test]
    fn wrong_key_and_salt_lengths_are_errors() {
        assert!(matches!(
            session_subkey(Method::Aes128Gcm, &PSK_256, &SALT),
            Err(Ss2022Error::InvalidKeyLength { .. })
        ));
        assert!(matches!(
            session_subkey(Method::Aes256Gcm, &PSK_256, &SALT),
            Err(Ss2022Error::InvalidSaltLength { .. })
        ));
    }

    #[test]
    fn padding_over_the_limit_is_refused() {
        let error = encode_request(
            Method::Aes128Gcm,
            &PSK_128,
            &SALT,
            NOW,
            &target(),
            &vec![0_u8; MAX_PADDING + 1],
            b"",
        )
        .expect_err("padding is too long");
        assert_eq!(error, Ss2022Error::PaddingTooLong(MAX_PADDING + 1));
    }
}
/// A decoded client-to-server datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedDatagram {
    /// Session the packet belongs to.
    pub session_id: [u8; 8],
    /// Per-session packet counter.
    pub packet_id: u64,
    /// Header timestamp.
    pub timestamp: u64,
    /// Destination the client asked for.
    pub target: Target,
    /// Datagram payload.
    pub payload: Vec<u8>,
}

/// The separate header of a UDP packet, AES-encrypted as one block.
pub const UDP_HEADER_LEN: usize = 16;

fn aes_header(
    psk: &[u8],
    block: &mut [u8; UDP_HEADER_LEN],
    encrypt: bool,
) -> Result<(), Ss2022Error> {
    use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

    match psk.len() {
        16 => {
            let cipher =
                aes::Aes128::new_from_slice(psk).map_err(|_| Ss2022Error::InvalidKeyLength {
                    method: "aes-128",
                    expected: 16,
                    actual: psk.len(),
                })?;
            let mut cipher_block = aes::Block::from(*block);
            if encrypt {
                cipher.encrypt_block(&mut cipher_block);
            } else {
                cipher.decrypt_block(&mut cipher_block);
            }
            block.copy_from_slice(&cipher_block);
            Ok(())
        }
        32 => {
            let cipher =
                aes::Aes256::new_from_slice(psk).map_err(|_| Ss2022Error::InvalidKeyLength {
                    method: "aes-256",
                    expected: 32,
                    actual: psk.len(),
                })?;
            let mut cipher_block = aes::Block::from(*block);
            if encrypt {
                cipher.encrypt_block(&mut cipher_block);
            } else {
                cipher.decrypt_block(&mut cipher_block);
            }
            block.copy_from_slice(&cipher_block);
            Ok(())
        }
        actual => Err(Ss2022Error::InvalidKeyLength {
            method: "aes-block",
            expected: 16,
            actual,
        }),
    }
}

/// The fields that make up one client-to-server datagram header.
pub struct DatagramHeader<'a> {
    /// Method that selects the AEAD and the key length.
    pub method: Method,
    /// Pre-shared key.
    pub psk: &'a [u8],
    /// Session the packet belongs to; also salts the subkey.
    pub session_id: [u8; 8],
    /// Per-session packet counter.
    pub packet_id: u64,
    /// Header timestamp in Unix seconds.
    pub timestamp: u64,
}

/// Build a client-to-server UDP packet.
///
/// # Errors
///
/// Returns [`Ss2022Error`] for a wrong key length, padding over 900 bytes, or an address that
/// cannot be encoded.
pub fn encode_datagram(
    context: &DatagramHeader<'_>,
    target: &Target,
    padding: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, Ss2022Error> {
    let DatagramHeader {
        method,
        psk,
        session_id,
        packet_id,
        timestamp,
    } = *context;
    method.check_key(psk)?;
    if padding.len() > MAX_PADDING {
        return Err(Ss2022Error::PaddingTooLong(padding.len()));
    }

    let mut header = [0_u8; UDP_HEADER_LEN];
    header[..8].copy_from_slice(&session_id);
    header[8..].copy_from_slice(&packet_id.to_be_bytes());

    let mut body = Vec::with_capacity(1 + 8 + 2 + padding.len() + 32 + payload.len());
    body.push(HEADER_TYPE_CLIENT);
    body.extend_from_slice(&timestamp.to_be_bytes());
    body.extend_from_slice(&(padding.len() as u16).to_be_bytes());
    body.extend_from_slice(padding);
    body.extend_from_slice(&address::encode(target)?);
    body.extend_from_slice(payload);

    let mut subkey_material = Vec::with_capacity(psk.len() + 8);
    subkey_material.extend_from_slice(psk);
    subkey_material.extend_from_slice(&session_id);
    let subkey = crypto::blake3_derive_key(SUBKEY_CONTEXT, &subkey_material);
    let aead = Aead::new(method.algorithm(), &subkey[..method.key_len()]).map_err(map_crypto)?;

    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&header[4..16]);
    let sealed = aead.encrypt(&nonce, &[], &body).map_err(map_crypto)?;

    aes_header(psk, &mut header, true)?;

    let mut packet = Vec::with_capacity(UDP_HEADER_LEN + sealed.len());
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&sealed);
    Ok(packet)
}

/// Read a client-to-server UDP packet. `now` is the current Unix time in seconds.
///
/// # Errors
///
/// Returns [`Ss2022Error::Truncated`] for a short packet,
/// [`Ss2022Error::TimestampReplay`] for a stale header and [`Ss2022Error::Decrypt`] when the
/// body does not authenticate.
pub fn decode_datagram(
    method: Method,
    psk: &[u8],
    packet: &[u8],
    now: u64,
) -> Result<DecodedDatagram, Ss2022Error> {
    method.check_key(psk)?;
    if packet.len() < UDP_HEADER_LEN + 1 + 8 + 2 + 2 + 2 + TAG_LEN {
        return Err(Ss2022Error::Truncated);
    }

    let mut header = [0_u8; UDP_HEADER_LEN];
    header.copy_from_slice(&packet[..UDP_HEADER_LEN]);
    aes_header(psk, &mut header, false)?;

    let mut session_id = [0_u8; 8];
    session_id.copy_from_slice(&header[..8]);
    let packet_id = u64::from_be_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15],
    ]);

    let mut subkey_material = Vec::with_capacity(psk.len() + 8);
    subkey_material.extend_from_slice(psk);
    subkey_material.extend_from_slice(&session_id);
    let subkey = crypto::blake3_derive_key(SUBKEY_CONTEXT, &subkey_material);
    let aead = Aead::new(method.algorithm(), &subkey[..method.key_len()]).map_err(map_crypto)?;

    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&header[4..16]);
    let body = aead
        .decrypt(&nonce, &[], &packet[UDP_HEADER_LEN..])
        .map_err(map_crypto)?;

    let kind = *body.first().ok_or(Ss2022Error::Truncated)?;
    if kind != HEADER_TYPE_CLIENT {
        return Err(Ss2022Error::InvalidHeader);
    }
    let timestamp_bytes = body.get(1..9).ok_or(Ss2022Error::Truncated)?;
    let timestamp = u64::from_be_bytes([
        timestamp_bytes[0],
        timestamp_bytes[1],
        timestamp_bytes[2],
        timestamp_bytes[3],
        timestamp_bytes[4],
        timestamp_bytes[5],
        timestamp_bytes[6],
        timestamp_bytes[7],
    ]);
    check_timestamp(timestamp, now)?;

    let padding_bytes = body.get(9..11).ok_or(Ss2022Error::Truncated)?;
    let padding_len = usize::from(u16::from_be_bytes([padding_bytes[0], padding_bytes[1]]));
    let address_start = 11 + padding_len;
    let address = body.get(address_start..).ok_or(Ss2022Error::Truncated)?;
    let (target, consumed) = address::decode(address)?;
    let payload = address
        .get(consumed..)
        .ok_or(Ss2022Error::Truncated)?
        .to_vec();

    Ok(DecodedDatagram {
        session_id,
        packet_id,
        timestamp,
        target,
        payload,
    })
}

/// The fields that make up one server-to-client datagram header.
pub struct ServerDatagramHeader<'a> {
    /// Method that selects the AEAD and the key length.
    pub method: Method,
    /// Pre-shared key.
    pub psk: &'a [u8],
    /// Server session id; also salts the response subkey and authenticates the header.
    pub server_session_id: [u8; 8],
    /// Client session id echoed so the client can match the association.
    pub client_session_id: [u8; 8],
    /// Per-session packet counter.
    pub packet_id: u64,
    /// Header timestamp in Unix seconds.
    pub timestamp: u64,
}

/// A decoded server-to-client datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedServerDatagram {
    /// Server session id from the packet header.
    pub server_session_id: [u8; 8],
    /// Client session id echoed by the server.
    pub client_session_id: [u8; 8],
    /// Per-session packet counter.
    pub packet_id: u64,
    /// Header timestamp.
    pub timestamp: u64,
    /// Source address the server reported for the reply.
    pub target: Target,
    /// Datagram payload.
    pub payload: Vec<u8>,
}

/// Build a server-to-client UDP packet.
///
/// # Errors
///
/// Returns [`Ss2022Error`] for a wrong key length, padding over 900 bytes, or an address that
/// cannot be encoded.
pub fn encode_server_datagram(
    context: &ServerDatagramHeader<'_>,
    target: &Target,
    padding: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, Ss2022Error> {
    let ServerDatagramHeader {
        method,
        psk,
        server_session_id,
        client_session_id,
        packet_id,
        timestamp,
    } = *context;
    method.check_key(psk)?;
    if padding.len() > MAX_PADDING {
        return Err(Ss2022Error::PaddingTooLong(padding.len()));
    }

    let mut header = [0_u8; UDP_HEADER_LEN];
    header[..8].copy_from_slice(&server_session_id);
    header[8..].copy_from_slice(&packet_id.to_be_bytes());

    let mut body = Vec::with_capacity(1 + 8 + 8 + 2 + padding.len() + 32 + payload.len());
    body.push(HEADER_TYPE_SERVER);
    body.extend_from_slice(&timestamp.to_be_bytes());
    body.extend_from_slice(&client_session_id);
    body.extend_from_slice(&(padding.len() as u16).to_be_bytes());
    body.extend_from_slice(padding);
    body.extend_from_slice(&address::encode(target)?);
    body.extend_from_slice(payload);

    let mut subkey_material = Vec::with_capacity(psk.len() + 8);
    subkey_material.extend_from_slice(psk);
    subkey_material.extend_from_slice(&server_session_id);
    let subkey = crypto::blake3_derive_key(SUBKEY_CONTEXT, &subkey_material);
    let aead = Aead::new(method.algorithm(), &subkey[..method.key_len()]).map_err(map_crypto)?;

    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&header[4..16]);
    let sealed = aead.encrypt(&nonce, &[], &body).map_err(map_crypto)?;

    aes_header(psk, &mut header, true)?;

    let mut packet = Vec::with_capacity(UDP_HEADER_LEN + sealed.len());
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&sealed);
    Ok(packet)
}

/// Read a server-to-client UDP packet. `now` is the current Unix time in seconds.
///
/// # Errors
///
/// Returns [`Ss2022Error::Truncated`] for a short packet,
/// [`Ss2022Error::TimestampReplay`] for a stale header and [`Ss2022Error::Decrypt`] when the
/// body does not authenticate.
pub fn decode_server_datagram(
    method: Method,
    psk: &[u8],
    packet: &[u8],
    now: u64,
) -> Result<DecodedServerDatagram, Ss2022Error> {
    method.check_key(psk)?;
    if packet.len() < UDP_HEADER_LEN + 1 + 8 + 8 + 2 + 2 + 2 + TAG_LEN {
        return Err(Ss2022Error::Truncated);
    }

    let mut header = [0_u8; UDP_HEADER_LEN];
    header.copy_from_slice(&packet[..UDP_HEADER_LEN]);
    aes_header(psk, &mut header, false)?;

    let mut server_session_id = [0_u8; 8];
    server_session_id.copy_from_slice(&header[..8]);
    let packet_id = u64::from_be_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15],
    ]);

    let mut subkey_material = Vec::with_capacity(psk.len() + 8);
    subkey_material.extend_from_slice(psk);
    subkey_material.extend_from_slice(&server_session_id);
    let subkey = crypto::blake3_derive_key(SUBKEY_CONTEXT, &subkey_material);
    let aead = Aead::new(method.algorithm(), &subkey[..method.key_len()]).map_err(map_crypto)?;

    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&header[4..16]);
    let body = aead
        .decrypt(&nonce, &[], &packet[UDP_HEADER_LEN..])
        .map_err(map_crypto)?;

    let kind = *body.first().ok_or(Ss2022Error::Truncated)?;
    if kind != HEADER_TYPE_SERVER {
        return Err(Ss2022Error::InvalidHeader);
    }
    let timestamp_bytes = body.get(1..9).ok_or(Ss2022Error::Truncated)?;
    let timestamp = u64::from_be_bytes([
        timestamp_bytes[0],
        timestamp_bytes[1],
        timestamp_bytes[2],
        timestamp_bytes[3],
        timestamp_bytes[4],
        timestamp_bytes[5],
        timestamp_bytes[6],
        timestamp_bytes[7],
    ]);
    check_timestamp(timestamp, now)?;
    let client_bytes = body.get(9..17).ok_or(Ss2022Error::Truncated)?;
    let mut client_session_id = [0_u8; 8];
    client_session_id.copy_from_slice(client_bytes);
    let padding_bytes = body.get(17..19).ok_or(Ss2022Error::Truncated)?;
    let padding_len = usize::from(u16::from_be_bytes([padding_bytes[0], padding_bytes[1]]));
    let address_start = 19 + padding_len;
    let address = body.get(address_start..).ok_or(Ss2022Error::Truncated)?;
    let (target, consumed) = address::decode(address)?;
    let payload = address
        .get(consumed..)
        .ok_or(Ss2022Error::Truncated)?
        .to_vec();

    Ok(DecodedServerDatagram {
        server_session_id,
        client_session_id,
        packet_id,
        timestamp,
        target,
        payload,
    })
}
#[cfg(test)]
mod udp_tests {
    use super::*;
    use ordonnanz_core::Host;

    const PSK: [u8; 16] = [0x11; 16];
    const SESSION: [u8; 8] = [0x99; 8];
    const NOW: u64 = 1_700_000_000;

    fn target() -> Target {
        Target::new(Host::Ipv4("198.51.100.7".parse().expect("fixture")), 53)
    }

    #[test]
    fn a_datagram_round_trips() {
        let packet = encode_datagram(
            &DatagramHeader {
                method: Method::Aes128Gcm,
                psk: &PSK,
                session_id: SESSION,
                packet_id: 42,
                timestamp: NOW,
            },
            &target(),
            b"",
            b"question",
        )
        .expect("packet encodes");
        // header + type + timestamp + padding length + IPv4 address + payload + tag
        assert_eq!(packet.len(), UDP_HEADER_LEN + 1 + 8 + 2 + 7 + 8 + TAG_LEN);

        let decoded = decode_datagram(Method::Aes128Gcm, &PSK, &packet, NOW).expect("decodes");
        assert_eq!(decoded.session_id, SESSION);
        assert_eq!(decoded.packet_id, 42);
        assert_eq!(decoded.target, target());
        assert_eq!(decoded.payload, b"question");
    }

    #[test]
    fn the_separate_header_is_not_the_plaintext_header() {
        let packet = encode_datagram(
            &DatagramHeader {
                method: Method::Aes128Gcm,
                psk: &PSK,
                session_id: SESSION,
                packet_id: 1,
                timestamp: NOW,
            },
            &target(),
            b"",
            b"",
        )
        .expect("packet encodes");
        assert_ne!(&packet[..8], &SESSION);
    }

    #[test]
    fn a_tampered_or_truncated_datagram_is_refused() {
        let mut packet = encode_datagram(
            &DatagramHeader {
                method: Method::Aes128Gcm,
                psk: &PSK,
                session_id: SESSION,
                packet_id: 7,
                timestamp: NOW,
            },
            &target(),
            b"",
            b"payload",
        )
        .expect("packet encodes");

        let mut tampered = packet.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            decode_datagram(Method::Aes128Gcm, &PSK, &tampered, NOW),
            Err(Ss2022Error::Decrypt)
        );

        for cut in 0..packet.len() {
            assert!(
                decode_datagram(Method::Aes128Gcm, &PSK, &packet[..cut], NOW).is_err(),
                "cut at {cut} must not succeed"
            );
        }

        packet[0] ^= 0x01;
        assert!(decode_datagram(Method::Aes128Gcm, &PSK, &packet, NOW).is_err());
    }
}
