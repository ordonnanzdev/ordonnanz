//! WireGuard: message layouts, the Noise IK handshake and the transport session.
//!
//! Everything here follows the WireGuard whitepaper: `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`
//! with the published construction and identifier strings, four message types, and a
//! separate MAC1 over each handshake message. The transcript is a running BLAKE2s hash, and
//! every key is derived with HMAC-BLAKE2s, never SHA-2.
//!
//! Invariants: a message is length-checked before it is parsed, MAC1 is verified before any
//! key is touched, a replayed timestamp or transport counter is refused, and no error
//! message contains key material.

use ordonnanz_core::crypto::{self, Aead, AeadAlgorithm, HashAlgorithm};
use x25519_dalek::{PublicKey, StaticSecret};

/// Noise construction string.
pub const CONSTRUCTION: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// WireGuard's handshake identifier.
pub const IDENTIFIER: &str = "WireGuard v1 zx2c4 Jason@zx2c4.com";
/// Label that precedes the responder public key in the MAC1 key.
pub const MAC1_LABEL: &[u8; 8] = b"mac1----";
/// Label that precedes the responder public key in the cookie key.
pub const COOKIE_LABEL: &[u8; 8] = b"cookie--";

/// Length of a handshake initiation message.
pub const INITIATION_LEN: usize = 148;
/// Length of a handshake response message.
pub const RESPONSE_LEN: usize = 92;
/// Length of a cookie reply message.
pub const COOKIE_REPLY_LEN: usize = 64;
/// Length of a transport message header.
pub const TRANSPORT_HEADER_LEN: usize = 16;
/// Offset of MAC1 in a handshake initiation.
pub const INITIATION_MAC1_OFFSET: usize = 116;
/// Offset of MAC1 in a handshake response.
pub const RESPONSE_MAC1_OFFSET: usize = 60;

/// Why a WireGuard message or handshake step failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WireGuardError {
    /// The buffer is not the length this message type requires.
    #[error("message is {actual} bytes; {expected} are required")]
    InvalidLength {
        /// Required length.
        expected: usize,
        /// Supplied length.
        actual: usize,
    },
    /// The first four bytes are not a known message type.
    #[error("unknown message type {0}")]
    UnknownType(u32),
    /// MAC1 did not verify, so the message is not from a peer that knows our public key.
    #[error("MAC1 does not verify")]
    Mac1Mismatch,
    /// The receiver index does not name a handshake or session this side owns.
    #[error("message is addressed to index {0}, which this side does not own")]
    WrongReceiver(u32),
    /// Handshake authentication failed.
    #[error("handshake decryption failed")]
    Decrypt,
    /// The decrypted timestamp is not newer than the last accepted one.
    #[error("timestamp is replayed")]
    TimestampReplay,
    /// The transport counter was already seen, or fell outside the window.
    #[error("transport counter is replayed or outside the window")]
    Replay,
    /// The send counter reached its end; the session must rekey.
    #[error("transport counter space is exhausted; rekey")]
    CounterExhausted,
    /// A Diffie-Hellman result was all zeros, which means a low-order public key.
    #[error("peer public key produces an all-zero shared secret")]
    LowOrderPoint,
}

/// A long-term X25519 key pair.
pub struct StaticKeyPair {
    secret: StaticSecret,
    public: PublicKey,
}

impl StaticKeyPair {
    /// Build a pair from a private key. X25519 clamps the scalar, so any 32 bytes are a key.
    pub fn from_private(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// The public key peers pin.
    pub fn public_key(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }

    fn diffie_hellman(&self, peer: &[u8; 32]) -> Result<[u8; 32], WireGuardError> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer));
        let bytes = *shared.as_bytes();
        // X25519 on a low-order point yields zero; WireGuard refuses that key rather than
        // deriving a session anyone can decrypt.
        if bytes == [0_u8; 32] {
            return Err(WireGuardError::LowOrderPoint);
        }
        Ok(bytes)
    }
}

impl std::fmt::Debug for StaticKeyPair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StaticKeyPair")
            .field("public", &self.public_key())
            .finish_non_exhaustive()
    }
}

/// A handshake initiation message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Initiation {
    /// Sender index the response must address.
    pub sender: u32,
    /// Ephemeral public key.
    pub ephemeral: [u8; 32],
    /// Encrypted static public key of the initiator.
    pub encrypted_static: [u8; 48],
    /// Encrypted TAI64N timestamp.
    pub encrypted_timestamp: [u8; 28],
    /// MAC1 keyed by our public key.
    pub mac1: [u8; 16],
    /// MAC2, all zeros unless a cookie was received.
    pub mac2: [u8; 16],
}

impl Initiation {
    /// The bytes MAC1 covers: everything before it.
    pub fn authenticated_prefix(&self) -> [u8; INITIATION_MAC1_OFFSET] {
        let mut bytes = [0_u8; INITIATION_MAC1_OFFSET];
        bytes[0..4].copy_from_slice(&1_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.sender.to_le_bytes());
        bytes[8..40].copy_from_slice(&self.ephemeral);
        bytes[40..88].copy_from_slice(&self.encrypted_static);
        bytes[88..116].copy_from_slice(&self.encrypted_timestamp);
        bytes
    }

    /// Encode the message.
    pub fn encode(&self) -> [u8; INITIATION_LEN] {
        let mut bytes = [0_u8; INITIATION_LEN];
        bytes[..INITIATION_MAC1_OFFSET].copy_from_slice(&self.authenticated_prefix());
        bytes[INITIATION_MAC1_OFFSET..INITIATION_MAC1_OFFSET + 16].copy_from_slice(&self.mac1);
        bytes[INITIATION_MAC1_OFFSET + 16..].copy_from_slice(&self.mac2);
        bytes
    }

    /// Decode a message.
    ///
    /// # Errors
    ///
    /// Returns [`WireGuardError::InvalidLength`] for any length but 148 and
    /// [`WireGuardError::UnknownType`] when the type field is wrong.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireGuardError> {
        if bytes.len() != INITIATION_LEN {
            return Err(WireGuardError::InvalidLength {
                expected: INITIATION_LEN,
                actual: bytes.len(),
            });
        }
        let message_type = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if message_type != 1 {
            return Err(WireGuardError::UnknownType(message_type));
        }

        let mut sender = [0_u8; 4];
        sender.copy_from_slice(&bytes[4..8]);
        let mut message = Self {
            sender: u32::from_le_bytes(sender),
            ephemeral: [0; 32],
            encrypted_static: [0; 48],
            encrypted_timestamp: [0; 28],
            mac1: [0; 16],
            mac2: [0; 16],
        };
        message.ephemeral.copy_from_slice(&bytes[8..40]);
        message.encrypted_static.copy_from_slice(&bytes[40..88]);
        message.encrypted_timestamp.copy_from_slice(&bytes[88..116]);
        message
            .mac1
            .copy_from_slice(&bytes[INITIATION_MAC1_OFFSET..INITIATION_MAC1_OFFSET + 16]);
        message
            .mac2
            .copy_from_slice(&bytes[INITIATION_MAC1_OFFSET + 16..]);
        Ok(message)
    }
}

/// A handshake response message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Sender index of the responder.
    pub sender: u32,
    /// Receiver index of the initiator.
    pub receiver: u32,
    /// Ephemeral public key of the responder.
    pub ephemeral: [u8; 32],
    /// Encrypted empty payload, which proves the keys agree.
    pub empty: [u8; 16],
    /// MAC1 keyed by the initiator's public key.
    pub mac1: [u8; 16],
    /// MAC2, all zeros unless a cookie was received.
    pub mac2: [u8; 16],
}

impl Response {
    /// The bytes MAC1 covers.
    pub fn authenticated_prefix(&self) -> [u8; RESPONSE_MAC1_OFFSET] {
        let mut bytes = [0_u8; RESPONSE_MAC1_OFFSET];
        bytes[0..4].copy_from_slice(&2_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.sender.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.receiver.to_le_bytes());
        bytes[12..44].copy_from_slice(&self.ephemeral);
        bytes[44..60].copy_from_slice(&self.empty);
        bytes
    }

    /// Encode the message.
    pub fn encode(&self) -> [u8; RESPONSE_LEN] {
        let mut bytes = [0_u8; RESPONSE_LEN];
        bytes[..RESPONSE_MAC1_OFFSET].copy_from_slice(&self.authenticated_prefix());
        bytes[RESPONSE_MAC1_OFFSET..RESPONSE_MAC1_OFFSET + 16].copy_from_slice(&self.mac1);
        bytes[RESPONSE_MAC1_OFFSET + 16..].copy_from_slice(&self.mac2);
        bytes
    }

    /// Decode a message.
    ///
    /// # Errors
    ///
    /// Returns [`WireGuardError::InvalidLength`] for any length but 92 and
    /// [`WireGuardError::UnknownType`] when the type field is wrong.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireGuardError> {
        if bytes.len() != RESPONSE_LEN {
            return Err(WireGuardError::InvalidLength {
                expected: RESPONSE_LEN,
                actual: bytes.len(),
            });
        }
        let message_type = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if message_type != 2 {
            return Err(WireGuardError::UnknownType(message_type));
        }

        let mut sender = [0_u8; 4];
        sender.copy_from_slice(&bytes[4..8]);
        let mut receiver = [0_u8; 4];
        receiver.copy_from_slice(&bytes[8..12]);

        let mut message = Self {
            sender: u32::from_le_bytes(sender),
            receiver: u32::from_le_bytes(receiver),
            ephemeral: [0; 32],
            empty: [0; 16],
            mac1: [0; 16],
            mac2: [0; 16],
        };
        message.ephemeral.copy_from_slice(&bytes[12..44]);
        message.empty.copy_from_slice(&bytes[44..60]);
        message
            .mac1
            .copy_from_slice(&bytes[RESPONSE_MAC1_OFFSET..RESPONSE_MAC1_OFFSET + 16]);
        message
            .mac2
            .copy_from_slice(&bytes[RESPONSE_MAC1_OFFSET + 16..]);
        Ok(message)
    }
}

/// A cookie reply, the answer to a handshake under load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieReply {
    /// Receiver index of the peer's handshake message.
    pub receiver: u32,
    /// XChaCha20-Poly1305 nonce.
    pub nonce: [u8; 24],
    /// Encrypted 16-byte cookie plus tag.
    pub encrypted_cookie: [u8; 32],
}

impl CookieReply {
    /// Encode the message.
    pub fn encode(&self) -> [u8; COOKIE_REPLY_LEN] {
        let mut bytes = [0_u8; COOKIE_REPLY_LEN];
        bytes[0..4].copy_from_slice(&3_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.receiver.to_le_bytes());
        bytes[8..32].copy_from_slice(&self.nonce);
        bytes[32..64].copy_from_slice(&self.encrypted_cookie);
        bytes
    }

    /// Decode a message.
    ///
    /// # Errors
    ///
    /// Returns [`WireGuardError::InvalidLength`] for any length but 64 and
    /// [`WireGuardError::UnknownType`] when the type field is wrong.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireGuardError> {
        if bytes.len() != COOKIE_REPLY_LEN {
            return Err(WireGuardError::InvalidLength {
                expected: COOKIE_REPLY_LEN,
                actual: bytes.len(),
            });
        }
        let message_type = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if message_type != 3 {
            return Err(WireGuardError::UnknownType(message_type));
        }
        let mut receiver = [0_u8; 4];
        receiver.copy_from_slice(&bytes[4..8]);

        let mut message = Self {
            receiver: u32::from_le_bytes(receiver),
            nonce: [0; 24],
            encrypted_cookie: [0; 32],
        };
        message.nonce.copy_from_slice(&bytes[8..32]);
        message.encrypted_cookie.copy_from_slice(&bytes[32..64]);
        Ok(message)
    }
}

/// A transport data message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportMessage {
    /// Receiver index of the session.
    pub receiver: u32,
    /// Counter used as the nonce.
    pub counter: u64,
    /// Ciphertext followed by the 16-byte tag.
    pub payload: Vec<u8>,
}

impl TransportMessage {
    /// Encode the message.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(TRANSPORT_HEADER_LEN + self.payload.len());
        bytes.extend_from_slice(&4_u32.to_le_bytes());
        bytes.extend_from_slice(&self.receiver.to_le_bytes());
        bytes.extend_from_slice(&self.counter.to_le_bytes());
        bytes.extend_from_slice(&self.payload);
        bytes
    }

    /// Decode a message.
    ///
    /// # Errors
    ///
    /// Returns [`WireGuardError::InvalidLength`] when the buffer is shorter than a keepalive
    /// and [`WireGuardError::UnknownType`] when the type field is wrong.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireGuardError> {
        if bytes.len() < TRANSPORT_HEADER_LEN + 16 {
            return Err(WireGuardError::InvalidLength {
                expected: TRANSPORT_HEADER_LEN + 16,
                actual: bytes.len(),
            });
        }
        let message_type = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if message_type != 4 {
            return Err(WireGuardError::UnknownType(message_type));
        }
        let mut receiver = [0_u8; 4];
        receiver.copy_from_slice(&bytes[4..8]);
        let mut counter = [0_u8; 8];
        counter.copy_from_slice(&bytes[8..16]);

        Ok(Self {
            receiver: u32::from_le_bytes(receiver),
            counter: u64::from_le_bytes(counter),
            payload: bytes[TRANSPORT_HEADER_LEN..].to_vec(),
        })
    }
}

/// The MAC1 key for a peer's public key: `BLAKE2s("mac1----" || public key)`.
pub fn mac1_key(public_key: &[u8; 32]) -> [u8; 32] {
    let mut material = Vec::with_capacity(MAC1_LABEL.len() + 32);
    material.extend_from_slice(MAC1_LABEL);
    material.extend_from_slice(public_key);
    let digest = crypto::hash(HashAlgorithm::Blake2s, &material);
    let mut key = [0_u8; 32];
    key.copy_from_slice(&digest);
    key
}

/// Compute MAC1 over a handshake message prefix.
pub fn mac1(public_key: &[u8; 32], prefix: &[u8]) -> [u8; 16] {
    crypto::keyed_blake2s_128(&mac1_key(public_key), prefix).unwrap_or([0_u8; 16])
}

fn to32(bytes: &[u8]) -> [u8; 32] {
    let mut array = [0_u8; 32];
    let length = bytes.len().min(32);
    array[..length].copy_from_slice(&bytes[..length]);
    array
}

/// The running transcript: a chaining key and a hash.
struct SymmetricState {
    chaining_key: [u8; 32],
    hash: [u8; 32],
    key: [u8; 32],
}

impl SymmetricState {
    fn new() -> Self {
        let construction = crypto::hash(HashAlgorithm::Blake2s, CONSTRUCTION.as_bytes());
        let mut labelled = construction.clone();
        labelled.extend_from_slice(IDENTIFIER.as_bytes());
        let hash = to32(&crypto::hash(HashAlgorithm::Blake2s, &labelled));
        Self {
            // WireGuard's InitialChainKey is BLAKE2s(construction) while InitialHash mixes
            // the identifier on top of it; setting both to InitialHash breaks parity with
            // wireguard-go even though two copies of this module still agree with each other.
            chaining_key: to32(&construction),
            hash,
            key: [0_u8; 32],
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut material = self.hash.to_vec();
        material.extend_from_slice(data);
        self.hash = to32(&crypto::hash(HashAlgorithm::Blake2s, &material));
    }

    /// WireGuard's mixKey is KDF1 over the chaining key only; it does not derive an
    /// AEAD key until a KDF2/KDF3 step explicitly does so.
    fn mix_key1(&mut self, input: &[u8]) {
        let temporary = crypto::hmac_blake2s(&self.chaining_key, input);
        self.chaining_key = crypto::hmac_blake2s(&temporary, &[1]);
    }

    fn derive_key2(&mut self, input: &[u8]) {
        let temporary = crypto::hmac_blake2s(&self.chaining_key, input);
        let first = crypto::hmac_blake2s(&temporary, &[1]);
        let mut second_input = first.to_vec();
        second_input.push(2);
        let second = crypto::hmac_blake2s(&temporary, &second_input);
        self.chaining_key = first;
        self.key = second;
    }

    fn derive_key3_with_psk(&mut self, psk: &[u8; 32]) {
        let temporary = crypto::hmac_blake2s(&self.chaining_key, psk);
        let first = crypto::hmac_blake2s(&temporary, &[1]);
        let mut second_input = first.to_vec();
        second_input.push(2);
        let second = crypto::hmac_blake2s(&temporary, &second_input);
        let mut third_input = second.to_vec();
        third_input.push(3);
        let third = crypto::hmac_blake2s(&temporary, &third_input);

        self.chaining_key = first;
        self.mix_hash(&second);
        self.key = third;
    }

    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        Aead::new(AeadAlgorithm::ChaCha20Poly1305, &self.key)
            .map_err(|_| WireGuardError::Decrypt)?
            .encrypt(&[0_u8; 12], &self.hash, plaintext)
            .map_err(|_| WireGuardError::Decrypt)
    }

    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, WireGuardError> {
        Aead::new(AeadAlgorithm::ChaCha20Poly1305, &self.key)
            .map_err(|_| WireGuardError::Decrypt)?
            .decrypt(&[0_u8; 12], &self.hash, ciphertext)
            .map_err(|_| WireGuardError::Decrypt)
    }

    fn split(&self, initiator: bool) -> ([u8; 32], [u8; 32]) {
        let temporary = crypto::hmac_blake2s(&self.chaining_key, &[]);
        let first = crypto::hmac_blake2s(&temporary, &[1]);
        let mut second_input = first.to_vec();
        second_input.push(2);
        let second = crypto::hmac_blake2s(&temporary, &second_input);
        if initiator {
            (first, second)
        } else {
            (second, first)
        }
    }
}

/// An initiator that has sent an initiation and waits for the response.
pub struct PendingInitiator {
    state: SymmetricState,
    local: StaticKeyPair,
    ephemeral: StaticSecret,
    psk: Option<[u8; 32]>,
    local_index: u32,
}

/// Create a handshake initiation.
///
/// `timestamp` is the 12-byte TAI64N value; the caller owns the clock so the handshake is
/// testable without one.
///
/// # Errors
///
/// Fails only when a derived key or ciphertext has the wrong size, which would be a bug.
pub fn create_initiation(
    local: StaticKeyPair,
    peer_public: [u8; 32],
    ephemeral_private: [u8; 32],
    local_index: u32,
    timestamp: [u8; 12],
    psk: Option<[u8; 32]>,
) -> Result<(Initiation, PendingInitiator), WireGuardError> {
    let ephemeral = StaticSecret::from(ephemeral_private);
    let ephemeral_public = *PublicKey::from(&ephemeral).as_bytes();

    let mut state = SymmetricState::new();
    state.mix_hash(&peer_public);
    state.mix_key1(&ephemeral_public);
    state.mix_hash(&ephemeral_public);

    let ephemeral_dh = *ephemeral
        .diffie_hellman(&PublicKey::from(peer_public))
        .as_bytes();
    if ephemeral_dh == [0_u8; 32] {
        return Err(WireGuardError::LowOrderPoint);
    }
    state.derive_key2(&ephemeral_dh);
    let encrypted_static = state.encrypt(&local.public_key())?;
    state.mix_hash(&encrypted_static);

    let static_dh = local.diffie_hellman(&peer_public)?;
    state.derive_key2(&static_dh);
    let encrypted_timestamp = state.encrypt(&timestamp)?;
    state.mix_hash(&encrypted_timestamp);

    let mut initiation = Initiation {
        sender: local_index,
        ephemeral: ephemeral_public,
        encrypted_static: {
            let mut value = [0_u8; 48];
            value.copy_from_slice(&encrypted_static);
            value
        },
        encrypted_timestamp: {
            let mut value = [0_u8; 28];
            value.copy_from_slice(&encrypted_timestamp);
            value
        },
        mac1: [0; 16],
        mac2: [0; 16],
    };
    initiation.mac1 = mac1(&peer_public, &initiation.authenticated_prefix());

    Ok((
        initiation,
        PendingInitiator {
            state,
            local,
            ephemeral,
            psk,
            local_index,
        },
    ))
}

impl PendingInitiator {
    /// Verify and consume the response, deriving the transport session.
    ///
    /// # Errors
    ///
    /// Returns [`WireGuardError::Mac1Mismatch`] for a forged response,
    /// [`WireGuardError::WrongReceiver`] when the response is addressed to another index, and
    /// [`WireGuardError::Decrypt`] when the keys do not agree.
    pub fn consume_response(mut self, response: &Response) -> Result<Session, WireGuardError> {
        if response.receiver != self.local_index {
            return Err(WireGuardError::WrongReceiver(response.receiver));
        }
        if mac1(&self.local.public_key(), &response.authenticated_prefix()) != response.mac1 {
            return Err(WireGuardError::Mac1Mismatch);
        }

        self.state.mix_hash(&response.ephemeral);
        self.state.mix_key1(&response.ephemeral);
        let ephemeral_dh = *self
            .ephemeral
            .diffie_hellman(&PublicKey::from(response.ephemeral))
            .as_bytes();
        if ephemeral_dh == [0_u8; 32] {
            return Err(WireGuardError::LowOrderPoint);
        }
        self.state.mix_key1(&ephemeral_dh);
        let static_dh = self.local.diffie_hellman(&response.ephemeral)?;
        self.state.mix_key1(&static_dh);
        self.state
            .derive_key3_with_psk(&self.psk.unwrap_or([0_u8; 32]));

        // The empty payload must authenticate; its content is discarded.
        let empty = self.state.decrypt(&response.empty)?;
        if !empty.is_empty() {
            return Err(WireGuardError::Decrypt);
        }
        self.state.mix_hash(&response.empty);

        let (send_key, recv_key) = self.state.split(true);
        Ok(Session::new(
            send_key,
            recv_key,
            self.local_index,
            response.sender,
        ))
    }
}

/// Consume an initiation and answer with a response, deriving the responder session.
///
/// `last_timestamp` is the newest timestamp this peer has been seen with, which makes a
/// replayed initiation fail.
///
/// # Errors
///
/// Returns [`WireGuardError::Mac1Mismatch`] for a forged initiation,
/// [`WireGuardError::Decrypt`] when the static key or timestamp does not authenticate, and
/// [`WireGuardError::TimestampReplay`] when the initiation is a replay.
pub fn consume_initiation(
    responder: StaticKeyPair,
    initiation: &Initiation,
    ephemeral_private: [u8; 32],
    response_index: u32,
    last_timestamp: Option<&[u8; 12]>,
    psk: Option<[u8; 32]>,
) -> Result<(Response, Session), WireGuardError> {
    if mac1(&responder.public_key(), &initiation.authenticated_prefix()) != initiation.mac1 {
        return Err(WireGuardError::Mac1Mismatch);
    }

    let mut state = SymmetricState::new();
    state.mix_hash(&responder.public_key());
    state.mix_hash(&initiation.ephemeral);
    state.mix_key1(&initiation.ephemeral);

    let ephemeral_dh = responder.diffie_hellman(&initiation.ephemeral)?;
    state.derive_key2(&ephemeral_dh);
    let peer_static = state.decrypt(&initiation.encrypted_static)?;
    if peer_static.len() != 32 {
        return Err(WireGuardError::Decrypt);
    }
    state.mix_hash(&initiation.encrypted_static);

    let static_dh = responder.diffie_hellman(&to32(&peer_static))?;
    state.derive_key2(&static_dh);
    let timestamp = state.decrypt(&initiation.encrypted_timestamp)?;
    if timestamp.len() != 12 {
        return Err(WireGuardError::Decrypt);
    }
    state.mix_hash(&initiation.encrypted_timestamp);

    if let Some(last) = last_timestamp {
        if timestamp.as_slice() <= last.as_slice() {
            return Err(WireGuardError::TimestampReplay);
        }
    }

    let ephemeral = StaticSecret::from(ephemeral_private);
    let ephemeral_public = *PublicKey::from(&ephemeral).as_bytes();
    state.mix_hash(&ephemeral_public);
    state.mix_key1(&ephemeral_public);

    let response_dh = *ephemeral
        .diffie_hellman(&PublicKey::from(initiation.ephemeral))
        .as_bytes();
    if response_dh == [0_u8; 32] {
        return Err(WireGuardError::LowOrderPoint);
    }
    state.mix_key1(&response_dh);

    let static_dh = *ephemeral
        .diffie_hellman(&PublicKey::from(to32(&peer_static)))
        .as_bytes();
    if static_dh == [0_u8; 32] {
        return Err(WireGuardError::LowOrderPoint);
    }
    state.mix_key1(&static_dh);
    // WireGuard always mixes the PSK slot with the all-zero key when no PSK is configured.
    state.derive_key3_with_psk(&psk.unwrap_or([0_u8; 32]));

    let empty = state.encrypt(&[])?;
    state.mix_hash(&empty);

    let mut response = Response {
        sender: response_index,
        receiver: initiation.sender,
        ephemeral: ephemeral_public,
        empty: {
            let mut value = [0_u8; 16];
            value.copy_from_slice(&empty);
            value
        },
        mac1: [0; 16],
        mac2: [0; 16],
    };
    response.mac1 = mac1(&to32(&peer_static), &response.authenticated_prefix());

    let (send_key, recv_key) = state.split(false);
    Ok((
        response,
        Session::new(send_key, recv_key, response_index, initiation.sender),
    ))
}

/// One direction of a transport session.
pub struct Session {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_counter: u64,
    replay: ReplayWindow,
    local_index: u32,
    remote_index: u32,
}

impl Session {
    fn new(send_key: [u8; 32], recv_key: [u8; 32], local_index: u32, remote_index: u32) -> Self {
        Self {
            send_key,
            recv_key,
            send_counter: 0,
            replay: ReplayWindow::new(),
            local_index,
            remote_index,
        }
    }

    /// This side's session index.
    pub fn local_index(&self) -> u32 {
        self.local_index
    }

    /// The peer's session index.
    pub fn remote_index(&self) -> u32 {
        self.remote_index
    }

    /// Encrypt one transport payload. An empty payload is a keepalive.
    ///
    /// # Errors
    ///
    /// Returns [`WireGuardError::CounterExhausted`] when the counter space is used up.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<TransportMessage, WireGuardError> {
        if self.send_counter == u64::MAX {
            return Err(WireGuardError::CounterExhausted);
        }
        let counter = self.send_counter;
        self.send_counter += 1;

        let mut nonce = [0_u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let payload = Aead::new(AeadAlgorithm::ChaCha20Poly1305, &self.send_key)
            .map_err(|_| WireGuardError::Decrypt)?
            .encrypt(&nonce, &[], plaintext)
            .map_err(|_| WireGuardError::Decrypt)?;

        Ok(TransportMessage {
            receiver: self.remote_index,
            counter,
            payload,
        })
    }

    /// Verify and decrypt one transport payload.
    ///
    /// # Errors
    ///
    /// Returns [`WireGuardError::WrongReceiver`] when the message targets another session,
    /// [`WireGuardError::Replay`] for a repeated or too-old counter and
    /// [`WireGuardError::Decrypt`] when the tag does not verify.
    pub fn decrypt(&mut self, message: &TransportMessage) -> Result<Vec<u8>, WireGuardError> {
        if message.receiver != self.local_index {
            return Err(WireGuardError::WrongReceiver(message.receiver));
        }
        // Check before authenticating, but only record the counter after the tag
        // verifies: otherwise a forged packet could silence the real one.
        if self.replay.seen(message.counter) {
            return Err(WireGuardError::Replay);
        }

        let mut nonce = [0_u8; 12];
        nonce[4..].copy_from_slice(&message.counter.to_le_bytes());
        let plaintext = Aead::new(AeadAlgorithm::ChaCha20Poly1305, &self.recv_key)
            .map_err(|_| WireGuardError::Decrypt)?
            .decrypt(&nonce, &[], &message.payload)
            .map_err(|_| WireGuardError::Decrypt)?;
        self.replay.accept(message.counter);
        Ok(plaintext)
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("local_index", &self.local_index)
            .field("remote_index", &self.remote_index)
            .finish_non_exhaustive()
    }
}

/// A 2048-counter replay window, in 32 blocks of 64 bits.
struct ReplayWindow {
    started: bool,
    highest: u64,
    highest_block: u64,
    bitmap: [u64; 32],
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            started: false,
            highest: 0,
            highest_block: 0,
            bitmap: [0; 32],
        }
    }

    fn seen(&self, counter: u64) -> bool {
        if !self.started || counter > self.highest {
            return false;
        }
        let block = counter / 64;
        if block + 32 <= self.highest_block {
            return true;
        }
        let slot = (block % 32) as usize;
        self.bitmap[slot] & (1_u64 << (counter % 64)) != 0
    }

    fn accept(&mut self, counter: u64) -> bool {
        self.started = true;
        let block = counter / 64;
        let bit = counter % 64;

        if block + 32 <= self.highest_block {
            return false;
        }

        if counter > self.highest {
            if block > self.highest_block {
                if block - self.highest_block >= 32 {
                    self.bitmap = [0; 32];
                } else {
                    let mut next = self.highest_block + 1;
                    while next <= block {
                        self.bitmap[(next % 32) as usize] = 0;
                        next += 1;
                    }
                }
                self.highest_block = block;
            }
            self.highest = counter;
        }

        let slot = (block % 32) as usize;
        let mask = 1_u64 << bit;
        if self.bitmap[slot] & mask != 0 {
            return false;
        }
        self.bitmap[slot] |= mask;
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    const INITIATOR_PRIVATE: [u8; 32] = [0x11; 32];
    const RESPONDER_PRIVATE: [u8; 32] = [0x22; 32];
    const INITIATOR_EPHEMERAL: [u8; 32] = [0x33; 32];
    const RESPONDER_EPHEMERAL: [u8; 32] = [0x44; 32];
    const INITIATOR_INDEX: u32 = 7;
    const RESPONDER_INDEX: u32 = 99;
    const TIMESTAMP: [u8; 12] = [
        0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    ];

    fn peers() -> (StaticKeyPair, StaticKeyPair) {
        (
            StaticKeyPair::from_private(INITIATOR_PRIVATE),
            StaticKeyPair::from_private(RESPONDER_PRIVATE),
        )
    }

    fn handshake() -> (Session, Session) {
        let (initiator, responder) = peers();
        let (initiation, pending) = create_initiation(
            initiator,
            responder.public_key(),
            INITIATOR_EPHEMERAL,
            INITIATOR_INDEX,
            TIMESTAMP,
            None,
        )
        .expect("initiation is created");

        let (response, responder_session) = consume_initiation(
            responder,
            &initiation,
            RESPONDER_EPHEMERAL,
            RESPONDER_INDEX,
            None,
            None,
        )
        .expect("responder accepts the initiation");

        let initiator_session = pending
            .consume_response(&response)
            .expect("initiator accepts the response");

        (initiator_session, responder_session)
    }

    #[test]
    fn initiation_layout_matches_the_wire_format() {
        let (initiator, responder) = peers();
        let (initiation, _pending) = create_initiation(
            initiator,
            responder.public_key(),
            INITIATOR_EPHEMERAL,
            INITIATOR_INDEX,
            TIMESTAMP,
            None,
        )
        .expect("initiation is created");

        let bytes = initiation.encode();
        assert_eq!(bytes.len(), INITIATION_LEN);
        assert_eq!(&bytes[0..4], &1_u32.to_le_bytes());
        assert_eq!(&bytes[4..8], &INITIATOR_INDEX.to_le_bytes());
        assert_eq!(&bytes[8..40], &initiation.ephemeral);
        assert_eq!(&bytes[116..132], &initiation.mac1);
        assert_eq!(&bytes[132..148], &[0_u8; 16]);

        assert_eq!(Initiation::decode(&bytes), Ok(initiation));
        assert!(matches!(
            Initiation::decode(&bytes[..100]),
            Err(WireGuardError::InvalidLength { .. })
        ));
        assert_eq!(
            Initiation::decode(&[0_u8; INITIATION_LEN]),
            Err(WireGuardError::UnknownType(0))
        );
    }

    #[test]
    fn response_layout_matches_the_wire_format() {
        let (_initiator_session, _responder_session) = handshake();
        let (initiator, responder) = peers();
        let (initiation, pending) = create_initiation(
            initiator,
            responder.public_key(),
            INITIATOR_EPHEMERAL,
            INITIATOR_INDEX,
            TIMESTAMP,
            None,
        )
        .expect("initiation is created");
        let (response, _) = consume_initiation(
            responder,
            &initiation,
            RESPONDER_EPHEMERAL,
            RESPONDER_INDEX,
            None,
            None,
        )
        .expect("responder accepts the initiation");
        let _ = pending;

        let bytes = response.encode();
        assert_eq!(bytes.len(), RESPONSE_LEN);
        assert_eq!(&bytes[0..4], &2_u32.to_le_bytes());
        assert_eq!(&bytes[4..8], &RESPONDER_INDEX.to_le_bytes());
        assert_eq!(&bytes[8..12], &INITIATOR_INDEX.to_le_bytes());
        assert_eq!(Response::decode(&bytes), Ok(response));
    }

    #[test]
    fn transport_layout_and_keepalive() {
        let (mut initiator_session, mut responder_session) = handshake();

        let message = initiator_session.encrypt(b"payload").expect("encrypts");
        assert_eq!(message.receiver, RESPONDER_INDEX);
        assert_eq!(message.counter, 0);
        let bytes = message.encode();
        assert_eq!(&bytes[0..4], &4_u32.to_le_bytes());
        assert_eq!(TransportMessage::decode(&bytes), Ok(message.clone()));
        assert_eq!(
            responder_session.decrypt(&message).expect("decrypts"),
            b"payload"
        );

        let keepalive = initiator_session.encrypt(b"").expect("encrypts");
        assert_eq!(keepalive.payload.len(), 16);
        assert!(
            responder_session
                .decrypt(&keepalive)
                .expect("decrypts")
                .is_empty()
        );
    }

    #[test]
    fn a_handshake_derives_opposite_sessions() {
        let (mut initiator_session, mut responder_session) = handshake();
        assert_eq!(initiator_session.local_index(), INITIATOR_INDEX);
        assert_eq!(initiator_session.remote_index(), RESPONDER_INDEX);
        assert_eq!(responder_session.local_index(), RESPONDER_INDEX);

        let to_responder = initiator_session.encrypt(b"ping").expect("encrypts");
        assert_eq!(
            responder_session.decrypt(&to_responder).expect("decrypts"),
            b"ping"
        );

        let to_initiator = responder_session.encrypt(b"pong").expect("encrypts");
        assert_eq!(
            initiator_session.decrypt(&to_initiator).expect("decrypts"),
            b"pong"
        );
    }

    #[test]
    fn a_forged_initiation_fails_mac1_before_any_key_is_used() {
        let (initiator, responder) = peers();
        let (mut initiation, _pending) = create_initiation(
            initiator,
            responder.public_key(),
            INITIATOR_EPHEMERAL,
            INITIATOR_INDEX,
            TIMESTAMP,
            None,
        )
        .expect("initiation is created");
        initiation.encrypted_static[0] ^= 0x01;

        assert!(matches!(
            consume_initiation(
                responder,
                &initiation,
                RESPONDER_EPHEMERAL,
                RESPONDER_INDEX,
                None,
                None
            ),
            Err(WireGuardError::Mac1Mismatch)
        ));
    }

    #[test]
    fn a_response_addressed_elsewhere_is_refused() {
        let (initiator, responder) = peers();
        let (initiation, pending) = create_initiation(
            initiator,
            responder.public_key(),
            INITIATOR_EPHEMERAL,
            INITIATOR_INDEX,
            TIMESTAMP,
            None,
        )
        .expect("initiation is created");
        let (mut response, _) = consume_initiation(
            responder,
            &initiation,
            RESPONDER_EPHEMERAL,
            RESPONDER_INDEX,
            None,
            None,
        )
        .expect("responder accepts the initiation");
        response.receiver = INITIATOR_INDEX + 1;

        assert!(matches!(
            pending.consume_response(&response),
            Err(WireGuardError::WrongReceiver(index)) if index == INITIATOR_INDEX + 1
        ));
    }

    #[test]
    fn a_replayed_timestamp_is_refused() {
        let (initiator, responder) = peers();
        let (initiation, _pending) = create_initiation(
            initiator,
            responder.public_key(),
            INITIATOR_EPHEMERAL,
            INITIATOR_INDEX,
            TIMESTAMP,
            None,
        )
        .expect("initiation is created");

        let error = consume_initiation(
            responder,
            &initiation,
            RESPONDER_EPHEMERAL,
            RESPONDER_INDEX,
            Some(&TIMESTAMP),
            None,
        )
        .expect_err("the timestamp is not newer");
        assert_eq!(error, WireGuardError::TimestampReplay);
    }

    #[test]
    fn a_tampered_transport_payload_or_counter_is_refused() {
        let (mut initiator_session, mut responder_session) = handshake();
        let mut message = initiator_session.encrypt(b"payload").expect("encrypts");

        let mut tampered = message.clone();
        tampered.payload[0] ^= 0x01;
        assert_eq!(
            responder_session.decrypt(&tampered),
            Err(WireGuardError::Decrypt)
        );

        responder_session
            .decrypt(&message)
            .expect("the original verifies");
        assert_eq!(
            responder_session.decrypt(&message),
            Err(WireGuardError::Replay)
        );

        // The replay window does not know counter 1 yet, so the message reaches the AEAD
        // and fails there: a changed counter is a different nonce.
        message.counter = 1;
        assert_eq!(
            responder_session.decrypt(&message),
            Err(WireGuardError::Decrypt)
        );
    }

    #[test]
    fn a_preshared_key_changes_the_session() {
        let (initiator, responder) = peers();
        let psk = Some([0x55_u8; 32]);
        let (initiation, pending) = create_initiation(
            initiator,
            responder.public_key(),
            INITIATOR_EPHEMERAL,
            INITIATOR_INDEX,
            TIMESTAMP,
            psk,
        )
        .expect("initiation is created");
        let (response, mut responder_session) = consume_initiation(
            responder,
            &initiation,
            RESPONDER_EPHEMERAL,
            RESPONDER_INDEX,
            None,
            psk,
        )
        .expect("responder accepts the initiation");
        let mut initiator_session = pending
            .consume_response(&response)
            .expect("initiator accepts the response");

        let message = initiator_session.encrypt(b"psk").expect("encrypts");
        assert_eq!(
            responder_session.decrypt(&message).expect("decrypts"),
            b"psk"
        );
    }

    #[test]
    fn the_replay_window_accepts_jumps_and_refuses_old_counters() {
        let mut window = ReplayWindow::new();
        assert!(window.accept(0));
        assert!(!window.accept(0));
        assert!(window.accept(1));
        assert!(window.accept(2));
        assert!(!window.accept(1));

        // Out of order inside the window is fine.
        assert!(window.accept(5));
        assert!(window.accept(4));

        // A jump of more than one block clears the window and is accepted.
        assert!(window.accept(2048));
        assert!(!window.accept(2048));
        assert!(!window.accept(1));

        // A counter more than 32 blocks behind the highest is refused.
        let mut window = ReplayWindow::new();
        assert!(window.accept(5000));
        assert!(!window.accept(5000 - 32 * 64));
    }

    #[test]
    fn message_decoders_reject_the_wrong_type() {
        let mut initiation = [0_u8; INITIATION_LEN];
        initiation[0] = 2;
        assert!(matches!(
            Initiation::decode(&initiation),
            Err(WireGuardError::UnknownType(2))
        ));

        let mut response = [0_u8; RESPONSE_LEN];
        response[0] = 1;
        assert!(matches!(
            Response::decode(&response),
            Err(WireGuardError::UnknownType(1))
        ));

        let mut transport = [0_u8; TRANSPORT_HEADER_LEN + 16];
        transport[0] = 1;
        assert!(matches!(
            TransportMessage::decode(&transport),
            Err(WireGuardError::UnknownType(1))
        ));
    }
}
