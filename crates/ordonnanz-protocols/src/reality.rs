//! REALITY client-side handshake helpers (P-10).
//!
//! REALITY stores its authentication in the TLS 1.3 ClientHello session ID at offset 39.
//! The first 16 bytes are version (major, minor, patch), a reserved zero byte, a big-endian
//! Unix timestamp and the 8-byte short id; that plaintext is sealed with AES-256-GCM under
//! an auth key derived by HKDF-SHA256 from the X25519 shared secret (salt = Hello.random[0..20],
//! info = "REALITY"), with Hello.random[20..32] as the nonce and the ClientHello (with the
//! session-id field zeroed) as associated data. The 16-byte tag fills the second half.
//!
//! The server proves itself by an HMAC-SHA512 over its Ed25519 certificate public key under
//! the same auth key. When `pqv`/`mldsa65Verify` is configured, the client also verifies
//! the ML-DSA-65 extension over the certificate transcript.

use ordonnanz_core::crypto::{Aead, AeadAlgorithm, CryptoError, hkdf_sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};

use hmac::{Hmac, KeyInit, Mac};
use ordonnanz_core::crypto::pq::{ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65VerifyingKey};
use sha2::Sha512;

type HmacSha512 = Hmac<Sha512>;

/// Version bytes the pinned reference client writes into the session id.
pub const CLIENT_VERSION: (u8, u8, u8) = (26, 11, 9);
/// Handshake message offset of the 32-byte ClientHello random.
pub const RANDOM_OFFSET: usize = 6;
/// Handshake message offset of the session-id length byte.
pub const SESSION_ID_LENGTH_OFFSET: usize = 38;
/// Handshake message offset of the 32-byte session id.
pub const SESSION_ID_OFFSET: usize = 39;
/// Session id length REALITY requires.
pub const SESSION_ID_LEN: usize = 32;
/// Minimum ClientHello length that carries the REALITY session id.
pub const MIN_HELLO_LEN: usize = SESSION_ID_OFFSET + SESSION_ID_LEN;

/// Why a REALITY helper refused its input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RealityError {
    /// The ClientHello is shorter than the session-id field.
    #[error("ClientHello is too short for REALITY")]
    HelloTooShort,
    /// Byte 0 is not the TLS ClientHello handshake type (1).
    #[error("message is not a TLS ClientHello")]
    NotClientHello,
    /// The session-id length byte is not 32.
    #[error("ClientHello session id length is {0}, expected 32")]
    SessionIdLength(u8),
    /// The caller's random differs from the random bytes in the ClientHello.
    #[error("ClientHello random does not match the supplied random")]
    RandomMismatch,
    /// The base64url server public key is malformed or not 32 bytes.
    #[error("invalid REALITY public key")]
    InvalidPublicKey,
    /// The short id is not valid even-length hex of at most 8 bytes.
    #[error("invalid REALITY short id `{0}`")]
    InvalidShortId(String),
    /// X25519 produced the all-zero shared secret (low-order peer key).
    #[error("X25519 produced an all-zero shared secret")]
    WeakSharedSecret,
    /// Authenticated encryption or decryption failed.
    #[error("REALITY AEAD failure: {0}")]
    Crypto(String),
    /// The `pqv` value is not a base64url ML-DSA-65 public key.
    #[error("invalid REALITY pqv value")]
    InvalidPqv,
    /// The Ed25519 certificate signature is not the REALITY HMAC.
    #[error("REALITY certificate HMAC mismatch")]
    CertificateHmacMismatch,
    /// The certificate carries no extension signature for the required `pqv` check.
    #[error("REALITY certificate is missing the ML-DSA-65 extension signature")]
    MissingPqvExtension,
    /// The ML-DSA-65 signature did not verify the REALITY transcript.
    #[error("REALITY pqv signature is invalid")]
    InvalidPqvSignature,
}

impl From<CryptoError> for RealityError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error.to_string())
    }
}

/// The fields recovered from a REALITY session id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSession {
    /// Version triple written by the client.
    pub version: (u8, u8, u8),
    /// Client Unix timestamp.
    pub timestamp: u32,
    /// 8-byte short id, zero-padded on the right.
    pub short_id: [u8; 8],
}

/// Compute the X25519 public key for a private key.
pub fn x25519_public_key(private_key: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*private_key);
    PublicKey::from(&secret).to_bytes()
}

/// Encode a REALITY X25519 public key for a client profile.
pub fn encode_public_key(public_key: &[u8; 32]) -> String {
    base64url_encode(public_key)
}

/// Compute the X25519 shared secret and refuse the all-zero low-order result.
///
/// # Errors
///
/// Returns [`RealityError::WeakSharedSecret`] for a low-order peer key.
pub fn x25519_shared_secret(
    private_key: &[u8; 32],
    peer_public_key: &[u8; 32],
) -> Result<[u8; 32], RealityError> {
    let secret = StaticSecret::from(*private_key);
    let peer = PublicKey::from(*peer_public_key);
    let shared = secret.diffie_hellman(&peer).to_bytes();
    if shared.iter().all(|byte| *byte == 0) {
        return Err(RealityError::WeakSharedSecret);
    }
    Ok(shared)
}

/// Decode a base64url (unpadded, 43 characters) REALITY public key (`pbk`).
///
/// # Errors
///
/// Returns [`RealityError::InvalidPublicKey`] when the text is not base64url or not 32 bytes.
pub fn decode_public_key(pbk: &str) -> Result<[u8; 32], RealityError> {
    let bytes = base64url_decode(pbk)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| RealityError::InvalidPublicKey)?;
    Ok(array)
}

/// Parse a hex short id (`sid`), zero-padding it to 8 bytes.
///
/// # Errors
///
/// Returns [`RealityError::InvalidShortId`] for odd length, non-hex characters or more than
/// 16 hex digits.
pub fn parse_short_id(hex: &str) -> Result<[u8; 8], RealityError> {
    let text = hex.trim();
    if text.is_empty() {
        return Ok([0_u8; 8]);
    }
    if !text.len().is_multiple_of(2) || text.len() > 16 {
        return Err(RealityError::InvalidShortId(hex.to_string()));
    }
    let bytes = text.as_bytes();
    let mut short_id = [0_u8; 8];
    for index in 0..text.len() / 2 {
        let high = hex_nibble(bytes[index * 2])
            .ok_or_else(|| RealityError::InvalidShortId(hex.to_string()))?;
        let low = hex_nibble(bytes[index * 2 + 1])
            .ok_or_else(|| RealityError::InvalidShortId(hex.to_string()))?;
        short_id[index] = high * 16 + low;
    }
    Ok(short_id)
}

/// Derive the 32-byte REALITY auth key from shared secret and ClientHello random.
///
/// # Errors
///
/// Returns [`RealityError::Crypto`] when HKDF fails.
pub fn reality_auth_key(
    shared_secret: &[u8; 32],
    hello_random: &[u8; 32],
) -> Result<[u8; 32], RealityError> {
    let derived = hkdf_sha256(&hello_random[..20], shared_secret, b"REALITY", 32)?;
    let array: [u8; 32] = derived
        .try_into()
        .map_err(|_| RealityError::Crypto("HKDF returned the wrong length".to_string()))?;
    Ok(array)
}

/// Seal the REALITY session id into `hello` in place.
///
/// `hello` is the raw TLS ClientHello handshake message (starting with handshake type 1).
///
/// # Errors
///
/// Returns [`RealityError`] when the ClientHello is malformed, the random does not match, or
/// encryption fails.
pub fn seal_client_hello(
    hello: &mut [u8],
    hello_random: &[u8; 32],
    shared_secret: &[u8; 32],
    short_id: &[u8; 8],
    timestamp: u32,
    version: (u8, u8, u8),
) -> Result<(), RealityError> {
    validate_hello(hello, hello_random)?;
    let auth_key = reality_auth_key(shared_secret, hello_random)?;
    let mut plaintext = [0_u8; 16];
    plaintext[0] = version.0;
    plaintext[1] = version.1;
    plaintext[2] = version.2;
    plaintext[3] = 0;
    plaintext[4..8].copy_from_slice(&timestamp.to_be_bytes());
    plaintext[8..16].copy_from_slice(short_id);

    let mut aad = hello.to_vec();
    aad[SESSION_ID_OFFSET..MIN_HELLO_LEN].fill(0);
    let aead = Aead::new(AeadAlgorithm::Aes256Gcm, &auth_key)?;
    let sealed = aead.encrypt(&hello_random[20..32], &aad, &plaintext)?;
    if sealed.len() != SESSION_ID_LEN {
        return Err(RealityError::Crypto(
            "sealed session id is not 32 bytes".to_string(),
        ));
    }
    hello[SESSION_ID_OFFSET..MIN_HELLO_LEN].copy_from_slice(&sealed);
    Ok(())
}

/// Open a sealed REALITY session id from a ClientHello.
///
/// # Errors
///
/// Returns [`RealityError`] when the header is malformed, the random does not match, or the
/// authentication tag fails (wrong shared secret or tampered hello).
pub fn open_client_hello_session(
    hello: &[u8],
    hello_random: &[u8; 32],
    shared_secret: &[u8; 32],
) -> Result<SealedSession, RealityError> {
    validate_hello(hello, hello_random)?;
    let auth_key = reality_auth_key(shared_secret, hello_random)?;
    let mut aad = hello.to_vec();
    let sealed = aad[SESSION_ID_OFFSET..MIN_HELLO_LEN].to_vec();
    aad[SESSION_ID_OFFSET..MIN_HELLO_LEN].fill(0);
    let aead = Aead::new(AeadAlgorithm::Aes256Gcm, &auth_key)?;
    let plaintext = aead
        .decrypt(&hello_random[20..32], &aad, &sealed)
        .map_err(|error| RealityError::Crypto(error.to_string()))?;
    if plaintext.len() != 16 {
        return Err(RealityError::Crypto(
            "decrypted session id is not 16 bytes".to_string(),
        ));
    }
    let mut short_id = [0_u8; 8];
    short_id.copy_from_slice(&plaintext[8..16]);
    Ok(SealedSession {
        version: (plaintext[0], plaintext[1], plaintext[2]),
        timestamp: u32::from_be_bytes([plaintext[4], plaintext[5], plaintext[6], plaintext[7]]),
        short_id,
    })
}

/// Compute the HMAC-SHA512 a REALITY server places in its certificate signature.
///
/// # Errors
///
/// Returns [`RealityError::Crypto`] only if HMAC initialization rejects the key (it accepts
/// any key length, so this is defensive).
pub fn certificate_hmac(
    auth_key: &[u8; 32],
    ed25519_public_key: &[u8],
) -> Result<[u8; 64], RealityError> {
    let mut mac = HmacSha512::new_from_slice(auth_key)
        .map_err(|_| RealityError::Crypto("HMAC key rejected".to_string()))?;
    mac.update(ed25519_public_key);
    let output = mac.finalize().into_bytes();
    let mut hmac = [0_u8; 64];
    if output.len() != 64 {
        return Err(RealityError::Crypto(
            "HMAC-SHA512 output is not 64 bytes".to_string(),
        ));
    }
    hmac.copy_from_slice(&output);
    Ok(hmac)
}

/// Whether a certificate signature equals HMAC-SHA512(auth_key, Ed25519 public key).
pub fn certificate_hmac_matches(
    auth_key: &[u8; 32],
    ed25519_public_key: &[u8],
    certificate_signature: &[u8],
) -> bool {
    let Ok(expected) = certificate_hmac(auth_key, ed25519_public_key) else {
        return false;
    };
    expected.len() == certificate_signature.len()
        && bool::from(expected.as_slice().ct_eq(certificate_signature))
}

/// A decoded ML-DSA-65 REALITY verification key (`pqv` / `mldsa65Verify`).
#[derive(Debug, Clone)]
pub struct RealityPqv {
    key: MlDsa65VerifyingKey,
}

/// Decode a base64url `pqv` value into an ML-DSA-65 verification key.
///
/// # Errors
///
/// Returns [`RealityError::InvalidPqv`] when the text is not base64url or does not decode to
/// a 1952-byte ML-DSA-65 public key.
pub fn decode_pqv(pqv: &str) -> Result<RealityPqv, RealityError> {
    let bytes = base64url_decode(pqv).map_err(|_| RealityError::InvalidPqv)?;
    Ok(RealityPqv {
        key: MlDsa65VerifyingKey::decode(&bytes).map_err(|_| RealityError::InvalidPqv)?,
    })
}

/// Encode an ML-DSA-65 verification key as unpadded base64url (`pqv`).
///
/// # Errors
///
/// Returns [`RealityError::InvalidPqv`] when the key is not 1952 bytes.
pub fn encode_pqv(key: &[u8]) -> Result<String, RealityError> {
    if key.len() != ML_DSA_65_PUBLIC_KEY_LEN {
        return Err(RealityError::InvalidPqv);
    }
    Ok(base64url_encode(key))
}

/// Compute the HMAC-SHA512 transcript REALITY signs for post-quantum verification.
///
/// This is HMAC-SHA512 under the REALITY auth key over
/// `ed25519_public_key || client_hello || server_hello`.
///
/// # Errors
///
/// Returns [`RealityError::Crypto`] only if HMAC initialization rejects the key.
pub fn certificate_hmac_transcript(
    auth_key: &[u8; 32],
    ed25519_public_key: &[u8],
    client_hello_raw: &[u8],
    server_hello_raw: &[u8],
) -> Result<[u8; 64], RealityError> {
    let mut mac = HmacSha512::new_from_slice(auth_key)
        .map_err(|_| RealityError::Crypto("HMAC key rejected".to_string()))?;
    mac.update(ed25519_public_key);
    mac.update(client_hello_raw);
    mac.update(server_hello_raw);
    let output = mac.finalize().into_bytes();
    let mut hmac = [0_u8; 64];
    if output.len() != 64 {
        return Err(RealityError::Crypto(
            "HMAC-SHA512 output is not 64 bytes".to_string(),
        ));
    }
    hmac.copy_from_slice(&output);
    Ok(hmac)
}

/// Verify the ML-DSA-65 signature in the certificate extension over the REALITY transcript.
///
/// # Errors
///
/// Returns [`RealityError::InvalidPqvSignature`] when the signature does not verify or has
/// the wrong length.
pub fn verify_pqv_transcript(
    pqv: &RealityPqv,
    auth_key: &[u8; 32],
    ed25519_public_key: &[u8],
    client_hello_raw: &[u8],
    server_hello_raw: &[u8],
    extension_signature: &[u8],
) -> Result<(), RealityError> {
    let message = certificate_hmac_transcript(
        auth_key,
        ed25519_public_key,
        client_hello_raw,
        server_hello_raw,
    )?;
    pqv.key
        .verify(&message, extension_signature)
        .map_err(|_| RealityError::InvalidPqvSignature)
}

/// Verify a REALITY server certificate against the auth key and optional `pqv` key.
///
/// The Ed25519 certificate signature must always equal HMAC-SHA512(auth_key, public key).
/// When `pqv` is supplied, the certificate extension signature must also verify the
/// ML-DSA-65 transcript; a missing extension or bad signature is refused rather than ignoring
/// the post-quantum check.
///
/// # Errors
///
/// Returns [`RealityError::CertificateHmacMismatch`], [`RealityError::MissingPqvExtension`] or
/// [`RealityError::InvalidPqvSignature`].
pub fn verify_reality_certificate(
    auth_key: &[u8; 32],
    ed25519_public_key: &[u8],
    certificate_signature: &[u8],
    client_hello_raw: &[u8],
    server_hello_raw: &[u8],
    pqv: Option<&RealityPqv>,
    extension_signature: Option<&[u8]>,
) -> Result<(), RealityError> {
    if !certificate_hmac_matches(auth_key, ed25519_public_key, certificate_signature) {
        return Err(RealityError::CertificateHmacMismatch);
    }
    if let Some(pqv) = pqv {
        let extension = extension_signature.ok_or(RealityError::MissingPqvExtension)?;
        verify_pqv_transcript(
            pqv,
            auth_key,
            ed25519_public_key,
            client_hello_raw,
            server_hello_raw,
            extension,
        )?;
    }
    Ok(())
}

fn base64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).map_or(0, |byte| u32::from(*byte));
        let third = chunk.get(2).map_or(0, |byte| u32::from(*byte));
        let triple = (first << 16) | (second << 8) | third;
        output.push(char::from(ALPHABET[((triple >> 18) & 0x3f) as usize]));
        output.push(char::from(ALPHABET[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            output.push(char::from(ALPHABET[((triple >> 6) & 0x3f) as usize]));
        }
        if chunk.len() > 2 {
            output.push(char::from(ALPHABET[(triple & 0x3f) as usize]));
        }
    }
    output
}
fn validate_hello(hello: &[u8], hello_random: &[u8; 32]) -> Result<(), RealityError> {
    if hello.len() < MIN_HELLO_LEN {
        return Err(RealityError::HelloTooShort);
    }
    if hello[0] != 1 {
        return Err(RealityError::NotClientHello);
    }
    if hello[SESSION_ID_LENGTH_OFFSET] as usize != SESSION_ID_LEN {
        return Err(RealityError::SessionIdLength(
            hello[SESSION_ID_LENGTH_OFFSET],
        ));
    }
    if hello[RANDOM_OFFSET..RANDOM_OFFSET + 32] != hello_random[..] {
        return Err(RealityError::RandomMismatch);
    }
    Ok(())
}

fn base64url_decode(text: &str) -> Result<Vec<u8>, RealityError> {
    let mut output = Vec::with_capacity(text.len() * 3 / 4);
    let mut accumulator = 0_u32;
    let mut bits = 0_u32;
    for byte in text.bytes() {
        if byte == b'=' {
            break;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err(RealityError::InvalidPublicKey),
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(((accumulator >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 && (accumulator & ((1_u32 << bits) - 1)) != 0 {
        return Err(RealityError::InvalidPublicKey);
    }
    Ok(output)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|index| {
                let pair = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16);
                match pair {
                    Ok(byte) => byte,
                    Err(error) => panic!("hex: {error}"),
                }
            })
            .collect()
    }

    fn hello(random: &[u8; 32]) -> Vec<u8> {
        let mut bytes = vec![0_u8; 96];
        bytes[0] = 1;
        bytes[4] = 3;
        bytes[5] = 3;
        bytes[RANDOM_OFFSET..RANDOM_OFFSET + 32].copy_from_slice(random);
        bytes[SESSION_ID_LENGTH_OFFSET] = 32;
        for (index, byte) in bytes.iter_mut().enumerate().skip(MIN_HELLO_LEN) {
            *byte = index as u8;
        }
        bytes
    }

    #[test]
    fn x25519_matches_the_rfc_7748_vector() {
        let alice_private: [u8; 32] =
            hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .try_into()
                .expect("alice private");
        let bob_private: [u8; 32] =
            hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .try_into()
                .expect("bob private");
        let alice_public: [u8; 32] =
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .try_into()
                .expect("alice public");
        let bob_public: [u8; 32] =
            hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .try_into()
                .expect("bob public");
        let expected: [u8; 32] =
            hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .try_into()
                .expect("shared");
        assert_eq!(x25519_public_key(&alice_private), alice_public);
        assert_eq!(x25519_public_key(&bob_private), bob_public);
        assert_eq!(
            x25519_shared_secret(&alice_private, &bob_public).expect("shared"),
            expected
        );
        assert_eq!(
            x25519_shared_secret(&bob_private, &alice_public).expect("shared"),
            expected
        );
        assert_eq!(
            x25519_shared_secret(&alice_private, &[0_u8; 32]),
            Err(RealityError::WeakSharedSecret)
        );
    }

    #[test]
    fn sealing_and_opening_the_session_id_round_trips_and_detects_tampering() {
        let random: [u8; 32] = core_random();
        let shared_secret = [0x42_u8; 32];
        let short_id = parse_short_id("c5e6c93c").expect("short id");
        assert_eq!(short_id, [0xc5, 0xe6, 0xc9, 0x3c, 0, 0, 0, 0]);

        let mut client_hello = hello(&random);
        let plaintext_before = client_hello[SESSION_ID_OFFSET..MIN_HELLO_LEN].to_vec();
        assert!(plaintext_before.iter().all(|byte| *byte == 0));
        seal_client_hello(
            &mut client_hello,
            &random,
            &shared_secret,
            &short_id,
            1_700_000_000,
            CLIENT_VERSION,
        )
        .expect("seals");
        assert_ne!(
            &client_hello[SESSION_ID_OFFSET..MIN_HELLO_LEN],
            plaintext_before.as_slice()
        );

        let opened =
            open_client_hello_session(&client_hello, &random, &shared_secret).expect("opens");
        assert_eq!(
            opened,
            SealedSession {
                version: CLIENT_VERSION,
                timestamp: 1_700_000_000,
                short_id,
            }
        );

        // Wrong shared secret fails the authentication tag.
        assert!(matches!(
            open_client_hello_session(&client_hello, &random, &[0x43_u8; 32]),
            Err(RealityError::Crypto(_))
        ));

        // Tampering with any ClientHello byte covered by the AAD fails.
        let mut tampered = client_hello.clone();
        tampered[10] ^= 1;
        assert!(matches!(
            open_client_hello_session(&tampered, &random, &shared_secret),
            Err(RealityError::RandomMismatch | RealityError::Crypto(_))
        ));
        let mut tampered_tail = client_hello.clone();
        tampered_tail[90] ^= 1;
        assert!(matches!(
            open_client_hello_session(&tampered_tail, &random, &shared_secret),
            Err(RealityError::Crypto(_))
        ));

        // Header validation errors.
        let mut short = hello(&random);
        short.truncate(40);
        assert_eq!(
            seal_client_hello(
                &mut short,
                &random,
                &shared_secret,
                &short_id,
                1,
                CLIENT_VERSION
            ),
            Err(RealityError::HelloTooShort)
        );
        let mut not_hello = hello(&random);
        not_hello[0] = 2;
        assert_eq!(
            open_client_hello_session(&not_hello, &random, &shared_secret),
            Err(RealityError::NotClientHello)
        );
        let mut bad_length = hello(&random);
        bad_length[SESSION_ID_LENGTH_OFFSET] = 16;
        assert_eq!(
            open_client_hello_session(&bad_length, &random, &shared_secret),
            Err(RealityError::SessionIdLength(16))
        );
        let wrong_random = core_random_other();
        assert_eq!(
            open_client_hello_session(&hello(&wrong_random), &random, &shared_secret),
            Err(RealityError::RandomMismatch)
        );
    }

    #[test]
    fn the_certificate_hmac_matches_constant_time_and_rejects_changes() {
        let auth_key = [0x11_u8; 32];
        let public_key = [0x22_u8; 32];
        let signature = certificate_hmac(&auth_key, &public_key).expect("hmac");
        assert!(certificate_hmac_matches(&auth_key, &public_key, &signature));
        let mut bad_signature = signature;
        bad_signature[0] ^= 1;
        assert!(!certificate_hmac_matches(
            &auth_key,
            &public_key,
            &bad_signature
        ));
        assert!(!certificate_hmac_matches(
            &[0x12_u8; 32],
            &public_key,
            &signature
        ));
        assert!(!certificate_hmac_matches(
            &auth_key,
            &[0x23_u8; 32],
            &signature
        ));
        // The HMAC over a public key is not the key itself.
        assert_eq!(signature.len(), 64);
    }

    #[test]
    fn public_keys_and_short_ids_are_validated() {
        let key = decode_public_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").expect("key");
        assert_eq!(key, [0_u8; 32]);
        assert_eq!(
            decode_public_key("not-a-valid-key"),
            Err(RealityError::InvalidPublicKey)
        );
        assert_eq!(
            decode_public_key("AAAA"),
            Err(RealityError::InvalidPublicKey)
        );
        assert_eq!(parse_short_id("").expect("empty"), [0_u8; 8]);
        assert_eq!(
            parse_short_id("c5e6c93c").expect("short"),
            [0xc5, 0xe6, 0xc9, 0x3c, 0, 0, 0, 0]
        );
        assert_eq!(
            parse_short_id("0123456789abcdef").expect("full"),
            [1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
        assert_eq!(
            parse_short_id("abc"),
            Err(RealityError::InvalidShortId("abc".to_string()))
        );
        assert_eq!(
            parse_short_id("zz"),
            Err(RealityError::InvalidShortId("zz".to_string()))
        );
        assert_eq!(
            parse_short_id("00000000000000000"),
            Err(RealityError::InvalidShortId(
                "00000000000000000".to_string()
            ))
        );
    }

    fn core_random() -> [u8; 32] {
        let mut random = [0_u8; 32];
        for (index, byte) in random.iter_mut().enumerate() {
            *byte = (index * 7 + 3) as u8;
        }
        random
    }

    fn core_random_other() -> [u8; 32] {
        let mut random = core_random();
        random[0] ^= 0xff;
        random
    }
    #[test]
    fn pqv_decodes_and_verifies_the_ml_dsa_65_transcript() {
        use ordonnanz_core::crypto::pq::MlDsa65SigningKey;

        let signing_key = MlDsa65SigningKey::from_seed(&[7_u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let encoded_key = verifying_key.encode();
        let pqv_text = encode_pqv(encoded_key.as_slice()).expect("encodes pqv");
        assert_eq!(pqv_text.len(), 2603);
        let pqv = decode_pqv(&pqv_text).expect("decodes pqv");
        assert!(decode_pqv("not-base64!").is_err());
        assert!(decode_pqv("AAAA").is_err());

        let auth_key = [0x33_u8; 32];
        let ed25519_public = [0x44_u8; 32];
        let client_hello_raw = b"client hello transcript";
        let server_hello_raw = b"server hello transcript";
        let message = certificate_hmac_transcript(
            &auth_key,
            &ed25519_public,
            client_hello_raw,
            server_hello_raw,
        )
        .expect("transcript");
        let signature_bytes = signing_key.sign(&message).expect("signs transcript");
        assert_eq!(signature_bytes.len(), 3309);

        verify_pqv_transcript(
            &pqv,
            &auth_key,
            &ed25519_public,
            client_hello_raw,
            server_hello_raw,
            signature_bytes.as_slice(),
        )
        .expect("signature verifies");

        assert_eq!(
            verify_pqv_transcript(
                &pqv,
                &auth_key,
                &ed25519_public,
                client_hello_raw,
                b"other server hello",
                signature_bytes.as_slice()
            ),
            Err(RealityError::InvalidPqvSignature)
        );
        assert!(
            verify_pqv_transcript(
                &pqv,
                &[0x34_u8; 32],
                &ed25519_public,
                client_hello_raw,
                server_hello_raw,
                signature_bytes.as_slice()
            )
            .is_err()
        );
        let mut truncated = signature_bytes.as_slice().to_vec();
        truncated.pop();
        assert_eq!(
            verify_pqv_transcript(
                &pqv,
                &auth_key,
                &ed25519_public,
                client_hello_raw,
                server_hello_raw,
                &truncated
            ),
            Err(RealityError::InvalidPqvSignature)
        );

        let certificate_signature =
            certificate_hmac(&auth_key, &ed25519_public).expect("cert hmac");
        verify_reality_certificate(
            &auth_key,
            &ed25519_public,
            &certificate_signature,
            client_hello_raw,
            server_hello_raw,
            Some(&pqv),
            Some(signature_bytes.as_slice()),
        )
        .expect("full verification");
        assert_eq!(
            verify_reality_certificate(
                &auth_key,
                &ed25519_public,
                &certificate_signature,
                client_hello_raw,
                server_hello_raw,
                Some(&pqv),
                None
            ),
            Err(RealityError::MissingPqvExtension)
        );
        verify_reality_certificate(
            &auth_key,
            &ed25519_public,
            &certificate_signature,
            client_hello_raw,
            server_hello_raw,
            None,
            None,
        )
        .expect("classic verification without pqv");
        assert_eq!(
            verify_reality_certificate(
                &auth_key,
                &ed25519_public,
                &[0_u8; 64],
                client_hello_raw,
                server_hello_raw,
                None,
                None
            ),
            Err(RealityError::CertificateHmacMismatch)
        );
    }
}
