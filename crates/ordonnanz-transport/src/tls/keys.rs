//! TLS 1.3 key schedule, HKDF helpers and record traffic keys (RFC 8446 §7).
//!
//! The schedule is implemented from the RFC formulas: `HKDF-Extract` and
//! `HKDF-Expand-Label` over SHA-256 or SHA-384, no PSK/resumption, so the early secret uses
//! a Hash.length-zero PSK and master secret extraction uses a Hash.length-zero IKM.
//! Traffic keys encrypt/decrypt RFC 8446 records with sequence-number XOR nonces; sequence
//! numbers are checked for overflow and never reused.

use hmac::{Hmac, KeyInit, Mac};
use ordonnanz_core::crypto::{Aead, AeadAlgorithm, CryptoError};
use sha2::{Digest, Sha256, Sha384};

use super::TlsError;

/// Largest TLSCiphertext payload accepted (RFC 8446 §5.2: 2^14 + 256).
pub(crate) const MAX_CIPHERTEXT_LEN: usize = 16_384 + 256;
/// Largest application-data plaintext carried in one record.
pub(crate) const MAX_PLAINTEXT_LEN: usize = 16_384;
/// AEAD tag length for all TLS 1.3 suites.
pub(crate) const TAG_LEN: usize = 16;

/// The hash a cipher suite uses for transcripts and key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashKind {
    /// SHA-256 (32-byte output).
    Sha256,
    /// SHA-384 (48-byte output).
    Sha384,
}

impl HashKind {
    /// Output size in bytes.
    pub(crate) const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// Hash concatenated chunks.
    pub(crate) fn digest(self, chunks: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Sha256 => {
                let mut hasher = Sha256::new();
                for chunk in chunks {
                    hasher.update(chunk);
                }
                hasher.finalize().to_vec()
            }
            Self::Sha384 => {
                let mut hasher = Sha384::new();
                for chunk in chunks {
                    hasher.update(chunk);
                }
                hasher.finalize().to_vec()
            }
        }
    }

    /// HMAC under this hash over concatenated chunks.
    pub(crate) fn hmac(self, key: &[u8], chunks: &[&[u8]]) -> Result<Vec<u8>, TlsError> {
        match self {
            Self::Sha256 => {
                let mut mac = Hmac::<Sha256>::new_from_slice(key)
                    .map_err(|_| TlsError::Crypto("HMAC-SHA256 key rejected".to_string()))?;
                for chunk in chunks {
                    mac.update(chunk);
                }
                Ok(mac.finalize().into_bytes().to_vec())
            }
            Self::Sha384 => {
                let mut mac = Hmac::<Sha384>::new_from_slice(key)
                    .map_err(|_| TlsError::Crypto("HMAC-SHA384 key rejected".to_string()))?;
                for chunk in chunks {
                    mac.update(chunk);
                }
                Ok(mac.finalize().into_bytes().to_vec())
            }
        }
    }

    /// HKDF-Extract under this hash.
    pub(crate) fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Result<Vec<u8>, TlsError> {
        self.hmac(salt, &[ikm])
    }

    /// HKDF-Expand under this hash.
    pub(crate) fn hkdf_expand(
        self,
        prk: &[u8],
        info: &[u8],
        length: usize,
    ) -> Result<Vec<u8>, TlsError> {
        let hash_len = self.output_len();
        if length > 255 * hash_len {
            return Err(TlsError::Crypto(format!(
                "HKDF-Expand length {length} exceeds the limit"
            )));
        }
        let mut output = Vec::with_capacity(length);
        let mut previous: Vec<u8> = Vec::new();
        let mut counter: u8 = 1;
        while output.len() < length {
            previous = self.hmac(prk, &[&previous, info, &[counter]])?;
            output.extend_from_slice(&previous);
            counter = counter
                .checked_add(1)
                .ok_or_else(|| TlsError::Crypto("HKDF-Expand counter overflow".to_string()))?;
        }
        output.truncate(length);
        Ok(output)
    }

    /// `HKDF-Expand-Label(secret, label, context, length)` with the `tls13 ` prefix.
    pub(crate) fn expand_label(
        self,
        secret: &[u8],
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>, TlsError> {
        let full_label = format!("tls13 {label}");
        if full_label.len() > 255 || context.len() > 255 {
            return Err(TlsError::Crypto(
                "HKDF-Expand-Label field too long".to_string(),
            ));
        }
        let length_u16 = u16::try_from(length)
            .map_err(|_| TlsError::Crypto("HKDF-Expand-Label length too large".to_string()))?;
        let mut info = Vec::with_capacity(4 + full_label.len() + context.len());
        info.extend_from_slice(&length_u16.to_be_bytes());
        info.push(full_label.len() as u8);
        info.extend_from_slice(full_label.as_bytes());
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        self.hkdf_expand(secret, &info, length)
    }

    /// `Derive-Secret(secret, label, Transcript-Hash(messages))` helper taking the hash.
    pub(crate) fn derive_secret(
        self,
        secret: &[u8],
        label: &str,
        transcript_hash: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        self.expand_label(secret, label, transcript_hash, self.output_len())
    }
}

/// A TLS 1.3 cipher suite supported by this transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (0x1301).
    Aes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384` (0x1302).
    Aes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256` (0x1303).
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    /// Parse a wire cipher suite id.
    pub(crate) const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    /// Wire cipher suite id.
    pub(crate) const fn id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    /// Transcript hash used by the suite.
    pub(crate) const fn hash(self) -> HashKind {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HashKind::Sha256,
            Self::Aes256GcmSha384 => HashKind::Sha384,
        }
    }

    /// AEAD algorithm and key length.
    pub(crate) const fn aead(self) -> (AeadAlgorithm, usize) {
        match self {
            Self::Aes128GcmSha256 => (AeadAlgorithm::Aes128Gcm, 16),
            Self::Aes256GcmSha384 => (AeadAlgorithm::Aes256Gcm, 32),
            Self::ChaCha20Poly1305Sha256 => (AeadAlgorithm::ChaCha20Poly1305, 32),
        }
    }
}

/// Secrets derived from the ServerHello transcript.
#[derive(Debug, Clone)]
pub(crate) struct HandshakeSecrets {
    pub(crate) client_handshake_secret: Vec<u8>,
    pub(crate) server_handshake_secret: Vec<u8>,
    pub(crate) master_secret: Vec<u8>,
}

/// Compute the early secret for a handshake without a PSK.
pub(crate) fn early_secret(hash: HashKind) -> Result<Vec<u8>, TlsError> {
    let zeros = vec![0_u8; hash.output_len()];
    hash.hkdf_extract(&zeros, &zeros)
}

/// Derive handshake traffic secrets and the master secret.
///
/// `transcript_hash` is `Transcript-Hash(ClientHello || ServerHello)`.
pub(crate) fn derive_handshake_secrets(
    hash: HashKind,
    shared_secret: &[u8],
    transcript_hash: &[u8],
) -> Result<HandshakeSecrets, TlsError> {
    let early = early_secret(hash)?;
    let empty_hash = hash.digest(&[]);
    let derived = hash.derive_secret(&early, "derived", &empty_hash)?;
    let handshake_secret = hash.hkdf_extract(&derived, shared_secret)?;
    let client_handshake_secret =
        hash.derive_secret(&handshake_secret, "c hs traffic", transcript_hash)?;
    let server_handshake_secret =
        hash.derive_secret(&handshake_secret, "s hs traffic", transcript_hash)?;
    let derived_master = hash.derive_secret(&handshake_secret, "derived", &empty_hash)?;
    let zeros = vec![0_u8; hash.output_len()];
    let master_secret = hash.hkdf_extract(&derived_master, &zeros)?;
    Ok(HandshakeSecrets {
        client_handshake_secret,
        server_handshake_secret,
        master_secret,
    })
}

/// Derive the application traffic secrets after the server Finished.
pub(crate) fn derive_application_secrets(
    hash: HashKind,
    master_secret: &[u8],
    transcript_hash: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), TlsError> {
    let client = hash.derive_secret(master_secret, "c ap traffic", transcript_hash)?;
    let server = hash.derive_secret(master_secret, "s ap traffic", transcript_hash)?;
    Ok((client, server))
}

/// Derive the Finished verify data for a base traffic secret.
pub(crate) fn finished_verify_data(
    hash: HashKind,
    base_secret: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>, TlsError> {
    let finished_key = hash.expand_label(base_secret, "finished", &[], hash.output_len())?;
    hash.hmac(&finished_key, &[transcript_hash])
}

/// Sequence-numbered AEAD state for one direction of a TLS 1.3 connection.
pub(crate) struct TrafficKeys {
    aead: Aead,
    iv: [u8; 12],
    sequence: u64,
}

impl std::fmt::Debug for TrafficKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TrafficKeys")
            .field("algorithm", &self.aead.algorithm().name())
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}

impl TrafficKeys {
    /// Derive `key` and `iv` from a traffic secret.
    pub(crate) fn derive(
        hash: HashKind,
        suite: CipherSuite,
        secret: &[u8],
    ) -> Result<Self, TlsError> {
        let (algorithm, key_len) = suite.aead();
        let key = hash.expand_label(secret, "key", &[], key_len)?;
        let iv = hash.expand_label(secret, "iv", &[], 12)?;
        let mut iv_array = [0_u8; 12];
        iv_array.copy_from_slice(&iv);
        let aead = Aead::new(algorithm, &key).map_err(map_crypto)?;
        Ok(Self {
            aead,
            iv: iv_array,
            sequence: 0,
        })
    }

    /// Current write/read sequence number (for tests).
    #[cfg(test)]
    pub(crate) const fn sequence(&self) -> u64 {
        self.sequence
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let sequence = self.sequence.to_be_bytes();
        for (slot, byte) in nonce[4..].iter_mut().zip(sequence) {
            *slot ^= byte;
        }
        nonce
    }

    fn advance(&mut self) -> Result<(), TlsError> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| TlsError::Record("TLS record sequence overflow".to_string()))?;
        Ok(())
    }

    /// Encrypt one record producing the complete wire record (header + ciphertext).
    pub(crate) fn encrypt_record(
        &mut self,
        inner_type: u8,
        content: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        if content.len() > MAX_PLAINTEXT_LEN {
            return Err(TlsError::Record(format!(
                "TLS plaintext fragment is {} bytes, maximum {MAX_PLAINTEXT_LEN}",
                content.len()
            )));
        }
        let mut inner = Vec::with_capacity(content.len() + 1);
        inner.extend_from_slice(content);
        inner.push(inner_type);
        let ciphertext_len = inner.len() + TAG_LEN;
        let ciphertext_len_u16 = u16::try_from(ciphertext_len)
            .map_err(|_| TlsError::Record("TLS record too large".to_string()))?;
        let header = [
            0x17,
            0x03,
            0x03,
            (ciphertext_len_u16 >> 8) as u8,
            (ciphertext_len_u16 & 0xff) as u8,
        ];
        let nonce = self.nonce();
        let ciphertext = self
            .aead
            .encrypt(&nonce, &header, &inner)
            .map_err(map_crypto)?;
        self.advance()?;
        let mut record = Vec::with_capacity(5 + ciphertext.len());
        record.extend_from_slice(&header);
        record.extend_from_slice(&ciphertext);
        Ok(record)
    }

    /// Decrypt an outer application-data record and return `(inner_type, content)`.
    pub(crate) fn decrypt_record(
        &mut self,
        outer_type: u8,
        payload: &[u8],
    ) -> Result<(u8, Vec<u8>), TlsError> {
        if outer_type != 0x17 {
            return Err(TlsError::Record(format!(
                "encrypted record has outer type {outer_type:#x}, expected 0x17"
            )));
        }
        if payload.len() > MAX_CIPHERTEXT_LEN {
            return Err(TlsError::Record(format!(
                "TLS ciphertext length {} exceeds the maximum",
                payload.len()
            )));
        }
        if payload.len() < TAG_LEN + 1 {
            return Err(TlsError::Record(
                "TLS ciphertext is shorter than tag plus content type".to_string(),
            ));
        }
        let length = u16::try_from(payload.len())
            .map_err(|_| TlsError::Record("TLS ciphertext too large".to_string()))?;
        let header = [0x17, 0x03, 0x03, (length >> 8) as u8, (length & 0xff) as u8];
        let nonce = self.nonce();
        let mut plaintext = self
            .aead
            .decrypt(&nonce, &header, payload)
            .map_err(|_| TlsError::Record("TLS record authentication failed".to_string()))?;
        self.advance()?;
        // TLSInnerPlaintext = content || content_type || zeros. The last non-zero byte is the
        // content type; everything before it is content.
        let Some(type_index) = plaintext.iter().rposition(|byte| *byte != 0) else {
            return Err(TlsError::Record(
                "TLS inner plaintext has no content type".to_string(),
            ));
        };
        let inner_type = plaintext[type_index];
        plaintext.truncate(type_index);
        Ok((inner_type, plaintext))
    }
}

impl From<CryptoError> for TlsError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error.to_string())
    }
}

fn map_crypto(error: CryptoError) -> TlsError {
    TlsError::Crypto(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_secret_matches_the_rfc_8448_zero_psk_vector() {
        let early = early_secret(HashKind::Sha256).expect("early secret");
        assert_eq!(
            hex(&early),
            "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
        );
        let early384 = early_secret(HashKind::Sha384).expect("sha384 early secret");
        assert_eq!(early384.len(), 48);
    }

    #[test]
    fn hkdf_expand_label_encodes_the_tls13_info() {
        let secret = [0x11_u8; 32];
        let derived = HashKind::Sha256
            .expand_label(&secret, "key", &[], 16)
            .expect("label");
        assert_eq!(derived.len(), 16);
        let longer = HashKind::Sha256
            .expand_label(&secret, "key", &[], 64)
            .expect("longer");
        assert_eq!(longer.len(), 64);
        // The HkdfLabel encodes the requested length, so a longer output starts differently.
        assert_ne!(&longer[..16], derived.as_slice());
        assert!(
            HashKind::Sha256
                .expand_label(&secret, "key", &[], 255 * 32 + 1)
                .is_err()
        );
        let long_context = [0_u8; 256];
        assert!(
            HashKind::Sha256
                .expand_label(&secret, "key", &long_context, 16)
                .is_err()
        );
    }

    #[test]
    fn traffic_keys_round_trip_all_suites_and_detect_tampering() {
        for suite in [
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
            CipherSuite::ChaCha20Poly1305Sha256,
        ] {
            let hash = suite.hash();
            let secret = vec![0x42_u8; hash.output_len()];
            let mut writer = TrafficKeys::derive(hash, suite, &secret).expect("writer");
            let mut reader = TrafficKeys::derive(hash, suite, &secret).expect("reader");
            let first = writer.encrypt_record(23, b"hello tls").expect("record 1");
            let second = writer.encrypt_record(23, b"hello tls").expect("record 2");
            assert_ne!(first, second, "sequence must change nonces");
            let payload = &first[5..];
            let (inner, content) = reader
                .decrypt_record(0x17, payload)
                .expect("decrypt record 1");
            assert_eq!(inner, 23);
            assert_eq!(content, b"hello tls");
            let (_, content) = reader
                .decrypt_record(0x17, &second[5..])
                .expect("decrypt 2");
            assert_eq!(content, b"hello tls");
            assert_eq!(reader.sequence(), 2);
            // Tampering and wrong outer type are refused.
            let mut tampered = payload.to_vec();
            tampered[0] ^= 1;
            assert!(matches!(
                reader.decrypt_record(0x17, &tampered),
                Err(TlsError::Record(_))
            ));
            let mut third_reader = TrafficKeys::derive(hash, suite, &secret).expect("fresh");
            assert!(matches!(
                third_reader.decrypt_record(0x16, payload),
                Err(TlsError::Record(_))
            ));
            assert!(matches!(
                third_reader.decrypt_record(0x17, &payload[..TAG_LEN]),
                Err(TlsError::Record(_))
            ));
        }
        assert_eq!(
            CipherSuite::from_id(0x1302),
            Some(CipherSuite::Aes256GcmSha384)
        );
        assert_eq!(CipherSuite::Aes128GcmSha256.id(), 0x1301);
        assert_eq!(CipherSuite::from_id(0x9999), None);
    }

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }
}
