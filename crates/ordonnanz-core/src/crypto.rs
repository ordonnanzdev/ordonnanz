//! Cryptographic primitives, one provider for the whole workspace.
//!
//! Invariants: this module composes audited primitives and never implements one. Key
//! material lives in [`Secret`], which zeroizes on drop, prints as a redaction and compares
//! in constant time. A wrong nonce length is an error, never a truncated nonce.
//!
//! The provider is RustCrypto rather than `aws-lc-rs` because every target in the build
//! matrix, including musl and Android, must compile without a C toolchain or an assembler.

use std::fmt;

use aes_gcm::aead::{Aead as _, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use sha2::{Digest as _, Sha224, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub mod pq;

/// Which AEAD to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    /// AES-128-GCM, 16-byte key, 12-byte nonce.
    Aes128Gcm,
    /// AES-256-GCM, 32-byte key, 12-byte nonce.
    Aes256Gcm,
    /// ChaCha20-Poly1305, 32-byte key, 12-byte nonce.
    ChaCha20Poly1305,
    /// XChaCha20-Poly1305, 32-byte key, 24-byte nonce.
    XChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// Required key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 | Self::XChaCha20Poly1305 => 32,
        }
    }

    /// Required nonce length in bytes.
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305 => 12,
            Self::XChaCha20Poly1305 => 24,
        }
    }

    /// The name used in configuration and logs.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::XChaCha20Poly1305 => "xchacha20-poly1305",
        }
    }
}

/// Which hash to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// SHA-224, FIPS 180-4.
    Sha224,
    /// SHA-256, FIPS 180-4.
    Sha256,
    /// SHA-512, FIPS 180-4.
    Sha512,
    /// BLAKE2s-256.
    Blake2s,
    /// BLAKE2b-512.
    Blake2b,
    /// BLAKE3, 32-byte output.
    Blake3,
}

impl HashAlgorithm {
    /// Output length in bytes.
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha224 => 28,
            Self::Sha256 | Self::Blake2s | Self::Blake3 => 32,
            Self::Sha512 | Self::Blake2b => 64,
        }
    }

    /// The name used in configuration and logs.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha224 => "sha224",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
            Self::Blake2s => "blake2s",
            Self::Blake2b => "blake2b",
            Self::Blake3 => "blake3",
        }
    }
}

/// Key material that never leaks through formatting and is wiped on drop.
pub struct Secret(Vec<u8>);

impl Secret {
    /// Wrap bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Borrow the bytes. Callers must not log the result.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Compare in constant time.
    pub fn constant_time_eq(&self, other: &[u8]) -> bool {
        self.0.ct_eq(other).into()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Secret(<redacted {} bytes>)", self.0.len())
    }
}

impl Clone for Secret {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A failure in a primitive. Messages never contain key material.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    /// The key length does not match the algorithm.
    #[error("key length {actual} does not match {algorithm}, which needs {expected}")]
    InvalidKeyLength {
        /// Algorithm name.
        algorithm: &'static str,
        /// Expected bytes.
        expected: usize,
        /// Supplied bytes.
        actual: usize,
    },
    /// The nonce length does not match the algorithm.
    #[error("nonce length {actual} does not match {algorithm}, which needs {expected}")]
    InvalidNonceLength {
        /// Algorithm name.
        algorithm: &'static str,
        /// Expected bytes.
        expected: usize,
        /// Supplied bytes.
        actual: usize,
    },
    /// Authentication failed, or the ciphertext is corrupt.
    #[error("decryption failed: authentication tag does not match")]
    Decrypt,
    /// The key-derivation output length is invalid.
    #[error("key-derivation output length {0} is out of range")]
    InvalidOutputLength(usize),
}

/// One AEAD instance bound to a key.
pub struct Aead {
    algorithm: AeadAlgorithm,
    key: Secret,
}

impl Aead {
    /// Bind a key to an algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKeyLength`] when the key is the wrong size.
    pub fn new(algorithm: AeadAlgorithm, key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != algorithm.key_len() {
            return Err(CryptoError::InvalidKeyLength {
                algorithm: algorithm.name(),
                expected: algorithm.key_len(),
                actual: key.len(),
            });
        }
        Ok(Self {
            algorithm,
            key: Secret::new(key),
        })
    }

    /// The algorithm this instance uses.
    pub fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Encrypt and authenticate. The returned buffer is ciphertext followed by the tag.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidNonceLength`] for a wrong nonce size.
    pub fn encrypt(
        &self,
        nonce: &[u8],
        associated_data: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.check_nonce(nonce)?;
        let payload = Payload {
            msg: plaintext,
            aad: associated_data,
        };

        match self.algorithm {
            AeadAlgorithm::Aes128Gcm => {
                let cipher =
                    Aes128Gcm::new_from_slice(self.key.expose()).map_err(|_| self.key_error())?;
                let nonce = aes_gcm::Nonce::from(self.nonce12(nonce)?);
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| CryptoError::Decrypt)
            }
            AeadAlgorithm::Aes256Gcm => {
                let cipher =
                    Aes256Gcm::new_from_slice(self.key.expose()).map_err(|_| self.key_error())?;
                let nonce = aes_gcm::Nonce::from(self.nonce12(nonce)?);
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| CryptoError::Decrypt)
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(self.key.expose())
                    .map_err(|_| self.key_error())?;
                let nonce = chacha20poly1305::Nonce::from(self.nonce12(nonce)?);
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| CryptoError::Decrypt)
            }
            AeadAlgorithm::XChaCha20Poly1305 => {
                let cipher = XChaCha20Poly1305::new_from_slice(self.key.expose())
                    .map_err(|_| self.key_error())?;
                let nonce = chacha20poly1305::XNonce::from(self.nonce24(nonce)?);
                cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| CryptoError::Decrypt)
            }
        }
    }

    /// Verify and decrypt.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Decrypt`] when the tag does not verify, and
    /// [`CryptoError::InvalidNonceLength`] for a wrong nonce size.
    pub fn decrypt(
        &self,
        nonce: &[u8],
        associated_data: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.check_nonce(nonce)?;
        let payload = Payload {
            msg: ciphertext,
            aad: associated_data,
        };

        match self.algorithm {
            AeadAlgorithm::Aes128Gcm => {
                let cipher =
                    Aes128Gcm::new_from_slice(self.key.expose()).map_err(|_| self.key_error())?;
                let nonce = aes_gcm::Nonce::from(self.nonce12(nonce)?);
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| CryptoError::Decrypt)
            }
            AeadAlgorithm::Aes256Gcm => {
                let cipher =
                    Aes256Gcm::new_from_slice(self.key.expose()).map_err(|_| self.key_error())?;
                let nonce = aes_gcm::Nonce::from(self.nonce12(nonce)?);
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| CryptoError::Decrypt)
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(self.key.expose())
                    .map_err(|_| self.key_error())?;
                let nonce = chacha20poly1305::Nonce::from(self.nonce12(nonce)?);
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| CryptoError::Decrypt)
            }
            AeadAlgorithm::XChaCha20Poly1305 => {
                let cipher = XChaCha20Poly1305::new_from_slice(self.key.expose())
                    .map_err(|_| self.key_error())?;
                let nonce = chacha20poly1305::XNonce::from(self.nonce24(nonce)?);
                cipher
                    .decrypt(&nonce, payload)
                    .map_err(|_| CryptoError::Decrypt)
            }
        }
    }

    fn check_nonce(&self, nonce: &[u8]) -> Result<(), CryptoError> {
        if nonce.len() == self.algorithm.nonce_len() {
            return Ok(());
        }
        Err(CryptoError::InvalidNonceLength {
            algorithm: self.algorithm.name(),
            expected: self.algorithm.nonce_len(),
            actual: nonce.len(),
        })
    }

    fn nonce12(&self, nonce: &[u8]) -> Result<[u8; 12], CryptoError> {
        nonce
            .try_into()
            .map_err(|_| CryptoError::InvalidNonceLength {
                algorithm: self.algorithm.name(),
                expected: 12,
                actual: nonce.len(),
            })
    }

    fn nonce24(&self, nonce: &[u8]) -> Result<[u8; 24], CryptoError> {
        nonce
            .try_into()
            .map_err(|_| CryptoError::InvalidNonceLength {
                algorithm: self.algorithm.name(),
                expected: 24,
                actual: nonce.len(),
            })
    }

    fn key_error(&self) -> CryptoError {
        CryptoError::InvalidKeyLength {
            algorithm: self.algorithm.name(),
            expected: self.algorithm.key_len(),
            actual: self.key.len(),
        }
    }
}

impl fmt::Debug for Aead {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Aead")
            .field("algorithm", &self.algorithm)
            .field("key", &self.key)
            .finish()
    }
}

/// Hash `data` with one algorithm.
pub fn hash(algorithm: HashAlgorithm, data: &[u8]) -> Vec<u8> {
    match algorithm {
        HashAlgorithm::Sha224 => Sha224::digest(data).to_vec(),
        HashAlgorithm::Sha256 => Sha256::digest(data).to_vec(),
        HashAlgorithm::Sha512 => Sha512::digest(data).to_vec(),
        HashAlgorithm::Blake2s => blake2::Blake2s256::digest(data).to_vec(),
        HashAlgorithm::Blake2b => blake2::Blake2b512::digest(data).to_vec(),
        HashAlgorithm::Blake3 => blake3::hash(data).as_bytes().to_vec(),
    }
}

/// HKDF-SHA256, the derivation every protocol in the v1 scope uses.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidOutputLength`] when `length` exceeds 255 * 32 bytes.
pub fn hkdf_sha256(
    salt: &[u8],
    input_key_material: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Vec<u8>, CryptoError> {
    if length > 255 * 32 {
        return Err(CryptoError::InvalidOutputLength(length));
    }
    let hkdf = hkdf::Hkdf::<Sha256>::new(Some(salt), input_key_material);
    let mut output = vec![0_u8; length];
    hkdf.expand(info, &mut output)
        .map_err(|_| CryptoError::InvalidOutputLength(length))?;
    Ok(output)
}

/// HMAC-BLAKE2s, the MAC WireGuard's key derivation uses.
///
/// RustCrypto's `Hmac` requires an eager hash, which BLAKE2s is not, so HMAC is composed
/// here from the hash itself: HMAC is a construction over any hash with a block size, not a
/// separate primitive.
pub fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;

    let mut key_block = [0_u8; BLOCK];
    if key.len() > BLOCK {
        key_block[..32].copy_from_slice(&hash(HashAlgorithm::Blake2s, key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK + data.len());
    inner.extend(key_block.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = hash(HashAlgorithm::Blake2s, &inner);

    let mut outer = Vec::with_capacity(BLOCK + 32);
    outer.extend(key_block.iter().map(|byte| byte ^ 0x5c));
    outer.extend_from_slice(&inner_hash);

    let mut result = [0_u8; 32];
    result.copy_from_slice(&hash(HashAlgorithm::Blake2s, &outer));
    key_block.zeroize();
    result
}

/// BLAKE3 key-derivation mode, which Shadowsocks 2022 uses for session subkeys.
pub fn blake3_derive_key(context: &str, key_material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, key_material)
}

/// Keyed BLAKE2s with a 16-byte digest, which is WireGuard's MAC1 and MAC2.
///
/// The digest length is part of BLAKE2's parameter block, so truncating a 32-byte keyed
/// digest would not be the same function.
///
/// # Errors
///
/// BLAKE2s accepts a key of 1 to 32 bytes; WireGuard always uses 32.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidKeyLength`] when the key is longer than 32 bytes.
pub fn keyed_blake2s_128(key: &[u8], data: &[u8]) -> Result<[u8; 16], CryptoError> {
    use blake2::digest::Mac as _;

    let mut mac = <blake2::Blake2sMac<blake2::digest::consts::U16> as KeyInit>::new_from_slice(key)
        .map_err(|_| CryptoError::InvalidKeyLength {
            algorithm: "blake2s-mac",
            expected: 32,
            actual: key.len(),
        })?;
    mac.update(data);
    let output = mac.finalize().into_bytes();
    let mut result = [0_u8; 16];
    result.copy_from_slice(&output);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text
            .chars()
            .filter(|character| character.is_ascii_hexdigit())
            .map(|character| character.to_digit(16).unwrap_or(0) as u8)
            .collect();
        digits
            .chunks_exact(2)
            .map(|pair| (pair[0] << 4) | pair[1])
            .collect()
    }

    #[test]
    fn sha256_matches_fips_180_4() {
        assert_eq!(
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            hash(HashAlgorithm::Sha256, b"abc")
        );
    }

    #[test]
    fn sha224_matches_fips_180_4() {
        assert_eq!(
            hex("23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"),
            hash(HashAlgorithm::Sha224, b"abc")
        );
    }

    #[test]
    fn sha512_matches_fips_180_4() {
        assert_eq!(
            hex(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            ),
            hash(HashAlgorithm::Sha512, b"abc")
        );
    }

    #[test]
    fn blake2b512_matches_the_reference_empty_digest() {
        assert_eq!(
            hex(
                "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
                 d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
            ),
            hash(HashAlgorithm::Blake2b, b"")
        );
    }

    #[test]
    fn blake2s256_matches_the_reference_abc_digest() {
        assert_eq!(
            hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"),
            hash(HashAlgorithm::Blake2s, b"abc")
        );
    }

    #[test]
    fn blake3_matches_the_reference_empty_digest() {
        assert_eq!(
            hex("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
            hash(HashAlgorithm::Blake3, b"")
        );
    }

    #[test]
    fn hmac_blake2s_matches_the_reference_construction() {
        // Vector computed with Python's hmac.new(key, msg, hashlib.blake2s).hexdigest(),
        // an implementation independent of this crate.
        assert_eq!(
            hex("f93215bb90d4af4c3061cd932fb169fb8bb8a91d0b4022baea1271e1323cd9a0"),
            hmac_blake2s(b"key", b"The quick brown fox jumps over the lazy dog")
        );
    }

    #[test]
    fn keyed_blake2s_128_is_twenty_bytes_shorter_than_the_key() {
        let tag = keyed_blake2s_128(&[7_u8; 32], b"payload").expect("32-byte key");
        assert_eq!(tag.len(), 16);
        assert!(keyed_blake2s_128(&[7_u8; 33], b"payload").is_err());
    }

    #[test]
    fn hkdf_sha256_matches_rfc_5869_case_1() {
        let ikm = vec![0x0b_u8; 22];
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let output = hkdf_sha256(&salt, &ikm, &info, 42).expect("42 bytes is a valid length");
        assert_eq!(
            hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865"
            ),
            output
        );
    }

    #[test]
    fn aes_128_gcm_matches_nist_case_1() {
        let key = vec![0_u8; 16];
        let nonce = vec![0_u8; 12];
        let cipher = Aead::new(AeadAlgorithm::Aes128Gcm, &key).expect("key length is valid");
        let sealed = cipher
            .encrypt(&nonce, b"", b"")
            .expect("empty message seals");
        assert_eq!(hex("58e2fccefa7e3061367f1d57a4e7455a"), sealed);
        assert_eq!(
            Vec::<u8>::new(),
            cipher.decrypt(&nonce, b"", &sealed).expect("tag verifies")
        );
    }

    #[test]
    fn chacha20_poly1305_matches_rfc_8439() {
        let key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = hex("070000004041424344454647");
        let associated = hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected = hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3\
             692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7b\
             c3ff4def08e4b7a9de576d26586cec64b6116\
             1ae10b594f09e26a7e902ecbd0600691",
        );

        let cipher = Aead::new(AeadAlgorithm::ChaCha20Poly1305, &key).expect("key length is valid");
        let sealed = cipher
            .encrypt(&nonce, &associated, plaintext)
            .expect("message seals");
        assert_eq!(expected, sealed);
        assert_eq!(
            plaintext.to_vec(),
            cipher
                .decrypt(&nonce, &associated, &sealed)
                .expect("tag verifies")
        );
    }

    #[test]
    fn every_aead_round_trips_and_refuses_a_tampered_tag() {
        for algorithm in [
            AeadAlgorithm::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm,
            AeadAlgorithm::ChaCha20Poly1305,
            AeadAlgorithm::XChaCha20Poly1305,
        ] {
            let key = vec![7_u8; algorithm.key_len()];
            let nonce = vec![9_u8; algorithm.nonce_len()];
            let cipher = Aead::new(algorithm, &key).expect("key length is valid");
            let sealed = cipher
                .encrypt(&nonce, b"header", b"payload")
                .expect("message seals");
            assert_eq!(
                b"payload".to_vec(),
                cipher
                    .decrypt(&nonce, b"header", &sealed)
                    .expect("tag verifies")
            );

            let mut tampered = sealed.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            assert_eq!(
                Err(CryptoError::Decrypt),
                cipher.decrypt(&nonce, b"header", &tampered)
            );
            assert_eq!(
                Err(CryptoError::Decrypt),
                cipher.decrypt(&nonce, b"other header", &sealed)
            );
        }
    }

    #[test]
    fn wrong_key_and_nonce_lengths_are_errors() {
        let error = Aead::new(AeadAlgorithm::Aes256Gcm, &[0_u8; 16]).expect_err("short key");
        assert!(matches!(
            error,
            CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 16,
                ..
            }
        ));

        let cipher = Aead::new(AeadAlgorithm::Aes128Gcm, &[0_u8; 16]).expect("valid key");
        let error = cipher
            .encrypt(&[0_u8; 8], b"", b"")
            .expect_err("short nonce");
        assert!(matches!(
            error,
            CryptoError::InvalidNonceLength {
                expected: 12,
                actual: 8,
                ..
            }
        ));
    }

    #[test]
    fn secrets_never_print_their_bytes() {
        let secret = Secret::new(b"super-secret-key".to_vec());
        let printed = format!("{secret:?}");
        assert!(!printed.contains("super-secret"));
        assert!(printed.contains("redacted"));
        assert!(secret.constant_time_eq(b"super-secret-key"));
        assert!(!secret.constant_time_eq(b"super-secret-kez"));
    }
}
